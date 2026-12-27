//! Scripted TDS messages through the public connection API. No SQL Server required.

use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tiberius::{
    error::Error, AuthFuture, AuthMethod, Client, Config, EncryptionLevel, Result, SspiClient,
    SspiClientFactory, SspiStep,
};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_util::compat::TokioAsyncWriteCompatExt;

const PRELOGIN: &[u8] = &[1, 0, 6, 0, 1, 255, 2]; // ENCRYPT_NOT_SUP
const CHALLENGE: &[u8] = &[0xed, 3, 0, 1, 2, 3];
const ACK: &[u8] = &[0xad, 10, 0, 1, 0x74, 0, 0, 4, 0, 16, 0, 0, 0];
const DONE: &[u8] = &[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const DONE_ERROR: &[u8] = &[0xfd, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const ERROR: &[u8] = &[0xaa, 14, 0, 0x18, 0x48, 0, 0, 1, 14, 0, 0, 0, 0, 0, 0, 0, 0];
const ROUTE: &[u8] = &[0xe3, 12, 0, 20, 7, 0, 0, 0x99, 5, 1, 0, b'x', 0, 0, 0];

type Script = Vec<Result<SspiStep>>;

#[derive(Debug, Default)]
struct Factory {
    scripts: Mutex<VecDeque<Script>>,
    dropped: Arc<AtomicUsize>,
}

struct Exchange {
    steps: std::iter::Enumerate<std::vec::IntoIter<Result<SspiStep>>>,
    dropped: Arc<AtomicUsize>,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

impl SspiClientFactory for Factory {
    fn create<'a>(&'a self, spn: &'a str) -> AuthFuture<'a, Box<dyn SspiClient>> {
        Box::pin(async move {
            assert_eq!(spn, "MSSQLSvc/db.example.test:1544");
            let script = self
                .scripts
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| Error::Protocol("factory failure".into()))?;
            Ok(Box::new(Exchange {
                steps: script.into_iter().enumerate(),
                dropped: self.dropped.clone(),
            }) as Box<dyn SspiClient>)
        })
    }
}

impl SspiClient for Exchange {
    fn step<'a>(&'a mut self, challenge: Option<&'a [u8]>) -> AuthFuture<'a, SspiStep> {
        let (index, result) = self.steps.next().expect("unexpected SSPI step");
        Box::pin(async move {
            tokio::task::yield_now().await;
            assert_eq!(challenge, (index != 0).then_some(&[1, 2, 3][..]));
            result
        })
    }
}

fn step(token: Option<Vec<u8>>, complete: bool) -> Result<SspiStep> {
    Ok(SspiStep { token, complete })
}

fn initial(complete: bool) -> Result<SspiStep> {
    step(Some(vec![9, 8]), complete)
}

fn factory(steps: Script) -> Arc<Factory> {
    let factory = Arc::new(Factory::default());
    factory.scripts.lock().unwrap().push_back(steps);
    factory
}

fn config(factory: Arc<Factory>) -> Config {
    let mut config = Config::new();
    config.host("db.example.test");
    config.port(1544);
    config.encryption(EncryptionLevel::NotSupported);
    config.handshake_timeout(Some(Duration::from_secs(3)));
    config.authentication(AuthMethod::Sspi(factory));
    config
}

async fn reply(peer: &mut DuplexStream, payload: &[u8]) {
    let [hi, lo] = u16::try_from(payload.len() + 8).unwrap().to_be_bytes();
    peer.write_all(&[4, 1, hi, lo, 0, 0, 1, 0]).await.unwrap();
    peer.write_all(payload).await.unwrap();
}

#[derive(Debug, PartialEq)]
struct Message(u8, Vec<u8>);

async fn read_message(peer: &mut DuplexStream) -> Option<Message> {
    let kind = match peer.read_u8().await {
        Ok(kind) => kind,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return None,
        Err(e) => panic!("read failed: {e}"),
    };
    let mut body = Vec::new();
    loop {
        let mut header = [0; 7];
        peer.read_exact(&mut header).await.unwrap();
        let size = usize::from(u16::from_be_bytes([header[1], header[2]])) - 8;
        let start = body.len();
        body.resize(start + size, 0);
        peer.read_exact(&mut body[start..]).await.unwrap();
        if header[0] == 1 {
            return Some(Message(kind, body));
        }
        assert_eq!(header[0], 0);
        assert_eq!(peer.read_u8().await.unwrap(), kind);
    }
}

fn login_token(login: &Message) -> &[u8] {
    assert_eq!(login.0, 0x10);
    let bytes = &login.1;
    assert_eq!(bytes[25] & 0x80, 0x80);
    let offset = usize::from(u16::from_le_bytes([bytes[78], bytes[79]]));
    let len = usize::from(u16::from_le_bytes([bytes[80], bytes[81]]));
    assert_eq!(&bytes[90..94], &[0; 4]);
    &bytes[offset..offset + len]
}

async fn connect(config: Config, replies: &[&[u8]]) -> (Result<()>, Vec<Message>) {
    // Both directions fit even a fragmented maximum-size token in each step.
    let (stream, mut peer) = duplex(600_000);
    reply(&mut peer, PRELOGIN).await;
    for payload in replies {
        reply(&mut peer, payload).await;
    }
    peer.shutdown().await.unwrap();
    let result = Client::connect(config, stream.compat_write())
        .await
        .map(drop);
    assert_eq!(read_message(&mut peer).await.unwrap().0, 0x12);
    let mut writes = Vec::new();
    while let Some(message) = read_message(&mut peer).await {
        writes.push(message);
    }
    (result, writes)
}

async fn run(steps: Script, replies: &[&[u8]]) -> (Result<()>, Vec<Message>) {
    let factory = factory(steps);
    let output = connect(config(factory.clone()), replies).await;
    assert_eq!(factory.dropped.load(Ordering::SeqCst), 1);
    output
}

#[tokio::test]
async fn complete_first_step_needs_only_login7() {
    let (result, writes) = run(vec![initial(true)], &[&[ACK, DONE].concat()]).await;
    result.unwrap();
    assert_eq!(writes.len(), 1);
    assert_eq!(login_token(&writes[0]), [9, 8]);
}

#[tokio::test]
async fn informational_tokens_preserve_the_login_state() {
    let info = [0xab, 14, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let payload = [&info[..], ACK, &info, DONE].concat();
    let (result, writes) = run(vec![initial(true)], &[&payload]).await;
    result.unwrap();
    assert_eq!(writes.len(), 1);
    assert_eq!(login_token(&writes[0]), [9, 8]);
}

#[tokio::test]
async fn mutual_auth_without_output_keeps_reading_in_this_or_the_next_message() {
    let finish = [ACK, DONE].concat();
    let together = [CHALLENGE, &finish].concat();
    for replies in [vec![together.as_slice()], vec![CHALLENGE, &finish]] {
        let (result, writes) = run(vec![initial(false), step(None, true)], &replies).await;
        result.unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(login_token(&writes[0]), [9, 8]);
    }
}

#[tokio::test]
async fn rejects_replies_before_the_server_message_ends() {
    let payload = [CHALLENGE, ACK, DONE].concat();
    for token in [vec![4, 5, 6], vec![]] {
        let (result, writes) =
            run(vec![initial(false), step(Some(token), true)], &[&payload]).await;
        assert_eq!(writes.len(), 1);
        assert_eq!(login_token(&writes[0]), [9, 8]);
        assert_eq!(
            result,
            Err(Error::Protocol(
                "SSPI reply before the server finished its message".into()
            ))
        );
    }
}

#[tokio::test]
async fn peer_verifies_sspi_reply_before_acknowledging_login() {
    for token in [vec![4, 5, 6], vec![]] {
        let factory = factory(vec![initial(false), step(Some(token.clone()), true)]);
        let (stream, mut peer) = duplex(4096);
        let login = Client::connect(config(factory.clone()), stream.compat_write());
        tokio::pin!(login);
        tokio::select! {
            _ = &mut login => panic!("login finished before LOGINACK"),
            _ = async {
                assert_eq!(read_message(&mut peer).await.unwrap().0, 0x12);
                reply(&mut peer, PRELOGIN).await;
                assert_eq!(login_token(&read_message(&mut peer).await.unwrap()), [9, 8]);
                reply(&mut peer, CHALLENGE).await;
                assert_eq!(read_message(&mut peer).await, Some(Message(0x11, token)));
            } => {}
        }
        reply(&mut peer, &[ACK, DONE].concat()).await;
        let client = login.await.unwrap();
        assert_eq!(factory.dropped.load(Ordering::SeqCst), 1);
        drop(client);
        assert_eq!(read_message(&mut peer).await, None);
    }
}

fn env_change(kind: u8, new: &str, old: &str) -> Vec<u8> {
    let mut body = vec![kind];
    for value in [new, old] {
        body.push(u8::try_from(value.encode_utf16().count()).unwrap());
        body.extend(value.encode_utf16().flat_map(u16::to_le_bytes));
    }
    let mut token = vec![0xe3];
    token.extend(u16::try_from(body.len()).unwrap().to_le_bytes());
    token.extend(body);
    token
}

#[tokio::test]
async fn first_query_after_coalesced_login_uses_negotiated_packet_size() {
    let factory = factory(vec![initial(false), step(None, true)]);
    let (stream, mut peer) = duplex(4096);
    reply(&mut peer, PRELOGIN).await;
    let database = env_change(1, "example", "master");
    let packet_size = env_change(4, "512", "4096");
    reply(
        &mut peer,
        &[CHALLENGE, &database, ACK, &packet_size, DONE].concat(),
    )
    .await;
    let mut client = Client::connect(config(factory), stream.compat_write())
        .await
        .unwrap();
    assert_eq!(read_message(&mut peer).await.unwrap().0, 0x12);
    assert_eq!(login_token(&read_message(&mut peer).await.unwrap()), [9, 8]);

    // A stale login boundary makes flush_stream wait for a packet before sending the batch.
    let sql = "SET NOCOUNT ON;".repeat(20);
    let respond = async {
        let mut first = [0; 512];
        peer.read_exact(&mut first).await.unwrap();
        assert_eq!(&first[..4], &[1, 0, 2, 0]); // SQL batch, non-final, 512 bytes
        let Message(kind, rest) = read_message(&mut peer).await.unwrap();
        assert_eq!(kind, 1);
        let text = sql
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        // The first packet also carries the 8-byte packet header and 22-byte ALL_HEADERS.
        assert_eq!([&first[30..], &rest].concat(), text);
        reply(&mut peer, DONE).await;
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        let (result, ()) = tokio::join!(client.simple_query(sql.as_str()), respond);
        assert!(result.unwrap().into_results().await.unwrap().is_empty());
    })
    .await
    .expect("first query stalled after coalesced login");
}

#[tokio::test]
async fn client_encodes_fragmented_maximum_tokens_and_rejects_oversize() {
    let finish = [ACK, DONE].concat();
    let max = vec![0x5a; 65_535];
    let (result, writes) = run(
        vec![
            step(Some(max.clone()), false),
            step(Some(max.clone()), true),
        ],
        &[CHALLENGE, &finish],
    )
    .await;
    result.unwrap();
    assert_eq!(login_token(&writes[0]), max);
    assert_eq!(writes[1..], [Message(0x11, max)]);

    for first in [true, false] {
        let mut script = vec![step(Some(vec![0x5a; 65_536]), true)];
        if !first {
            script.insert(0, initial(false));
        }
        let (result, writes) = run(script, &[CHALLENGE, &finish]).await;
        assert_eq!(
            result,
            Err(Error::Protocol("SSPI token exceeds 65535 bytes".into()))
        );
        assert_eq!(writes.len(), usize::from(!first));
    }
}

#[tokio::test]
async fn missing_or_empty_initial_token_stops_before_login7() {
    for token in [None, Some(vec![])] {
        let (result, writes) = run(vec![step(token, true)], &[&[ACK, DONE].concat()]).await;
        assert_eq!(
            result,
            Err(Error::Protocol(
                "SSPI requires a nonempty initial token".into()
            ))
        );
        assert!(writes.is_empty());
    }
}

#[tokio::test]
async fn eight_steps_include_initial_and_silent_steps_and_ninth_never_runs() {
    let finish = [ACK, DONE].concat();
    for count in [7, 8] {
        let mut replies = vec![CHALLENGE; count];
        replies.push(&finish);
        let mut steps = vec![initial(false)];
        steps.extend((1..=7).map(|i| step((i == 7).then_some(vec![7]), i == 7)));
        let (result, writes) = run(steps, &replies).await;
        if count == 7 {
            result.unwrap();
        } else {
            assert_eq!(result, Err(Error::Protocol("SSPI exceeded 8 steps".into())));
        }
        assert_eq!(writes[1..], [Message(0x11, vec![7])]);
    }
}

#[tokio::test]
async fn requires_ack_then_successful_done_and_latest_client_completion() {
    for payload in [
        DONE.to_vec(),
        ACK.to_vec(),
        [ACK, ACK, DONE].concat(),
        [ACK, CHALLENGE, DONE].concat(),
        [ACK, DONE_ERROR].concat(),
    ] {
        let (result, _) = run(vec![initial(true)], &[&payload]).await;
        assert!(matches!(result, Err(Error::Protocol(_))));
    }
    let finish = [ACK, DONE].concat();
    for steps in [vec![initial(false)], vec![initial(true), step(None, false)]] {
        let mut replies = vec![finish.as_slice()];
        if steps.len() == 2 {
            replies.insert(0, CHALLENGE);
        }
        let (result, _) = run(steps, &replies).await;
        assert_eq!(
            result,
            Err(Error::Protocol("Invalid or incomplete SSPI login".into()))
        );
    }
}

#[tokio::test]
async fn rejects_routing_before_login_ack() {
    let (result, _) = run(vec![initial(true)], &[&[ROUTE, ACK, DONE].concat()]).await;
    assert_eq!(
        result,
        Err(Error::Protocol("SSPI routing before LOGINACK".into()))
    );
}

#[tokio::test]
async fn server_error_takes_precedence_over_routing_and_completion() {
    let (result, _) = run(vec![initial(true)], &[&[ACK, ROUTE, DONE].concat()]).await;
    assert_eq!(
        result,
        Err(Error::Routing {
            host: "x".into(),
            port: 1433
        })
    );
    for payload in [
        [ERROR, DONE_ERROR].concat(),
        [ACK, ROUTE, ERROR, DONE_ERROR].concat(),
    ] {
        let (result, _) = run(vec![initial(true)], &[&payload]).await;
        assert_eq!(result.unwrap_err().code(), Some(18456));
    }
}

#[tokio::test]
async fn factory_and_step_errors_propagate_before_the_next_write() {
    let (result, writes) = connect(config(Arc::new(Factory::default())), &[]).await;
    assert_eq!(result, Err(Error::Protocol("factory failure".into())));
    assert!(writes.is_empty());
    let failure = Error::Conversion("step failure".into());
    for (steps, sent) in [
        (vec![Err(failure.clone())], 0),
        (vec![initial(false), Err(failure)], 1),
    ] {
        let (result, writes) = run(steps, &[CHALLENGE]).await;
        assert_eq!(result, Err(Error::Conversion("step failure".into())));
        assert_eq!(writes.len(), sent);
    }
}

#[tokio::test]
async fn malformed_token_and_transport_eof_fail_login() {
    let (bad, _) = run(vec![initial(true)], &[&[0x01]]).await;
    assert!(matches!(bad, Err(Error::Protocol(message)) if message.contains("invalid token type")));
    let (eof, _) = run(vec![initial(false), step(None, true)], &[CHALLENGE]).await;
    assert!(matches!(
        eof,
        Err(Error::Io {
            kind: std::io::ErrorKind::UnexpectedEof,
            ..
        })
    ));
}

#[tokio::test]
async fn closed_peer_propagates_login_and_reply_write_failures() {
    for reply_token in [None, Some(vec![]), Some(vec![4])] {
        let mut steps = vec![initial(false)];
        let challenge = reply_token.is_some();
        if challenge {
            steps.push(step(reply_token, true));
        }
        let factory = factory(steps);
        let (stream, mut peer) = duplex(4096);
        let login = Client::connect(config(factory.clone()), stream.compat_write());
        let (result, ()) = tokio::join!(login, async move {
            assert_eq!(read_message(&mut peer).await.unwrap().0, 0x12);
            reply(&mut peer, PRELOGIN).await;
            if challenge {
                assert_eq!(login_token(&read_message(&mut peer).await.unwrap()), [9, 8]);
                reply(&mut peer, CHALLENGE).await;
            }
            drop(peer);
        });
        assert!(matches!(
            result,
            Err(Error::Io {
                kind: std::io::ErrorKind::BrokenPipe,
                ..
            })
        ));
        assert_eq!(factory.dropped.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn cloned_configs_create_independent_interleaved_exchanges() {
    let factory = Arc::new(Factory::default());
    for id in [1, 2] {
        factory.scripts.lock().unwrap().push_back(vec![
            step(Some(vec![id]), false),
            step(Some(vec![id, 3]), true),
        ]);
    }
    let config = config(factory.clone());
    let finish = [ACK, DONE].concat();
    let replies = [CHALLENGE, finish.as_slice()];
    let (a, b) = tokio::join!(connect(config.clone(), &replies), connect(config, &replies));
    let mut ids = [a, b].map(|(result, writes)| {
        result.unwrap();
        let id = login_token(&writes[0])[0];
        assert_eq!(writes[1..], [Message(0x11, vec![id, 3])]);
        id
    });
    ids.sort();
    assert_eq!(ids, [1, 2]);
    assert_eq!(factory.dropped.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn cancelling_after_login7_releases_context() {
    let factory = factory(vec![initial(false)]);
    let (stream, mut peer) = duplex(4096);
    reply(&mut peer, PRELOGIN).await;
    let login = Client::connect(config(factory.clone()), stream.compat_write());
    tokio::select! {
        _ = login => panic!("login finished without a server response"),
        _ = async {
            assert_eq!(read_message(&mut peer).await.unwrap().0, 0x12);
            assert_eq!(login_token(&read_message(&mut peer).await.unwrap()), [9, 8]);
            assert_eq!(factory.dropped.load(Ordering::SeqCst), 0);
        } => {}
    }
    assert_eq!(factory.dropped.load(Ordering::SeqCst), 1);
}

#[test]
fn factory_equality_uses_identity_and_debug_hides_factory_and_token() {
    let factory = Arc::new(Factory::default());
    let auth = AuthMethod::Sspi(factory.clone());
    assert_eq!(auth.clone(), auth);
    assert_ne!(auth, AuthMethod::Sspi(Arc::new(Factory::default())));
    assert_eq!(format!("{auth:?}"), "Sspi(SspiClientFactory)");
    assert!(format!("{:?}", config(factory)).contains("auth: Sspi(SspiClientFactory)"));
    assert_eq!(
        format!("{:?}", initial(true).unwrap()),
        "SspiStep { complete: true, .. }"
    );
}

#[tokio::test]
async fn conventional_login_still_drains_done_and_surfaces_server_errors() {
    let mut config = config(Arc::new(Factory::default()));
    config.authentication(AuthMethod::sql_server("reader", "invented"));
    let (result, writes) = connect(config.clone(), &[&[ACK, DONE].concat()]).await;
    result.unwrap();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].0, 0x10);
    assert_eq!(writes[0].1[25] & 0x80, 0);
    let (result, _) = connect(config, &[&[ERROR, DONE_ERROR].concat()]).await;
    assert_eq!(result.unwrap_err().code(), Some(18456));
}
