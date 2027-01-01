//! Who may use a waiting reverse-mode connection, and which control
//! session is the live one. Real server and client tasks over loopback
//! TCP with real Noise handshakes, same approach as `daemon_roundtrip.rs`.

use ghostport_core::config::{Config, LinkConfig, LinkMode, PeerConfig, Role, Transport};
use ghostport_core::peermatch::ResolvedPeer;
use ghostport_core::protocol::{ControlMessage, StreamHello};
use ghostport_core::{client, framing, keys, noise, server, stats};
use snowstorm::NoiseStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const SOON: Duration = Duration::from_secs(5);
/// Longer than the 45s either side waits on a silent control session.
const PAST_DEADLINE: Duration = Duration::from_secs(55);

/// An address nothing else will take before the test binds it. Ports come
/// from below the range the system picks from for outgoing connections,
/// and each is handed out once, since these tests run at the same time.
fn free_addr() -> String {
    static NEXT_PORT: AtomicU16 = AtomicU16::new(20000);
    loop {
        let addr = format!("127.0.0.1:{}", NEXT_PORT.fetch_add(1, Ordering::Relaxed));
        if std::net::TcpListener::bind(&addr).is_ok() {
            return addr;
        }
    }
}

fn scratch_socket_path() -> PathBuf {
    let name = format!("ghostport-sessions-{}", free_addr().replace(':', "-"));
    std::env::temp_dir().join(name).join("status.sock")
}

fn reverse_link(id: &str, listen: Option<String>, target: Option<String>) -> LinkConfig {
    LinkConfig {
        id: id.to_string(),
        mode: LinkMode::Reverse,
        transport: Transport::Tcp,
        listen,
        target,
    }
}

/// A running server with two peers: "alice" may use link "a", "bob" link "b".
struct TestServer {
    control: String,
    data: String,
    link_a: String,
    link_b: String,
    public_key: Vec<u8>,
    alice: Vec<u8>,
    bob: Vec<u8>,
}

impl TestServer {
    async fn start() -> Self {
        let (server_kp, alice, bob) = (keys::generate(), keys::generate(), keys::generate());
        let (control, data) = (free_addr(), free_addr());
        let (link_a, link_b) = (free_addr(), free_addr());
        let peer = |name: &str, key: &[u8], link: &str| PeerConfig {
            name: name.to_string(),
            public_key: keys::encode_public_key(key),
            links: vec![link.to_string()],
        };
        let config = Config {
            role: Role::Server,
            private_key_path: PathBuf::new(),
            peer_public_key: None,
            peers: vec![
                peer("alice", &alice.public, "a"),
                peer("bob", &bob.public, "b"),
            ],
            listen_control: Some(control.clone()),
            listen_data: Some(data.clone()),
            listen_udp: None,
            server_control_addr: None,
            server_data_addr: None,
            server_udp_addr: None,
            links: vec![
                reverse_link("a", Some(link_a.clone()), None),
                reverse_link("b", Some(link_b.clone()), None),
            ],
        };
        assert!(config.validate().is_empty(), "{:?}", config.validate());
        let resolved = |name: &str, key: &[u8], link: &str| ResolvedPeer {
            name: name.to_string(),
            public_key: key.to_vec(),
            links: [link.to_string()].into(),
        };
        let peers = vec![
            resolved("alice", &alice.public, "a"),
            resolved("bob", &bob.public, "b"),
        ];
        tokio::spawn(server::run(server::Context {
            state: Arc::new(stats::SharedState::new(&config)),
            config: Arc::new(config),
            private_key: Arc::new(server_kp.private),
            peers: Arc::new(peers),
            socket_path: scratch_socket_path(),
        }));
        sleep(Duration::from_millis(300)).await; // let the listeners bind
        Self {
            control,
            data,
            link_a,
            link_b,
            public_key: server_kp.public,
            alice: alice.private,
            bob: bob.private,
        }
    }

    async fn dial(&self, addr: &str, key: &[u8]) -> NoiseStream<TcpStream> {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let handshake = noise::initiator(key, &self.public_key).unwrap();
        NoiseStream::handshake(tcp, handshake).await.unwrap()
    }

    async fn claim(&self, key: &[u8], link: &str, stream_id: u64) -> NoiseStream<TcpStream> {
        let mut tunnel = self.dial(&self.data, key).await;
        let hello = StreamHello {
            link_id: link.to_string(),
            stream_id: Some(stream_id),
        };
        framing::send_json(&mut tunnel, &hello).await.unwrap();
        tunnel
    }

    /// Connects an outside user to link "a", who sends `hello` straight away.
    async fn user_on_link_a(&self) -> TcpStream {
        user_on(&self.link_a).await
    }
}

async fn next(control: &mut NoiseStream<TcpStream>) -> ControlMessage {
    timeout(SOON, framing::recv_json(control))
        .await
        .expect("a control message should arrive soon")
        .expect("the control session should be open")
}

async fn user_on(link_addr: &str) -> TcpStream {
    let mut user = TcpStream::connect(link_addr).await.unwrap();
    user.write_all(b"hello").await.unwrap();
    user
}

async fn next_stream_id(control: &mut NoiseStream<TcpStream>) -> u64 {
    next_stream_id_on(control, "a").await
}

async fn next_stream_id_on(control: &mut NoiseStream<TcpStream>, link: &str) -> u64 {
    match next(control).await {
        ControlMessage::OpenStream { link_id, stream_id } if link_id == link => stream_id,
        other => panic!("expected OpenStream for link {link:?}, got {other:?}"),
    }
}

#[tokio::test]
async fn a_waiting_connection_only_goes_to_its_own_link() {
    let server = TestServer::start().await;
    let mut control = server.dial(&server.control, &server.alice).await;
    let _user = server.user_on_link_a().await;
    let stream_id = next_stream_id(&mut control).await;

    let mut buf = [0u8; 5];
    let mut wrong = server.claim(&server.bob, "b", stream_id).await;
    let got = timeout(SOON, wrong.read_exact(&mut buf)).await;
    assert!(
        matches!(got, Ok(Err(_))),
        "bob must be refused, got {got:?}"
    );

    // Refusing bob must not cost alice the connection either.
    let mut right = server.claim(&server.alice, "a", stream_id).await;
    timeout(SOON, right.read_exact(&mut buf))
        .await
        .expect("alice's stream should answer")
        .unwrap();
    assert_eq!(&buf, b"hello");
}

#[tokio::test]
async fn a_reconnecting_peer_replaces_its_own_silent_session() {
    let server = TestServer::start().await;
    let _old = server.dial(&server.control, &server.alice).await;
    sleep(Duration::from_millis(200)).await;

    let mut new = server.dial(&server.control, &server.alice).await;
    framing::send_json(&mut new, &ControlMessage::Ping)
        .await
        .unwrap();
    assert!(matches!(next(&mut new).await, ControlMessage::Pong));
    sleep(Duration::from_millis(200)).await;
    let _user = server.user_on_link_a().await;
    next_stream_id(&mut new).await;
}

#[tokio::test]
async fn a_connection_that_proves_nothing_does_not_replace_a_session() {
    let server = TestServer::start().await;
    let mut live = server.dial(&server.control, &server.alice).await;
    sleep(Duration::from_millis(200)).await;

    // What a replayed first handshake message looks like to the server:
    // the handshake completes, then nothing valid ever follows.
    let _silent = server.dial(&server.control, &server.alice).await;
    sleep(Duration::from_millis(500)).await;
    let _user = server.user_on_link_a().await;
    next_stream_id(&mut live).await;
}

#[tokio::test]
async fn another_peer_does_not_replace_a_live_session() {
    let server = TestServer::start().await;
    let mut alice = server.dial(&server.control, &server.alice).await;
    sleep(Duration::from_millis(200)).await;

    let mut bob = server.dial(&server.control, &server.bob).await;
    framing::send_json(&mut bob, &ControlMessage::Ping)
        .await
        .unwrap();
    sleep(Duration::from_millis(500)).await;
    let _user = server.user_on_link_a().await;
    next_stream_id(&mut alice).await;
}

#[tokio::test]
async fn the_server_drops_a_silent_control_session() {
    let server = TestServer::start().await;
    let mut control = server.dial(&server.control, &server.alice).await;
    let got = timeout(
        PAST_DEADLINE,
        framing::recv_json::<ControlMessage>(&mut control),
    )
    .await;
    assert!(matches!(got, Ok(Err(_))), "expected a close, got {got:?}");
}

#[tokio::test]
async fn the_client_reconnects_when_the_server_goes_silent() {
    let (server_kp, client_kp) = (keys::generate(), keys::generate());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let config = Config {
        role: Role::Client,
        private_key_path: PathBuf::new(),
        peer_public_key: Some(keys::encode_public_key(&server_kp.public)),
        peers: vec![],
        listen_control: None,
        listen_data: None,
        listen_udp: None,
        server_control_addr: Some(addr.clone()),
        server_data_addr: Some(addr),
        server_udp_addr: None,
        links: vec![],
    };
    tokio::spawn(client::run(client::Context {
        state: Arc::new(stats::SharedState::new(&config)),
        config: Arc::new(config),
        private_key: Arc::new(client_kp.private),
        peer_public_key: Arc::new(server_kp.public),
        socket_path: scratch_socket_path(),
    }));

    let (tcp, _) = timeout(SOON, listener.accept()).await.unwrap().unwrap();
    let handshake = noise::responder(&server_kp.private, &client_kp.public).unwrap();
    let mut silent = NoiseStream::handshake(tcp, handshake).await.unwrap();
    // The first ping comes at once: it is what proves the session to the server.
    assert!(matches!(next(&mut silent).await, ControlMessage::Ping));

    // Never answer, and keep the connection open.
    timeout(PAST_DEADLINE, listener.accept())
        .await
        .expect("the client should give up on the silent session and dial again")
        .unwrap();
}

#[tokio::test]
async fn connections_time_out_and_are_forgotten_while_no_client_is_online() {
    let server = TestServer::start().await;
    let mut users = Vec::new();
    for _ in 0..40 {
        users.push(TcpStream::connect(&server.link_a).await.unwrap());
    }
    sleep(Duration::from_secs(12)).await; // each may wait 10s for a client
    for (i, user) in users.iter_mut().enumerate() {
        let closed = timeout(Duration::from_millis(200), user.read(&mut [0u8; 1])).await;
        assert!(closed.is_ok(), "connection {i} is still hanging");
    }

    // The client must only hear about connections that are still waiting.
    let mut control = server.dial(&server.control, &server.alice).await;
    let _user = server.user_on_link_a().await;
    let stream_id = next_stream_id(&mut control).await;
    let mut tunnel = server.claim(&server.alice, "a", stream_id).await;
    let mut buf = [0u8; 5];
    timeout(SOON, tunnel.read_exact(&mut buf))
        .await
        .expect("the first request should be a live one")
        .unwrap();
    assert_eq!(&buf, b"hello");
}

#[tokio::test]
async fn the_server_stops_with_an_error_when_a_port_is_taken() {
    for taken_is_control in [true, false] {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken_addr = taken.local_addr().unwrap().to_string();
        let (control, data) = if taken_is_control {
            (taken_addr.clone(), free_addr())
        } else {
            (free_addr(), taken_addr.clone())
        };
        let config = Config {
            role: Role::Server,
            private_key_path: PathBuf::new(),
            peer_public_key: None,
            peers: vec![],
            listen_control: Some(control),
            listen_data: Some(data),
            listen_udp: None,
            server_control_addr: None,
            server_data_addr: None,
            server_udp_addr: None,
            links: vec![],
        };
        let run = server::run(server::Context {
            state: Arc::new(stats::SharedState::new(&config)),
            config: Arc::new(config),
            private_key: Arc::new(keys::generate().private),
            peers: Arc::new(vec![]),
            socket_path: scratch_socket_path(),
        });
        let error = timeout(SOON, run)
            .await
            .expect("the server should stop, not run without its port")
            .expect_err("a taken port is an error");
        assert!(error.to_string().contains(&taken_addr), "{error}");
    }
}

/// The server's flood protection counts unfinished handshakes per
/// address, so a client opening many streams at once must pace itself.
#[tokio::test]
async fn a_burst_of_connections_all_get_through() {
    let server = TestServer::start().await;
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let config = Config {
        role: Role::Client,
        private_key_path: PathBuf::new(),
        peer_public_key: Some(keys::encode_public_key(&server.public_key)),
        peers: vec![],
        listen_control: None,
        listen_data: None,
        listen_udp: None,
        server_control_addr: Some(server.control.clone()),
        server_data_addr: Some(server.data.clone()),
        server_udp_addr: None,
        links: vec![reverse_link("a", None, Some(echo_addr))],
    };
    tokio::spawn(client::run(client::Context {
        state: Arc::new(stats::SharedState::new(&config)),
        config: Arc::new(config),
        private_key: Arc::new(server.alice.clone()),
        peer_public_key: Arc::new(server.public_key.clone()),
        socket_path: scratch_socket_path(),
    }));

    let mut users = tokio::task::JoinSet::new();
    for _ in 0..100 {
        let addr = server.link_a.clone();
        users.spawn(async move {
            let mut user = TcpStream::connect(addr).await.unwrap();
            user.write_all(b"hello").await.unwrap();
            let mut buf = [0u8; 5];
            let got = timeout(Duration::from_secs(9), user.read_exact(&mut buf)).await;
            matches!(got, Ok(Ok(_))) && &buf == b"hello"
        });
    }
    let answered = users.join_all().await.into_iter().filter(|ok| *ok).count();
    assert_eq!(answered, 100);
}

#[tokio::test]
async fn two_peers_serve_their_own_reverse_links_at_the_same_time() {
    let server = TestServer::start().await;
    let mut alice = server.dial(&server.control, &server.alice).await;
    let mut bob = server.dial(&server.control, &server.bob).await;
    sleep(Duration::from_millis(200)).await;

    // Interleaved, so a request going to the wrong peer would show up.
    for _ in 0..3 {
        let _user_b = user_on(&server.link_b).await;
        let _user_a = server.user_on_link_a().await;
        let for_bob = next_stream_id_on(&mut bob, "b").await;
        let for_alice = next_stream_id_on(&mut alice, "a").await;
        for (key, link, id) in [(&server.bob, "b", for_bob), (&server.alice, "a", for_alice)] {
            let mut tunnel = server.claim(key, link, id).await;
            let mut buf = [0u8; 5];
            timeout(SOON, tunnel.read_exact(&mut buf))
                .await
                .expect("the claimed stream should answer")
                .unwrap();
            assert_eq!(&buf, b"hello");
        }
    }
}

#[tokio::test]
async fn a_request_waits_for_a_peer_that_may_use_the_link() {
    let server = TestServer::start().await;
    let mut alice = server.dial(&server.control, &server.alice).await;
    sleep(Duration::from_millis(200)).await;

    let _user = user_on(&server.link_b).await;
    let heard = timeout(
        Duration::from_secs(1),
        framing::recv_json::<ControlMessage>(&mut alice),
    )
    .await;
    assert!(
        heard.is_err(),
        "alice must not hear about link b: {heard:?}"
    );

    // Bob comes online while the user is still waiting.
    let mut bob = server.dial(&server.control, &server.bob).await;
    next_stream_id_on(&mut bob, "b").await;
}

#[tokio::test]
async fn one_peer_leaving_does_not_disturb_another() {
    let server = TestServer::start().await;
    let mut alice = server.dial(&server.control, &server.alice).await;
    let bob = server.dial(&server.control, &server.bob).await;
    sleep(Duration::from_millis(200)).await;
    drop(bob);
    sleep(Duration::from_millis(200)).await;

    let _user = server.user_on_link_a().await;
    next_stream_id(&mut alice).await;
}
