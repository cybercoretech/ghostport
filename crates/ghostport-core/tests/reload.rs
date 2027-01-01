//! Applying an edited config to running daemons. Real server and client
//! tasks over loopback, each with its own config file on disk.

use ghostport_core::config::{Config, LinkConfig, LinkMode, PeerConfig, Role, Transport};
use ghostport_core::{client, ipc, keys, peermatch, reload, server, stats};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const SOON: Duration = Duration::from_secs(5);

/// Below the range the system picks outgoing ports from, and apart from
/// the ones `control_sessions.rs` uses. Each is handed out once.
fn free_addr() -> String {
    static NEXT_PORT: AtomicU16 = AtomicU16::new(23000);
    loop {
        let addr = format!("127.0.0.1:{}", NEXT_PORT.fetch_add(1, Ordering::Relaxed));
        if std::net::TcpListener::bind(&addr).is_ok() {
            return addr;
        }
    }
}

fn link(id: &str, mode: LinkMode, listen: Option<&str>, target: Option<&str>) -> LinkConfig {
    LinkConfig {
        id: id.to_string(),
        mode,
        transport: Transport::Tcp,
        listen: listen.map(str::to_string),
        target: target.map(str::to_string),
    }
}

/// A service that greets each connection with `tag`, then echoes.
async fn service(tag: u8) -> String {
    let addr = free_addr();
    let listener = TcpListener::bind(&addr).await.unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = conn.write_all(&[tag]).await;
                let (mut read, mut write) = conn.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    addr
}

/// Connects to a link and returns the greeting of whatever answered.
async fn open(addr: &str) -> Option<(TcpStream, u8)> {
    let mut conn = TcpStream::connect(addr).await.ok()?;
    let tag = timeout(SOON, conn.read_u8()).await.ok()?.ok()?;
    Some((conn, tag))
}

async fn assert_still_open(conn: &mut TcpStream) {
    conn.write_all(b"z").await.unwrap();
    let echoed = timeout(SOON, conn.read_u8()).await.expect("no echo");
    assert_eq!(echoed.unwrap(), b'z');
}

async fn assert_closed(conn: &mut TcpStream) {
    let end = timeout(SOON, conn.read_u8()).await;
    assert!(end.expect("connection should have been closed").is_err());
}

/// One running daemon and the config file it reloads from.
struct Daemon {
    config: Config,
    path: PathBuf,
    socket: PathBuf,
}

impl Daemon {
    async fn start(config: Config, private_key: Vec<u8>) -> Self {
        let name = format!("ghostport-reload-{}", free_addr().replace(':', "-"));
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let (path, socket) = (dir.join("config.toml"), dir.join("status.sock"));
        config.save(&path).unwrap();
        let state = Arc::new(stats::SharedState::new(&config));
        let private_key = Arc::new(private_key);
        let (run_config, run_path, socket_path) =
            (Arc::new(config.clone()), path.clone(), socket.clone());
        match config.role {
            Role::Server => {
                let ctx = server::Context {
                    peers: Arc::new(peermatch::resolve_peers(&config.peers).unwrap()),
                    config: run_config,
                    private_key,
                    state,
                    socket_path,
                };
                tokio::spawn(server::run_reloadable(ctx, run_path));
            }
            Role::Client => {
                let key = config.peer_public_key.as_deref().unwrap();
                let ctx = client::Context {
                    peer_public_key: Arc::new(keys::decode_public_key(key).unwrap()),
                    config: run_config,
                    private_key,
                    state,
                    socket_path,
                };
                tokio::spawn(client::run_reloadable(ctx, run_path));
            }
        }
        sleep(Duration::from_millis(300)).await; // let the listeners bind
        Self {
            config,
            path,
            socket,
        }
    }

    /// Saves the edited config, then asks the daemon to apply it.
    async fn reload(&self) -> Result<String, String> {
        self.config.save(&self.path).unwrap();
        reload::request(&self.socket).await
    }

    async fn status(&self) -> stats::StatusSnapshot {
        ipc::query_status(&self.socket).await.unwrap()
    }
}

struct Identity {
    name: &'static str,
    keys: keys::Keypair,
}

struct Network {
    server: Daemon,
    server_key: String,
}

impl Network {
    /// A server that lets every one of `peers` use every one of `links`.
    async fn start(peers: &[&Identity], links: Vec<LinkConfig>) -> Self {
        let server_keys = keys::generate();
        let ids: Vec<String> = links.iter().map(|l| l.id.clone()).collect();
        let config = Config {
            role: Role::Server,
            private_key_path: PathBuf::new(),
            peer_public_key: None,
            peers: peers
                .iter()
                .map(|p| PeerConfig {
                    name: p.name.to_string(),
                    public_key: keys::encode_public_key(&p.keys.public),
                    links: ids.clone(),
                })
                .collect(),
            listen_control: Some(free_addr()),
            listen_data: Some(free_addr()),
            listen_udp: None,
            server_control_addr: None,
            server_data_addr: None,
            server_udp_addr: None,
            links,
        };
        Self {
            server_key: keys::encode_public_key(&server_keys.public),
            server: Daemon::start(config, server_keys.private).await,
        }
    }

    async fn client(&self, who: &Identity, links: Vec<LinkConfig>) -> Daemon {
        let config = Config {
            role: Role::Client,
            private_key_path: PathBuf::new(),
            peer_public_key: Some(self.server_key.clone()),
            peers: vec![],
            listen_control: None,
            listen_data: None,
            listen_udp: None,
            server_control_addr: self.server.config.listen_control.clone(),
            server_data_addr: self.server.config.listen_data.clone(),
            server_udp_addr: None,
            links,
        };
        Daemon::start(config, who.keys.private.clone()).await
    }
}

fn identity(name: &'static str) -> Identity {
    Identity {
        name,
        keys: keys::generate(),
    }
}

use LinkMode::{Forward, Reverse};

#[tokio::test]
async fn adding_a_link_leaves_open_connections_alone() {
    let alice = identity("alice");
    let (one, two) = (service(b'1').await, service(b'2').await);
    let (at_one, at_two) = (free_addr(), free_addr());
    let mut net = Network::start(&[&alice], vec![link("one", Forward, None, Some(&one))]).await;
    let mut client = net
        .client(&alice, vec![link("one", Forward, Some(&at_one), None)])
        .await;
    let (mut before, _) = open(&at_one).await.unwrap();

    let server = &mut net.server;
    server
        .config
        .links
        .push(link("two", Forward, None, Some(&two)));
    server.config.peers[0].links.push("two".to_string());
    let told = server.reload().await.unwrap();
    assert!(told.contains("two") && !told.contains("one"), "{told}");
    client
        .config
        .links
        .push(link("two", Forward, Some(&at_two), None));
    client.reload().await.unwrap();

    assert_eq!(open(&at_two).await.unwrap().1, b'2');
    assert_still_open(&mut before).await;
    let listed: Vec<(String, u64)> = client
        .status()
        .await
        .links
        .into_iter()
        .map(|l| (l.id, l.total_streams))
        .collect();
    assert_eq!(listed, [("one".to_string(), 1), ("two".to_string(), 1)]);
}

#[tokio::test]
async fn a_changed_or_removed_link_closes_only_its_own_connections() {
    let alice = identity("alice");
    let (one, two, other) = (
        service(b'1').await,
        service(b'2').await,
        service(b'3').await,
    );
    let at: Vec<String> = (0..3).map(|_| free_addr()).collect();
    let mut net = Network::start(
        &[&alice],
        vec![
            link("one", Forward, None, Some(&one)),
            link("two", Forward, None, Some(&two)),
            link("keep", Forward, None, Some(&two)),
        ],
    )
    .await;
    let _client = net
        .client(
            &alice,
            vec![
                link("one", Forward, Some(&at[0]), None),
                link("two", Forward, Some(&at[1]), None),
                link("keep", Forward, Some(&at[2]), None),
            ],
        )
        .await;
    let (mut on_one, _) = open(&at[0]).await.unwrap();
    let (mut on_two, _) = open(&at[1]).await.unwrap();
    let (mut on_keep, _) = open(&at[2]).await.unwrap();

    let config = &mut net.server.config;
    config.links[0].target = Some(other);
    config.links.remove(1);
    config.peers[0].links.retain(|id| id != "two");
    net.server.reload().await.unwrap();

    assert_closed(&mut on_one).await;
    assert_closed(&mut on_two).await;
    assert_still_open(&mut on_keep).await;
    assert_eq!(open(&at[0]).await.unwrap().1, b'3', "the new target");
    assert!(open(&at[1]).await.is_none(), "the removed link");
    sleep(Duration::from_millis(100)).await;
    let snapshot = net.server.status().await;
    let active: Vec<(&str, u64)> = snapshot
        .links
        .iter()
        .map(|l| (l.id.as_str(), l.active_streams))
        .collect();
    assert_eq!(active, [("one", 0), ("keep", 1)]);
}

#[tokio::test]
async fn a_removed_peer_is_cut_off_at_once_and_the_rest_stay() {
    let (alice, bob) = (identity("alice"), identity("bob"));
    let target = service(b'1').await;
    let (at_alice, at_bob) = (free_addr(), free_addr());
    let mut net = Network::start(
        &[&alice, &bob],
        vec![link("one", Forward, None, Some(&target))],
    )
    .await;
    let _a = net
        .client(&alice, vec![link("one", Forward, Some(&at_alice), None)])
        .await;
    let _b = net
        .client(&bob, vec![link("one", Forward, Some(&at_bob), None)])
        .await;
    let (mut from_alice, _) = open(&at_alice).await.unwrap();
    let (mut from_bob, _) = open(&at_bob).await.unwrap();
    assert_eq!(net.server.status().await.control_sessions.len(), 2);

    net.server.config.peers.remove(1);
    let told = net.server.reload().await.unwrap();
    assert!(told.contains("bob"), "{told}");

    assert_closed(&mut from_bob).await;
    assert!(open(&at_bob).await.is_none(), "bob must not get back in");
    assert_still_open(&mut from_alice).await;
    let online: Vec<Option<String>> = net
        .server
        .status()
        .await
        .control_sessions
        .into_iter()
        .map(|s| s.peer_name)
        .collect();
    assert_eq!(online, [Some("alice".to_string())]);
}

#[tokio::test]
async fn losing_access_to_a_link_closes_that_peers_connections_on_it() {
    let (alice, bob) = (identity("alice"), identity("bob"));
    let target = service(b'1').await;
    let (at_alice, at_bob) = (free_addr(), free_addr());
    let mut net = Network::start(
        &[&alice, &bob],
        vec![link("one", Forward, None, Some(&target))],
    )
    .await;
    let _a = net
        .client(&alice, vec![link("one", Forward, Some(&at_alice), None)])
        .await;
    let _b = net
        .client(&bob, vec![link("one", Forward, Some(&at_bob), None)])
        .await;
    let (mut from_alice, _) = open(&at_alice).await.unwrap();
    let (mut from_bob, _) = open(&at_bob).await.unwrap();

    net.server.config.peers[1].links.clear();
    net.server.reload().await.unwrap();

    assert_closed(&mut from_bob).await;
    assert!(open(&at_bob).await.is_none());
    assert_still_open(&mut from_alice).await;
    assert_eq!(net.server.status().await.control_sessions.len(), 2);
}

#[tokio::test]
async fn a_connected_client_can_serve_a_reverse_link_added_later() {
    let alice = identity("alice");
    let target = service(b'r').await;
    let public = free_addr();
    let mut net = Network::start(&[&alice], vec![]).await;
    let _client = net
        .client(&alice, vec![link("rev", Reverse, None, Some(&target))])
        .await;

    let server = &mut net.server;
    server
        .config
        .links
        .push(link("rev", Reverse, Some(&public), None));
    server.config.peers[0].links.push("rev".to_string());
    server.reload().await.unwrap();
    let (mut conn, tag) = open(&public).await.expect("the new link should answer");
    assert_eq!(tag, b'r');

    server.config.links.clear();
    server.config.peers[0].links.clear();
    server.reload().await.unwrap();
    assert_closed(&mut conn).await;
    assert!(
        TcpStream::connect(&public).await.is_err(),
        "the port should be closed"
    );
}

#[tokio::test]
async fn two_links_can_swap_ports() {
    let alice = identity("alice");
    let (one, two) = (service(b'1').await, service(b'2').await);
    let (a, b) = (free_addr(), free_addr());
    let net = Network::start(
        &[&alice],
        vec![
            link("one", Forward, None, Some(&one)),
            link("two", Forward, None, Some(&two)),
        ],
    )
    .await;
    let mut client = net
        .client(
            &alice,
            vec![
                link("one", Forward, Some(&a), None),
                link("two", Forward, Some(&b), None),
            ],
        )
        .await;
    assert_eq!(open(&a).await.unwrap().1, b'1');

    client.config.links[0].listen = Some(b.clone());
    client.config.links[1].listen = Some(a.clone());
    client.reload().await.unwrap();
    assert_eq!(open(&a).await.unwrap().1, b'2');
    assert_eq!(open(&b).await.unwrap().1, b'1');
}

#[tokio::test]
async fn a_reload_that_cannot_be_applied_changes_nothing() {
    let alice = identity("alice");
    let (one, two) = (service(b'1').await, service(b'2').await);
    let (at_one, at_two, taken) = (free_addr(), free_addr(), free_addr());
    let net = Network::start(
        &[&alice],
        vec![
            link("one", Forward, None, Some(&one)),
            link("two", Forward, None, Some(&two)),
        ],
    )
    .await;
    let mut client = net
        .client(&alice, vec![link("one", Forward, Some(&at_one), None)])
        .await;
    let (mut before, _) = open(&at_one).await.unwrap();
    let _holder = TcpListener::bind(&taken).await.unwrap();
    let good = client.config.clone();

    // A port something else has, next to a link that would have worked.
    client.config.links = vec![
        link("two", Forward, Some(&at_two), None),
        link("one", Forward, Some(&taken), None),
    ];
    let refused = client.reload().await.unwrap_err();
    assert!(refused.contains(&taken), "{refused}");

    // Two links on one port.
    client.config.links = vec![
        link("one", Forward, Some(&at_one), None),
        link("two", Forward, Some(&at_one), None),
    ];
    let refused = client.reload().await.unwrap_err();
    assert!(refused.contains(&at_one), "{refused}");

    // A setting that only takes effect at startup, next to a link change.
    client.config = good.clone();
    client.config.server_data_addr = Some(free_addr());
    client.config.links.clear();
    let refused = client.reload().await.unwrap_err();
    assert!(
        refused.contains("server_data_addr") && refused.contains("restart"),
        "{refused}"
    );

    // Files that don't load, or load but aren't valid.
    for text in [
        "links = nonsense",
        "role = \"client\"\nprivate_key_path = \"\"",
    ] {
        std::fs::write(&client.path, text).unwrap();
        reload::request(&client.socket).await.unwrap_err();
    }

    assert_still_open(&mut before).await;
    assert_eq!(open(&at_one).await.unwrap().1, b'1');
    assert!(TcpStream::connect(&at_two).await.is_err());
    assert_eq!(client.status().await.links.len(), 1);

    client.config = good;
    let told = client.reload().await.unwrap();
    assert!(told.contains("nothing"), "{told}");
    assert_still_open(&mut before).await;
}

#[tokio::test]
async fn a_port_that_was_taken_at_startup_opens_on_reload() {
    let alice = identity("alice");
    let one = service(b'1').await;
    let at_one = free_addr();
    let holder = TcpListener::bind(&at_one).await.unwrap();
    let net = Network::start(&[&alice], vec![link("one", Forward, None, Some(&one))]).await;
    let client = net
        .client(&alice, vec![link("one", Forward, Some(&at_one), None)])
        .await;
    drop(holder);

    let told = client.reload().await.unwrap();
    assert!(told.contains(&at_one), "{told}");
    assert_eq!(open(&at_one).await.unwrap().1, b'1');
}

#[tokio::test]
async fn asking_when_nothing_is_running_says_so() {
    let nowhere = std::env::temp_dir().join("ghostport-reload-nothing-here.sock");
    let refused = reload::request(&nowhere).await.unwrap_err();
    assert!(refused.contains("running"), "{refused}");
}
