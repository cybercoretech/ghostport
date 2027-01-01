//! Server role: always reachable, always accepts both the control
//! connection and every data-tunnel connection. Never dials the peer
//! itself — that asymmetry is what lets the client work from behind
//! NAT/unpredictable networks (it only ever needs to make outbound
//! connections, never accept one).
//!
//! Only one control session is active at a time. A peer that reconnects
//! replaces its own earlier session once it proves it's live; a
//! different peer waits until the active session ends.

use crate::config::{Config, LinkMode, Transport};
use crate::peermatch::{self, ResolvedPeer};
use crate::protocol::{ControlMessage, StreamHello, CONTROL_IDLE_TIMEOUT};
use crate::ratelimit::HandshakeLimiter;
use crate::stats::SharedState;
use crate::{framing, ipc, relay, theme};
use snowstorm::NoiseStream;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, OwnedSemaphorePermit};

/// How long a handshake attempt (Noise handshake, or the underlying TCP
/// connect for the client) is allowed to sit before it's abandoned. A
/// peer that opens a connection and never sends a byte would otherwise
/// hold the handshake — and its task — open indefinitely.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a data connection is given to send its `StreamHello` after
/// the Noise handshake completes, before it's abandoned. Without this,
/// a peer that authenticates and then goes silent — deliberately or
/// not — holds the connection (and its task) open forever, since
/// nothing else ever times out this phase.
const STREAM_HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a new control connection has to send its first message when
/// another session is already active. Clients older than v0.1.3 send
/// their first ping 15s after connecting.
const CONTROL_PROOF_TIMEOUT: Duration = Duration::from_secs(20);

/// How long a connection on a `reverse`-mode link waits for the client
/// to claim it.
const PENDING_STREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Most connections that may wait for the client at once, across all
/// links. Anyone who can reach a reverse link's port can open one.
const MAX_PENDING_STREAMS: usize = 256;

/// Streams accepted on a `reverse`-mode link's listener, waiting to be
/// claimed by a data-tunnel connection the client dials in response to
/// the `OpenStream` signal. Removed either when claimed, or by the
/// per-entry timeout in `spawn_reverse_listener` if the client never
/// answers (e.g. it's offline). Each entry keeps the id of the link it
/// arrived on, so a peer can't claim a stream from a link it isn't
/// allowed to use.
type PendingStreams = Arc<Mutex<HashMap<u64, (String, TcpStream)>>>;

/// Everything one running server instance needs, shared (via `Arc`)
/// across its listener/accept tasks.
pub struct Context {
    /// The loaded, validated config for this instance.
    pub config: Arc<Config>,
    /// This instance's own static Noise private key.
    pub private_key: Arc<Vec<u8>>,
    /// Every client identity this server accepts. `Noise_KK` needs the
    /// correct remote static key loaded before a handshake message can
    /// be processed at all, so with more than one entry the server
    /// tries each in turn against the incoming handshake (see
    /// `peermatch::match_peer`) rather than learning the identity
    /// mid-handshake the way `IK`/`XX` would.
    pub peers: Arc<Vec<ResolvedPeer>>,
    /// Live link/control-connection counters, shared with the status
    /// IPC socket.
    pub state: Arc<SharedState>,
    /// Where this instance's status IPC socket lives. Not always the
    /// default — running both roles on one machine (e.g. a local demo)
    /// needs two distinct paths, since two daemons can't share one
    /// socket file.
    pub socket_path: PathBuf,
}

/// Runs the server role: a reverse-mode listener for each configured
/// reverse link, the status IPC server, and the control/data accept
/// loops. Runs until the process exits, or returns an error right away
/// if the control or data port can't be opened.
pub async fn run(ctx: Context) -> std::io::Result<()> {
    let listen_control = ctx
        .config
        .listen_control
        .clone()
        .expect("validated: server role requires listen_control");
    let listen_data = ctx
        .config
        .listen_data
        .clone()
        .expect("validated: server role requires listen_data");

    let control_listener = bind_channel("control", &listen_control).await?;
    let data_listener = bind_channel("data", &listen_data).await?;

    let pending: PendingStreams = Arc::new(Mutex::new(HashMap::new()));
    let next_stream_id = Arc::new(AtomicU64::new(1));
    let (open_stream_tx, open_stream_rx) = mpsc::channel::<ControlMessage>(32);
    let limiter = HandshakeLimiter::new();

    for link in &ctx.config.links {
        if link.transport != Transport::Tcp {
            // Not this loop's concern — see the matching comment in
            // client.rs. UDP forward links need no per-link listener
            // here at all (the server side of a forward link only ever
            // dials `target`, on an already-accepted data connection).
            continue;
        }
        if link.mode == LinkMode::Reverse {
            let listen_addr = link
                .listen
                .clone()
                .expect("validated: reverse link on server requires listen");
            tokio::spawn(spawn_reverse_listener(
                link.id.clone(),
                listen_addr,
                pending.clone(),
                next_stream_id.clone(),
                open_stream_tx.clone(),
            ));
        }
    }

    let ipc_task = tokio::spawn(ipc::run_ipc_server(
        ctx.state.clone(),
        ctx.config.clone(),
        ctx.socket_path.clone(),
    ));

    let ctx_data = Arc::new(ctx);
    let ctx_control = ctx_data.clone();
    let pending_control = pending.clone();
    let pending_data = pending;

    let control_limiter = limiter.clone();
    let data_limiter = limiter;
    let control_task = tokio::spawn(async move {
        run_control_accept_loop(
            ctx_control,
            control_listener,
            open_stream_rx,
            pending_control,
            control_limiter,
        )
        .await
    });
    let data_task = tokio::spawn(async move {
        run_data_accept_loop(ctx_data, data_listener, pending_data, data_limiter).await
    });

    let _ = tokio::join!(control_task, data_task, ipc_task);
    Ok(())
}

async fn bind_channel(name: &str, addr: &str) -> std::io::Result<TcpListener> {
    let listener = TcpListener::bind(addr).await.map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("failed to open the {name} port {addr}: {e}"),
        )
    })?;
    println!(
        "ghostport: {}",
        theme::ok(&format!("{name} channel listening on {addr}"))
    );
    Ok(listener)
}

async fn spawn_reverse_listener(
    link_id: String,
    listen_addr: String,
    pending: PendingStreams,
    next_stream_id: Arc<AtomicU64>,
    open_stream_tx: mpsc::Sender<ControlMessage>,
) {
    let listener = match TcpListener::bind(&listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "ghostport: [{}] {}",
                theme::accent(&link_id),
                theme::err(&format!("failed to bind {listen_addr}: {e}"))
            );
            return;
        }
    };
    println!(
        "ghostport: [{}] {}",
        theme::accent(&link_id),
        theme::ok(&format!("listening on {listen_addr} (reverse)"))
    );

    loop {
        let (external_conn, peer_addr) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "ghostport: [{}] {}",
                    theme::accent(&link_id),
                    theme::err(&format!("accept failed: {e}"))
                );
                continue;
            }
        };
        let stream_id = next_stream_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut pending = pending.lock().await;
            if pending.len() >= MAX_PENDING_STREAMS {
                eprintln!(
                    "ghostport: [{}] {}",
                    theme::accent(&link_id),
                    theme::warn(&format!(
                        "{peer_addr}: too many connections already waiting for the client, dropping"
                    ))
                );
                continue;
            }
            pending.insert(stream_id, (link_id.clone(), external_conn));
        }

        // One task per connection, so its deadline runs from the moment
        // it was accepted even when nothing is reading `open_stream_rx`.
        let link_id = link_id.clone();
        let pending = pending.clone();
        let open_stream_tx = open_stream_tx.clone();
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + PENDING_STREAM_TIMEOUT;
            let request = ControlMessage::OpenStream {
                link_id: link_id.clone(),
                stream_id,
            };
            let _ = tokio::time::timeout_at(deadline, open_stream_tx.send(request)).await;
            tokio::time::sleep_until(deadline).await;
            if pending.lock().await.remove(&stream_id).is_some() {
                eprintln!(
                    "ghostport: [{}] {}",
                    theme::accent(&link_id),
                    theme::warn(&format!(
                        "stream {stream_id} timed out waiting for the client to respond (offline?)"
                    ))
                );
            }
        });
    }
}

/// A connection that's completed its Noise handshake, handed from the
/// acceptor task to the session processor below, along with which
/// configured peer it matched.
type AuthenticatedControlConn = (NoiseStream<TcpStream>, std::net::SocketAddr, String);

async fn run_control_accept_loop(
    ctx: Arc<Context>,
    listener: TcpListener,
    mut open_stream_rx: mpsc::Receiver<ControlMessage>,
    pending: PendingStreams,
    limiter: Arc<HandshakeLimiter>,
) {
    // Accepting and handshaking happen in their own spawned task per
    // connection rather than inline in this loop -- a connection that
    // opens a socket and never sends a byte would otherwise hold up
    // *every* subsequent accept (including the real peer's) for up to
    // HANDSHAKE_TIMEOUT each time, since a naive single loop can't move
    // on to accept() again until the current handshake attempt resolves.
    // The rate limiter above only has teeth if bogus connections can't
    // starve it of the chance to even run. Sessions themselves are still
    // processed strictly one at a time below.
    let (authenticated_tx, mut authenticated_rx) = mpsc::channel::<AuthenticatedControlConn>(4);
    let accept_ctx = ctx.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, peer_addr) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!(
                        "ghostport: {}",
                        theme::err(&format!("control accept failed: {e}"))
                    );
                    continue;
                }
            };

            let Some(permit) = limiter.try_acquire(peer_addr.ip()).await else {
                eprintln!(
                    "ghostport: {}",
                    theme::warn(&format!(
                        "control: rejected {peer_addr} (too many recent handshake attempts)"
                    ))
                );
                continue;
            };

            let authenticated_tx = authenticated_tx.clone();
            let limiter = limiter.clone();
            let private_key = accept_ctx.private_key.clone();
            let peers = accept_ctx.peers.clone();
            tokio::spawn(async move {
                let mut tcp = tcp;
                let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                    let (peer_index, state) = peermatch::match_peer(&mut tcp, &private_key, &peers)
                        .await
                        .map_err(|e| e.to_string())?;
                    let stream = NoiseStream::handshake(tcp, state)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok::<_, String>((stream, peer_index))
                })
                .await;
                drop(permit);
                match result {
                    Ok(Ok((stream, peer_index))) => {
                        // An authenticated peer's handshake does not count against its budget.
                        limiter.forgive(peer_addr.ip()).await;
                        let _ = authenticated_tx
                            .send((stream, peer_addr, peers[peer_index].name.clone()))
                            .await;
                    }
                    Ok(Err(e)) => {
                        eprintln!(
                            "ghostport: {}",
                            theme::err(&format!("control: handshake with {peer_addr} failed: {e}"))
                        );
                    }
                    Err(_) => {
                        eprintln!(
                            "ghostport: {}",
                            theme::warn(&format!("control: handshake with {peer_addr} timed out"))
                        );
                    }
                }
            });
        }
    });

    let (proven_tx, mut proven_rx) = mpsc::channel::<AuthenticatedControlConn>(4);
    let mut waiting: VecDeque<AuthenticatedControlConn> = VecDeque::new();
    loop {
        let (noise_stream, peer_addr, peer_name) = match waiting.pop_front() {
            Some(conn) => conn,
            None => tokio::select! {
                Some(conn) = authenticated_rx.recv() => conn,
                Some(conn) = proven_rx.recv() => conn,
                else => return,
            },
        };
        println!(
            "ghostport: {}",
            theme::ok(&format!(
                "control channel connected from {peer_addr} (peer \"{peer_name}\")"
            ))
        );
        ctx.state
            .control
            .set_connected(peer_addr.to_string(), Some(peer_name.clone()));

        let (mut read_half, mut write_half) = tokio::io::split(noise_stream);
        {
            let session = run_control_session(
                &mut read_half,
                &mut write_half,
                &mut open_stream_rx,
                &pending,
            );
            tokio::pin!(session);
            loop {
                tokio::select! {
                    () = &mut session => break,
                    Some(conn) = authenticated_rx.recv() => {
                        tokio::spawn(prove_control_conn(conn, proven_tx.clone()));
                    }
                    Some(conn) = proven_rx.recv() => {
                        waiting.retain(|(_, _, name)| *name != conn.2);
                        if conn.2 == peer_name {
                            waiting.push_front(conn);
                            break;
                        }
                        waiting.push_back(conn);
                    }
                }
            }
        }
        ctx.state.control.set_disconnected();
        println!(
            "ghostport: {}",
            theme::warn(&format!(
                "control channel disconnected from {peer_addr}, awaiting reconnect"
            ))
        );
    }
}

/// Waits for a newly connected control session to send a valid message,
/// answers it, then hands the session over. A handshake alone isn't
/// proof of a live peer: `Noise_KK`'s first message can be recorded and
/// replayed, and the responder finishes its side without hearing back.
/// Only used while another session is active, so a replay can't
/// displace a working one.
async fn prove_control_conn(
    mut conn: AuthenticatedControlConn,
    proven_tx: mpsc::Sender<AuthenticatedControlConn>,
) {
    let first = tokio::time::timeout(
        CONTROL_PROOF_TIMEOUT,
        framing::recv_json::<ControlMessage>(&mut conn.0),
    )
    .await;
    if !matches!(first, Ok(Ok(ControlMessage::Ping))) {
        return;
    }
    if framing::send_json(&mut conn.0, &ControlMessage::Pong)
        .await
        .is_ok()
    {
        let _ = proven_tx.send(conn).await;
    }
}

/// Runs one control session until it fails or goes silent for
/// [`CONTROL_IDLE_TIMEOUT`]. Reading and writing are separate loops
/// because `recv_json` can't be safely cancelled partway through a
/// message, which a single `select!` over both would do.
async fn run_control_session(
    read_half: &mut ReadHalf<NoiseStream<TcpStream>>,
    write_half: &mut WriteHalf<NoiseStream<TcpStream>>,
    open_stream_rx: &mut mpsc::Receiver<ControlMessage>,
    pending: &PendingStreams,
) {
    let (ping_tx, mut ping_rx) = mpsc::channel::<()>(1);
    let read = async {
        while let Ok(Ok(msg)) = tokio::time::timeout(
            CONTROL_IDLE_TIMEOUT,
            framing::recv_json::<ControlMessage>(read_half),
        )
        .await
        {
            // Pong/OpenStream aren't expected from the client; ignore rather than error.
            if matches!(msg, ControlMessage::Ping) {
                // Full means a Pong is already on its way.
                let _ = ping_tx.try_send(());
            }
        }
    };
    let write = async {
        loop {
            let msg = tokio::select! {
                Some(()) = ping_rx.recv() => ControlMessage::Pong,
                Some(msg) = open_stream_rx.recv() => msg,
                else => return,
            };
            // Queued while no client was online, and since timed out.
            if let ControlMessage::OpenStream { stream_id, .. } = &msg {
                if !pending.lock().await.contains_key(stream_id) {
                    continue;
                }
            }
            if framing::send_json(write_half, &msg).await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        () = read => {}
        () = write => {}
    }
}

async fn run_data_accept_loop(
    ctx: Arc<Context>,
    listener: TcpListener,
    pending: PendingStreams,
    limiter: Arc<HandshakeLimiter>,
) {
    loop {
        let (tcp, peer_addr) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "ghostport: {}",
                    theme::err(&format!("data accept failed: {e}"))
                );
                continue;
            }
        };

        let Some(permit) = limiter.try_acquire(peer_addr.ip()).await else {
            eprintln!(
                "ghostport: {}",
                theme::warn(&format!(
                    "data: rejected {peer_addr} (too many recent handshake attempts)"
                ))
            );
            continue;
        };

        let ctx = ctx.clone();
        let pending = pending.clone();
        let limiter = limiter.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_data_connection(ctx, tcp, pending, permit, limiter).await {
                eprintln!(
                    "ghostport: {}",
                    theme::err(&format!("data connection from {peer_addr}: {e}"))
                );
            }
        });
    }
}

async fn handle_data_connection(
    ctx: Arc<Context>,
    mut tcp: TcpStream,
    pending: PendingStreams,
    permit: OwnedSemaphorePermit,
    limiter: Arc<HandshakeLimiter>,
) -> std::io::Result<()> {
    let peer_ip = tcp.peer_addr()?.ip();
    let (peer_index, mut tunnel) = match tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let (peer_index, state) = peermatch::match_peer(&mut tcp, &ctx.private_key, &ctx.peers)
            .await
            .map_err(|e| e.to_string())?;
        let stream = NoiseStream::handshake(tcp, state)
            .await
            .map_err(|e| e.to_string())?;
        Ok::<_, String>((peer_index, stream))
    })
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return Err(std::io::Error::other(e)),
        Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "handshake timed out",
            ))
        }
    };
    drop(permit);
    // Authenticated: this stream's handshake does not count against the peer's budget.
    limiter.forgive(peer_ip).await;
    let matched_peer = &ctx.peers[peer_index];
    let hello: StreamHello =
        match tokio::time::timeout(STREAM_HELLO_TIMEOUT, framing::recv_json(&mut tunnel)).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "peer completed the handshake but never sent a StreamHello",
                ))
            }
        };

    if !matched_peer.links.contains(&hello.link_id) {
        return Err(std::io::Error::other(format!(
            "peer \"{}\" is not authorized for link \"{}\"",
            matched_peer.name, hello.link_id
        )));
    }

    let Some(link) = ctx.config.links.iter().find(|l| l.id == hello.link_id) else {
        return Err(std::io::Error::other(format!(
            "unknown link id \"{}\"",
            hello.link_id
        )));
    };

    if link.transport != Transport::Tcp {
        return Err(std::io::Error::other(format!(
            "link \"{}\" isn't a TCP link (nothing should ever dial the TCP data channel for it)",
            link.id
        )));
    }

    let stats = ctx
        .state
        .links
        .get(&link.id)
        .expect("state's link map is built from this same config");

    match (link.mode, hello.stream_id) {
        (LinkMode::Forward, None) => {
            let target = link
                .target
                .clone()
                .expect("validated: forward link on server has target");
            let target_conn = TcpStream::connect(&target).await?;
            relay::relay(&link.id, stats, tunnel, target_conn).await;
            Ok(())
        }
        (LinkMode::Reverse, Some(stream_id)) => {
            let claimed = {
                let mut pending = pending.lock().await;
                match pending.get(&stream_id) {
                    Some((owner, _)) if *owner == link.id => pending.remove(&stream_id),
                    _ => None,
                }
            };
            let Some((_, external_conn)) = claimed else {
                return Err(std::io::Error::other(format!(
                    "stream {stream_id} for link \"{}\" is unknown or already timed out",
                    link.id
                )));
            };
            relay::relay(&link.id, stats, tunnel, external_conn).await;
            Ok(())
        }
        _ => Err(std::io::Error::other(format!(
            "link \"{}\" mode/stream_id mismatch (protocol error)",
            link.id
        ))),
    }
}
