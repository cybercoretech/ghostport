//! Server role: always reachable, always accepts both the control
//! connection and every data-tunnel connection. Never dials the peer
//! itself — that asymmetry is what lets the client work from behind
//! NAT/unpredictable networks (it only ever needs to make outbound
//! connections, never accept one).
//!
//! Each peer has its own control session, so several can serve their
//! reverse links at the same time. A peer that reconnects replaces its
//! own earlier session once it proves it's live.

use crate::config::{Config, LinkMode, Transport};
use crate::live::{Listeners, Live};
use crate::peermatch::{self, ResolvedPeer};
use crate::protocol::{ControlMessage, StreamHello, CONTROL_IDLE_TIMEOUT};
use crate::ratelimit::HandshakeLimiter;
use crate::stats::SharedState;
use crate::{framing, ipc, relay, theme};
use snowstorm::NoiseStream;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex, OwnedSemaphorePermit};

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
/// the same peer already has a session. Clients older than v0.1.3 send
/// their first ping 15s after connecting.
const CONTROL_PROOF_TIMEOUT: Duration = Duration::from_secs(20);

/// How long a connection on a `reverse`-mode link waits for the client
/// to claim it.
const PENDING_STREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Most connections that may wait for the client at once, across all
/// links. Anyone who can reach a reverse link's port can open one.
const MAX_PENDING_STREAMS: usize = 256;

/// One connection accepted on a `reverse`-mode link's listener.
struct PendingStream {
    /// The link it arrived on, so a peer can't claim a stream from a
    /// link it isn't allowed to use.
    link_id: String,
    conn: TcpStream,
    /// Whether a control session has already been asked to fetch it.
    requested: bool,
}

/// Streams waiting to be claimed by a data-tunnel connection the client
/// dials in response to an `OpenStream` signal. Removed either when
/// claimed, or by the per-entry timeout in `run_reverse_listener` if
/// no client answers (e.g. it's offline).
struct PendingStreams {
    streams: Mutex<HashMap<u64, PendingStream>>,
    /// Wakes every control session to look for a request it can serve.
    added: watch::Sender<()>,
}

impl PendingStreams {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            streams: Mutex::new(HashMap::new()),
            added: watch::Sender::new(()),
        })
    }

    /// Adds a stream, or returns `false` if too many are already waiting.
    async fn add(&self, stream_id: u64, link_id: String, conn: TcpStream) -> bool {
        let mut streams = self.streams.lock().await;
        if streams.len() >= MAX_PENDING_STREAMS {
            return false;
        }
        let stream = PendingStream {
            link_id,
            conn,
            requested: false,
        };
        streams.insert(stream_id, stream);
        drop(streams);
        self.added.send_replace(());
        true
    }

    /// The oldest stream on one of `links` that nobody has been asked to
    /// fetch yet, as the message that asks for it.
    async fn next_request(&self, links: &HashSet<String>) -> Option<ControlMessage> {
        let mut streams = self.streams.lock().await;
        let (stream_id, stream) = streams
            .iter_mut()
            .filter(|(_, s)| !s.requested && links.contains(&s.link_id))
            .min_by_key(|(id, _)| **id)?;
        stream.requested = true;
        Some(ControlMessage::OpenStream {
            link_id: stream.link_id.clone(),
            stream_id: *stream_id,
        })
    }

    /// Takes a stream, but only for the link it arrived on.
    async fn claim(&self, stream_id: u64, link_id: &str) -> Option<TcpStream> {
        let mut streams = self.streams.lock().await;
        if streams.get(&stream_id)?.link_id != link_id {
            return None;
        }
        streams.remove(&stream_id).map(|s| s.conn)
    }
}

/// The live control session of each peer, by peer name. Dropping an
/// entry's sender ends that session.
#[derive(Default)]
struct ControlSessions {
    active: Mutex<HashMap<String, (u64, oneshot::Sender<()>)>>,
    next_id: AtomicU64,
}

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
    run_with(ctx, None).await
}

/// [`run`], also applying link and peer changes from the config file at
/// `config_path` whenever [`crate::reload::request`] asks for it.
pub async fn run_reloadable(ctx: Context, config_path: PathBuf) -> std::io::Result<()> {
    run_with(ctx, Some(config_path)).await
}

async fn run_with(ctx: Context, config_path: Option<PathBuf>) -> std::io::Result<()> {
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

    let ctx = Arc::new(ctx);
    let live = Live::new(ctx.config.clone(), ctx.peers.clone());
    let pending = PendingStreams::new();
    let next_stream_id = Arc::new(AtomicU64::new(1));
    let limiter = HandshakeLimiter::new();

    let serve_pending = pending.clone();
    let serve = move |link_id, listener| {
        tokio::spawn(run_reverse_listener(
            link_id,
            listener,
            serve_pending.clone(),
            next_stream_id.clone(),
        ))
    };
    let listeners = Listeners::start(live.clone(), ctx.state.clone(), serve).await;
    if let Some(config_path) = config_path {
        tokio::spawn(listeners.follow(config_path, ctx.socket_path.clone()));
    }

    let (ipc_ctx, ipc_live) = (ctx.clone(), live.clone());
    let ipc_task = tokio::spawn(async move {
        let snapshot = || ipc_ctx.state.snapshot(&ipc_live.now().config);
        ipc::serve_status(&ipc_ctx.socket_path, snapshot).await;
    });
    let control_task = tokio::spawn(run_control_accept_loop(
        ctx.clone(),
        live.clone(),
        control_listener,
        pending.clone(),
        limiter.clone(),
    ));
    let data_task = tokio::spawn(run_data_accept_loop(
        ctx,
        live,
        data_listener,
        pending,
        limiter,
    ));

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

async fn run_reverse_listener(
    link_id: String,
    listener: Arc<TcpListener>,
    pending: Arc<PendingStreams>,
    next_stream_id: Arc<AtomicU64>,
) {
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
        if !pending.add(stream_id, link_id.clone(), external_conn).await {
            eprintln!(
                "ghostport: [{}] {}",
                theme::accent(&link_id),
                theme::warn(&format!(
                    "{peer_addr}: too many connections already waiting for a client, dropping"
                ))
            );
            continue;
        }

        let link_id = link_id.clone();
        let pending = pending.clone();
        tokio::spawn(async move {
            tokio::time::sleep(PENDING_STREAM_TIMEOUT).await;
            if pending.streams.lock().await.remove(&stream_id).is_some() {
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

async fn run_control_accept_loop(
    ctx: Arc<Context>,
    live: Arc<Live>,
    listener: TcpListener,
    pending: Arc<PendingStreams>,
    limiter: Arc<HandshakeLimiter>,
) {
    let sessions = Arc::new(ControlSessions::default());
    // Handshaking and serving happen in their own spawned task per
    // connection rather than inline in this loop -- a connection that
    // opens a socket and never sends a byte would otherwise hold up
    // *every* subsequent accept (including a real peer's) for up to
    // HANDSHAKE_TIMEOUT each time. The rate limiter only has teeth if
    // bogus connections can't starve it of the chance to even run.
    loop {
        let (mut tcp, peer_addr) = match listener.accept().await {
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

        let ctx = ctx.clone();
        let live = live.clone();
        let limiter = limiter.clone();
        let pending = pending.clone();
        let sessions = sessions.clone();
        tokio::spawn(async move {
            let peers = live.now().peers.clone();
            let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                let (peer_index, state) = peermatch::match_peer(&mut tcp, &ctx.private_key, &peers)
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
                    let peer = &peers[peer_index];
                    serve_control_conn(
                        &ctx, stream, peer_addr, peer, &pending, &sessions, &limiter, &live,
                    )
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
}

/// Makes an authenticated connection its peer's live control session and
/// runs it to the end. Each peer has at most one; a newer connection
/// from the same peer replaces it, once it has proved it's live.
#[allow(clippy::too_many_arguments)]
async fn serve_control_conn(
    ctx: &Context,
    mut stream: NoiseStream<TcpStream>,
    peer_addr: SocketAddr,
    peer: &ResolvedPeer,
    pending: &PendingStreams,
    sessions: &ControlSessions,
    limiter: &Arc<HandshakeLimiter>,
    live: &Live,
) {
    let mut active = sessions.active.lock().await;
    if active.contains_key(&peer.name) {
        drop(active);
        if !prove_control_conn(&mut stream).await {
            return;
        }
        active = sessions.active.lock().await;
    }
    let id = sessions.next_id.fetch_add(1, Ordering::Relaxed);
    let (stop_tx, stop_rx) = oneshot::channel();
    active.insert(peer.name.clone(), (id, stop_tx));
    ctx.state
        .control
        .set_connected(peer_addr.to_string(), Some(peer.name.clone()));
    drop(active);
    let _vouch = limiter.vouch(peer_addr.ip());
    println!(
        "ghostport: {}",
        theme::ok(&format!(
            "control channel connected from {peer_addr} (peer \"{}\")",
            peer.name
        ))
    );

    tokio::select! {
        () = run_control_session(stream, peer, live, pending) => {}
        _ = stop_rx => {} // replaced by a newer connection
        () = live.until_not(|now| now.peer(peer).is_some()) => {} // no longer allowed
    }

    let mut active = sessions.active.lock().await;
    if active.get(&peer.name).is_some_and(|(live, _)| *live == id) {
        active.remove(&peer.name);
        ctx.state.control.set_peer_disconnected(&peer.name);
    }
    drop(active);
    println!(
        "ghostport: {}",
        theme::warn(&format!(
            "control channel disconnected from {peer_addr} (peer \"{}\")",
            peer.name
        ))
    );
}

/// Waits for a newly connected control session to send a valid message,
/// and answers it. A handshake alone isn't proof of a live peer:
/// `Noise_KK`'s first message can be recorded and replayed, and the
/// responder finishes its side without hearing back. Only used while
/// the same peer has another session, so a replay can't displace a
/// working one.
async fn prove_control_conn(stream: &mut NoiseStream<TcpStream>) -> bool {
    let first = tokio::time::timeout(
        CONTROL_PROOF_TIMEOUT,
        framing::recv_json::<ControlMessage>(stream),
    )
    .await;
    matches!(first, Ok(Ok(ControlMessage::Ping)))
        && framing::send_json(stream, &ControlMessage::Pong)
            .await
            .is_ok()
}

/// Runs one control session until it fails or goes silent for
/// [`CONTROL_IDLE_TIMEOUT`], asking the peer to fetch streams waiting on
/// any link it may use. Reading and writing are separate loops because
/// `recv_json` can't be safely cancelled partway through a message,
/// which a single `select!` over both would do.
async fn run_control_session(
    stream: NoiseStream<TcpStream>,
    peer: &ResolvedPeer,
    live: &Live,
    pending: &PendingStreams,
) {
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let (ping_tx, mut ping_rx) = mpsc::channel::<()>(1);
    let read = async {
        while let Ok(Ok(msg)) = tokio::time::timeout(
            CONTROL_IDLE_TIMEOUT,
            framing::recv_json::<ControlMessage>(&mut read_half),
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
        // Subscribed before the first look, so nothing added in between
        // can be missed.
        let mut added = pending.added.subscribe();
        let mut reloaded = live.subscribe();
        loop {
            let now = live.now();
            let Some(peer) = now.peer(peer) else {
                return;
            };
            let msg = if ping_rx.try_recv().is_ok() {
                ControlMessage::Pong
            } else if let Some(request) = pending.next_request(&peer.links).await {
                request
            } else {
                tokio::select! {
                    Some(()) = ping_rx.recv() => ControlMessage::Pong,
                    Ok(()) = added.changed() => continue,
                    Ok(()) = reloaded.changed() => continue,
                    else => return,
                }
            };
            if framing::send_json(&mut write_half, &msg).await.is_err() {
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
    live: Arc<Live>,
    listener: TcpListener,
    pending: Arc<PendingStreams>,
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
        let live = live.clone();
        let pending = pending.clone();
        let limiter = limiter.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_data_connection(ctx, live, tcp, pending, permit, limiter).await {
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
    live: Arc<Live>,
    mut tcp: TcpStream,
    pending: Arc<PendingStreams>,
    permit: OwnedSemaphorePermit,
    limiter: Arc<HandshakeLimiter>,
) -> std::io::Result<()> {
    let peer_ip = tcp.peer_addr()?.ip();
    let settings = live.now();
    let (peer_index, mut tunnel) = match tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let (peer_index, state) =
            peermatch::match_peer(&mut tcp, &ctx.private_key, &settings.peers)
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
    let matched_peer = &settings.peers[peer_index];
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

    let Some(link) = settings.link(&hello.link_id) else {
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

    let stats = ctx.state.link(&link.id);
    let no_longer_allowed = live.until_not(|now| {
        let peer = now.peer(matched_peer);
        now.link(&link.id) == Some(link) && peer.is_some_and(|p| p.links.contains(&link.id))
    });

    match (link.mode, hello.stream_id) {
        (LinkMode::Forward, None) => {
            let target = link
                .target
                .clone()
                .expect("validated: forward link on server has target");
            let target_conn = TcpStream::connect(&target).await?;
            relay::relay_while_allowed(&link.id, &stats, tunnel, target_conn, no_longer_allowed)
                .await;
            Ok(())
        }
        (LinkMode::Reverse, Some(stream_id)) => {
            let Some(external_conn) = pending.claim(stream_id, &link.id).await else {
                return Err(std::io::Error::other(format!(
                    "stream {stream_id} for link \"{}\" is unknown or already timed out",
                    link.id
                )));
            };
            relay::relay_while_allowed(&link.id, &stats, tunnel, external_conn, no_longer_allowed)
                .await;
            Ok(())
        }
        _ => Err(std::io::Error::other(format!(
            "link \"{}\" mode/stream_id mismatch (protocol error)",
            link.id
        ))),
    }
}
