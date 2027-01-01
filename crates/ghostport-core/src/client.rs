//! Client role: assumed to be behind NAT/unpredictable networks (the
//! laptop, on whatever WiFi). Never accepts an inbound connection from
//! the peer — only ever dials out, both for the persistent control
//! connection and for every data-tunnel connection, including the ones
//! that fulfill a `reverse`-mode link (dialed in response to the
//! server's `OpenStream` signal, not accepted directly).

use crate::config::{Config, LinkConfig, LinkMode};
use crate::live::{Listeners, Live};
use crate::protocol::{ControlMessage, StreamHello, CONTROL_IDLE_TIMEOUT};
use crate::stats::SharedState;
use crate::{framing, ipc, noise, relay, theme};
use snowstorm::NoiseStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};

/// Mirrors `server::HANDSHAKE_TIMEOUT` — a hung dial (e.g. a network
/// intermediary that accepts the TCP connection but never completes the
/// Noise exchange) would otherwise block the client's connect path
/// indefinitely.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How many data tunnels may be connecting at once. The server allows an
/// address [`crate::ratelimit::MAX_ATTEMPTS_PER_WINDOW`] unfinished
/// handshakes before it treats it as a flood, and the control channel
/// needs room under that too. Streams past this wait their turn, which
/// takes a round trip or two.
static DATA_HANDSHAKES: Semaphore = Semaphore::const_new(6);

/// Everything one running client instance needs, shared (via `Arc`)
/// across its listener/control tasks.
pub struct Context {
    /// The loaded, validated config for this instance.
    pub config: Arc<Config>,
    /// This instance's own static Noise private key.
    pub private_key: Arc<Vec<u8>>,
    /// The single pinned peer's static Noise public key.
    pub peer_public_key: Arc<Vec<u8>>,
    /// Live link/control-connection counters, shared with the status
    /// IPC socket.
    pub state: Arc<SharedState>,
    /// Where this instance's status IPC socket lives. Not always the
    /// default — running both roles on one machine (e.g. a local demo)
    /// needs two distinct paths, since two daemons can't share one
    /// socket file.
    pub socket_path: PathBuf,
}

/// Runs the client role: starts the status IPC server, a forward-mode
/// listener for each configured forward link, and the persistent
/// control-channel reconnect loop. Runs until the process exits.
pub async fn run(ctx: Context) -> std::io::Result<()> {
    run_with(ctx, None).await
}

/// [`run`], also applying link changes from the config file at
/// `config_path` whenever [`crate::reload::request`] asks for it.
pub async fn run_reloadable(ctx: Context, config_path: PathBuf) -> std::io::Result<()> {
    run_with(ctx, Some(config_path)).await
}

async fn run_with(ctx: Context, config_path: Option<PathBuf>) -> std::io::Result<()> {
    let ctx = Arc::new(ctx);
    let live = Live::new(ctx.config.clone(), Arc::default());

    let (ipc_ctx, ipc_live) = (ctx.clone(), live.clone());
    tokio::spawn(async move {
        let snapshot = || ipc_ctx.state.snapshot(&ipc_live.now().config);
        ipc::serve_status(&ipc_ctx.socket_path, snapshot).await;
    });

    let (serve_ctx, serve_live) = (ctx.clone(), live.clone());
    let serve = move |link_id, listener| {
        let (ctx, live) = (serve_ctx.clone(), serve_live.clone());
        tokio::spawn(run_forward_listener(ctx, live, link_id, listener))
    };
    let listeners = Listeners::start(live.clone(), ctx.state.clone(), serve).await;
    if let Some(config_path) = config_path {
        tokio::spawn(listeners.follow(config_path, ctx.socket_path.clone()));
    }

    run_control_loop(ctx, live).await;
    Ok(())
}

async fn run_forward_listener(
    ctx: Arc<Context>,
    live: Arc<Live>,
    link_id: String,
    listener: Arc<TcpListener>,
) {
    loop {
        let (local_conn, peer_addr) = match listener.accept().await {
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
        let Some(link) = live.now().link(&link_id).cloned() else {
            continue;
        };
        let (ctx, live) = (ctx.clone(), live.clone());
        tokio::spawn(async move {
            if let Err(e) = dial_data_tunnel_and_relay(&ctx, &live, &link, None, local_conn).await {
                eprintln!(
                    "ghostport: [{}] {}",
                    theme::accent(&link.id),
                    theme::err(&format!("{peer_addr}: {e}"))
                );
            }
        });
    }
}

/// Dials a fresh data-tunnel connection (server always accepts these),
/// identifies it via `StreamHello`, then relays against `local_conn` —
/// used both for forward-mode (`stream_id: None`, triggered by a local
/// accept) and reverse-mode (`stream_id: Some(_)`, triggered by an
/// `OpenStream` signal).
async fn dial_data_tunnel_and_relay(
    ctx: &Context,
    live: &Live,
    link: &LinkConfig,
    stream_id: Option<u64>,
    local_conn: TcpStream,
) -> std::io::Result<()> {
    let server_data_addr = ctx
        .config
        .server_data_addr
        .clone()
        .expect("validated: client role requires server_data_addr");
    let handshake =
        noise::initiator(&ctx.private_key, &ctx.peer_public_key).map_err(std::io::Error::other)?;
    let mut tunnel = {
        let _turn = DATA_HANDSHAKES
            .acquire()
            .await
            .map_err(std::io::Error::other)?;
        let connect = async {
            let tcp = TcpStream::connect(&server_data_addr).await?;
            NoiseStream::handshake(tcp, handshake)
                .await
                .map_err(std::io::Error::other)
        };
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, connect).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "connecting timed out",
                ))
            }
        }
    };
    framing::send_json(
        &mut tunnel,
        &StreamHello {
            link_id: link.id.clone(),
            stream_id,
        },
    )
    .await?;
    let stats = ctx.state.link(&link.id);
    let no_longer_allowed = live.until_not(|now| now.link(&link.id) == Some(link));
    relay::relay_while_allowed(&link.id, &stats, tunnel, local_conn, no_longer_allowed).await;
    Ok(())
}

/// Reconnect-with-backoff loop around the persistent control channel.
/// Ping/Pong every 15s serves two purposes: keeps intermediate NAT
/// mappings alive (many drop an idle TCP connection after a few minutes
/// of silence — a real concern given this is designed to run over
/// unpredictable consumer WiFi), and detects a dead connection: if
/// nothing arrives for [`CONTROL_IDLE_TIMEOUT`], the session is dropped
/// and dialed again.
async fn run_control_loop(ctx: Arc<Context>, live: Arc<Live>) {
    let server_control_addr = ctx
        .config
        .server_control_addr
        .clone()
        .expect("validated: client role requires server_control_addr");
    let mut backoff = Duration::from_secs(1);
    const MAX_BACKOFF: Duration = Duration::from_secs(30);

    loop {
        match connect_control(&ctx, &server_control_addr).await {
            Ok(mut noise_stream) => {
                println!(
                    "ghostport: {}",
                    theme::ok(&format!(
                        "control channel connected to {server_control_addr}"
                    ))
                );
                ctx.state
                    .control
                    .set_connected(server_control_addr.clone(), None);
                backoff = Duration::from_secs(1);
                run_control_session(&ctx, &live, &mut noise_stream).await;
                ctx.state.control.set_disconnected();
                println!(
                    "ghostport: {}",
                    theme::warn("control channel disconnected, reconnecting...")
                );
            }
            Err(e) => {
                eprintln!(
                    "ghostport: {}",
                    theme::err(&format!(
                        "control channel connect to {server_control_addr} failed: {e}"
                    ))
                );
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

async fn connect_control(ctx: &Context, addr: &str) -> std::io::Result<NoiseStream<TcpStream>> {
    let handshake =
        noise::initiator(&ctx.private_key, &ctx.peer_public_key).map_err(std::io::Error::other)?;
    let connect = async {
        let tcp = TcpStream::connect(addr).await?;
        NoiseStream::handshake(tcp, handshake)
            .await
            .map_err(std::io::Error::other)
    };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, connect).await {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "connecting timed out",
        )),
    }
}

/// Runs one control session until it fails or goes silent for
/// [`CONTROL_IDLE_TIMEOUT`]. Reading and writing are separate loops
/// because `recv_json` can't be safely cancelled partway through a
/// message, which a single `select!` over both would do.
async fn run_control_session(
    ctx: &Arc<Context>,
    live: &Arc<Live>,
    noise_stream: &mut NoiseStream<TcpStream>,
) {
    let (mut read_half, mut write_half) = tokio::io::split(noise_stream);
    let (ping_tx, mut ping_rx) = mpsc::channel::<()>(1);
    let read = async {
        while let Ok(Ok(msg)) = tokio::time::timeout(
            CONTROL_IDLE_TIMEOUT,
            framing::recv_json::<ControlMessage>(&mut read_half),
        )
        .await
        {
            match msg {
                ControlMessage::Pong => {}
                ControlMessage::Ping => {
                    // Full means a Pong is already on its way.
                    let _ = ping_tx.try_send(());
                }
                ControlMessage::OpenStream { link_id, stream_id } => {
                    let now = live.now();
                    let link = now.link(&link_id).filter(|l| l.mode == LinkMode::Reverse);
                    let Some(link) = link.cloned() else {
                        eprintln!("ghostport: {}", theme::warn(&format!("received OpenStream for unknown/non-reverse link \"{link_id}\", ignoring")));
                        continue;
                    };
                    let (ctx, live) = (ctx.clone(), live.clone());
                    tokio::spawn(async move {
                        handle_open_stream(&ctx, &live, &link, stream_id).await;
                    });
                }
            }
        }
    };
    let write = async {
        // The first tick fires at once, and that ping matters: it is
        // what proves to the server that this session is live, so it can
        // replace one left over from before a network change.
        let mut ping_interval = tokio::time::interval(Duration::from_secs(15));
        loop {
            let msg = tokio::select! {
                _ = ping_interval.tick() => ControlMessage::Ping,
                Some(()) = ping_rx.recv() => ControlMessage::Pong,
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

async fn handle_open_stream(ctx: &Context, live: &Live, link: &LinkConfig, stream_id: u64) {
    let Some(target) = link.target.clone() else {
        eprintln!(
            "ghostport: [{}] {}",
            theme::accent(&link.id),
            theme::err(&format!(
                "reverse link has no target configured, can't fulfill stream {stream_id}"
            ))
        );
        return;
    };
    let local_conn = match TcpStream::connect(&target).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "ghostport: [{}] {}",
                theme::accent(&link.id),
                theme::err(&format!("failed to connect to target {target}: {e}"))
            );
            return;
        }
    };
    if let Err(e) = dial_data_tunnel_and_relay(ctx, live, link, Some(stream_id), local_conn).await {
        eprintln!(
            "ghostport: [{}] {}",
            theme::accent(&link.id),
            theme::err(&format!("stream {stream_id}: {e}"))
        );
    }
}
