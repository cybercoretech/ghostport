//! Live runtime state, shared across every task in the daemon via
//! `Arc`. Counters are individual atomics rather than one big
//! `Mutex<Struct>` deliberately — `relay::relay` updates these on the
//! hot path (every proxied connection), and a lock there would mean
//! every stream contends with the IPC status query. The per-link map
//! itself only changes when the config is reloaded; a stream looks its
//! link up once, then keeps its own `Arc<LinkStats>`.

use crate::config::{Config, Role};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Live per-link counters, updated on the hot path by [`crate::relay::relay`].
#[derive(Default)]
pub struct LinkStats {
    /// Streams currently being relayed on this link.
    pub active_streams: AtomicU64,
    /// Total streams ever opened on this link since the daemon started.
    pub total_streams: AtomicU64,
    /// Bytes relayed client-to-target (or, for a reverse link,
    /// initiator-to-target) since the daemon started.
    pub bytes_forward: AtomicU64,
    /// Bytes relayed in the opposite direction of [`Self::bytes_forward`].
    pub bytes_back: AtomicU64,
}

impl LinkStats {
    fn snapshot(&self, id: &str, mode: &str) -> LinkSnapshot {
        LinkSnapshot {
            id: id.to_string(),
            mode: mode.to_string(),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            total_streams: self.total_streams.load(Ordering::Relaxed),
            bytes_forward: self.bytes_forward.load(Ordering::Relaxed),
            bytes_back: self.bytes_back.load(Ordering::Relaxed),
        }
    }
}

/// One live control connection.
#[derive(Clone)]
struct ControlSession {
    addr: String,
    /// Which configured peer this connection matched, server-role only
    /// (`None` on the client side — a client only ever has one server
    /// to name, so there's nothing to disambiguate).
    name: Option<String>,
    /// Unix timestamp (seconds).
    since: u64,
}

/// Live status of the control connections: one per connected peer on a
/// server, at most one on a client.
#[derive(Default)]
pub struct ControlStatus {
    /// Oldest first. A plain `Mutex` is fine here, this changes on the
    /// order of "occasionally", not per-stream.
    sessions: Mutex<Vec<ControlSession>>,
    /// The most recent connection, kept after it ends so status output
    /// can still say who it was.
    last: Mutex<Option<ControlSession>>,
}

impl ControlStatus {
    /// Records a fresh control connection, replacing any earlier one
    /// from the same peer.
    pub fn set_connected(&self, peer_addr: String, peer_name: Option<String>) {
        let session = ControlSession {
            addr: peer_addr,
            name: peer_name,
            since: now_unix(),
        };
        let mut sessions = self.sessions.lock().expect("not poisoned");
        sessions.retain(|s| s.name != session.name);
        sessions.push(session.clone());
        *self.last.lock().expect("not poisoned") = Some(session);
    }

    /// Marks every control connection as gone.
    pub fn set_disconnected(&self) {
        self.sessions.lock().expect("not poisoned").clear();
    }

    /// Marks one peer's control connection as gone (server role).
    pub fn set_peer_disconnected(&self, peer_name: &str) {
        self.sessions
            .lock()
            .expect("not poisoned")
            .retain(|s| s.name.as_deref() != Some(peer_name));
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// All live runtime state for one daemon instance, shared via `Arc`
/// across every task and queried by the status IPC socket.
pub struct SharedState {
    /// Which role this instance is running as.
    pub role: Role,
    started_at: u64,
    /// Live control-connection status.
    pub control: ControlStatus,
    links: RwLock<HashMap<String, Arc<LinkStats>>>,
}

impl SharedState {
    /// Builds fresh, zeroed state for every link in `config`.
    pub fn new(config: &Config) -> Self {
        let links = config
            .links
            .iter()
            .map(|l| (l.id.clone(), Arc::default()))
            .collect();
        Self {
            role: config.role,
            started_at: now_unix(),
            control: ControlStatus::default(),
            links: RwLock::new(links),
        }
    }

    /// One link's counters. A link that was just removed still gets
    /// some, for a stream that is about to be closed.
    pub fn link(&self, id: &str) -> Arc<LinkStats> {
        let links = self.links.read().expect("not poisoned");
        links.get(id).cloned().unwrap_or_default()
    }

    /// Follows a reloaded config: links that remain keep their counters.
    pub(crate) fn set_links(&self, config: &Config) {
        let mut links = self.links.write().expect("not poisoned");
        links.retain(|id, _| config.links.iter().any(|l| l.id == *id));
        for link in &config.links {
            links.entry(link.id.clone()).or_default();
        }
    }

    /// Takes a point-in-time, JSON-serializable snapshot of this state
    /// for the status IPC socket / TUI to consume. `config` supplies
    /// each link's mode (not stored in `LinkStats` itself) and the
    /// authoritative link ordering.
    pub fn snapshot(&self, config: &Config) -> StatusSnapshot {
        let links = self.links.read().expect("not poisoned");
        let sessions = self.control.sessions.lock().expect("not poisoned").clone();
        let newest = sessions.last().cloned();
        let shown = newest
            .clone()
            .or_else(|| self.control.last.lock().expect("not poisoned").clone());
        let (addr, name) = shown.map_or((None, None), |s| (Some(s.addr), s.name));
        StatusSnapshot {
            schema_version: 1,
            role: format!("{:?}", self.role).to_lowercase(),
            uptime_secs: now_unix().saturating_sub(self.started_at),
            control_connected: newest.is_some(),
            control_connected_since_secs_ago: newest.map(|s| now_unix().saturating_sub(s.since)),
            control_peer_addr: addr,
            control_peer_name: name,
            control_sessions: sessions
                .into_iter()
                .map(|s| ControlSessionSnapshot {
                    peer_name: s.name,
                    peer_addr: s.addr,
                    connected_secs: now_unix().saturating_sub(s.since),
                })
                .collect(),
            links: config
                .links
                .iter()
                .filter_map(|l| {
                    links
                        .get(&l.id)
                        .map(|stats| stats.snapshot(&l.id, &format!("{:?}", l.mode).to_lowercase()))
                })
                .collect(),
        }
    }
}

/// One link's counters at snapshot time — the JSON-serializable form
/// of [`LinkStats`].
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LinkSnapshot {
    /// The link's configured ID.
    pub id: String,
    /// `"forward"` or `"reverse"`, lowercased from [`crate::config::LinkMode`].
    pub mode: String,
    /// Streams currently being relayed.
    pub active_streams: u64,
    /// Total streams ever opened on this link.
    pub total_streams: u64,
    /// Bytes relayed in the forward direction — see [`LinkStats::bytes_forward`].
    pub bytes_forward: u64,
    /// Bytes relayed in the opposite direction.
    pub bytes_back: u64,
}

/// One live control connection at snapshot time.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ControlSessionSnapshot {
    /// The peer's configured name (server role only).
    pub peer_name: Option<String>,
    /// The peer's socket address.
    pub peer_addr: String,
    /// Seconds since this connection was established.
    pub connected_secs: u64,
}

/// The full point-in-time daemon status, as served over the status IPC
/// socket and consumed by `ghostport status`/the TUI.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct StatusSnapshot {
    /// Version of the JSON status snapshot schema. Increment only for
    /// incompatible changes; additive fields remain version 1.
    pub schema_version: u32,
    /// `"server"` or `"client"`, lowercased from [`Role`].
    pub role: String,
    /// Seconds since this daemon instance started.
    pub uptime_secs: u64,
    /// Whether any control connection is currently up.
    pub control_connected: bool,
    /// Seconds since the current control connection was established;
    /// `None` when not connected.
    pub control_connected_since_secs_ago: Option<u64>,
    /// The control peer's socket address, if ever connected.
    pub control_peer_addr: Option<String>,
    /// The control peer's matched config name (server role only).
    pub control_peer_name: Option<String>,
    /// Every live control connection, oldest first. The `control_*`
    /// fields above describe the newest. Missing from v0.1.4 and earlier.
    #[serde(default)]
    pub control_sessions: Vec<ControlSessionSnapshot>,
    /// Per-link snapshots, in config order.
    pub links: Vec<LinkSnapshot>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LinkConfig, LinkMode, Transport};
    use std::path::PathBuf;
    use std::sync::atomic::Ordering::Relaxed;

    fn sample_config() -> Config {
        Config {
            role: Role::Server,
            private_key_path: PathBuf::new(),
            peer_public_key: None,
            peers: vec![],
            listen_control: Some("0.0.0.0:9000".to_string()),
            listen_data: Some("0.0.0.0:9001".to_string()),
            listen_udp: None,
            server_control_addr: None,
            server_data_addr: None,
            server_udp_addr: None,
            links: vec![LinkConfig {
                id: "fwd".to_string(),
                mode: LinkMode::Forward,
                transport: Transport::Tcp,
                listen: None,
                target: Some("127.0.0.1:1".to_string()),
            }],
        }
    }

    #[test]
    fn snapshot_reflects_zeroed_counters_at_start() {
        let cfg = sample_config();
        let state = SharedState::new(&cfg);
        let snap = state.snapshot(&cfg);

        assert_eq!(snap.schema_version, 1);
        assert_eq!(snap.role, "server");
        assert!(!snap.control_connected);
        assert_eq!(snap.links.len(), 1);
        assert_eq!(snap.links[0].id, "fwd");
        assert_eq!(snap.links[0].active_streams, 0);
        assert_eq!(snap.links[0].bytes_forward, 0);
    }

    #[test]
    fn snapshot_reflects_updated_counters() {
        let cfg = sample_config();
        let state = SharedState::new(&cfg);
        let stats = state.link("fwd");
        stats.active_streams.fetch_add(1, Relaxed);
        stats.total_streams.fetch_add(3, Relaxed);
        stats.bytes_forward.fetch_add(1024, Relaxed);

        let snap = state.snapshot(&cfg);
        assert_eq!(snap.links[0].active_streams, 1);
        assert_eq!(snap.links[0].total_streams, 3);
        assert_eq!(snap.links[0].bytes_forward, 1024);
    }

    #[test]
    fn control_connect_disconnect_reflected_in_snapshot() {
        let cfg = sample_config();
        let state = SharedState::new(&cfg);

        state
            .control
            .set_connected("1.2.3.4:5678".to_string(), Some("alice".to_string()));
        let snap = state.snapshot(&cfg);
        assert!(snap.control_connected);
        assert_eq!(snap.control_peer_addr.as_deref(), Some("1.2.3.4:5678"));
        assert_eq!(snap.control_peer_name.as_deref(), Some("alice"));
        assert!(snap.control_connected_since_secs_ago.is_some());

        state.control.set_disconnected();
        let snap = state.snapshot(&cfg);
        assert!(!snap.control_connected);
        // "since" is only meaningful while connected; not reported once
        // disconnected rather than showing a stale timestamp.
        assert!(snap.control_connected_since_secs_ago.is_none());
    }

    #[test]
    fn every_connected_peer_is_listed() {
        let cfg = sample_config();
        let state = SharedState::new(&cfg);
        let connect = |addr: &str, name: &str| {
            state
                .control
                .set_connected(addr.to_string(), Some(name.to_string()));
        };
        let listed = || -> Vec<(String, String)> {
            let sessions = state.snapshot(&cfg).control_sessions;
            sessions
                .into_iter()
                .map(|s| (s.peer_name.unwrap(), s.peer_addr))
                .collect()
        };
        let pair = |name: &str, addr: &str| (name.to_string(), addr.to_string());

        connect("1.1.1.1:1", "alice");
        connect("2.2.2.2:2", "bob");
        connect("3.3.3.3:3", "alice"); // reconnected from somewhere else
        assert_eq!(
            listed(),
            [pair("bob", "2.2.2.2:2"), pair("alice", "3.3.3.3:3")]
        );

        state.control.set_peer_disconnected("alice");
        assert_eq!(listed(), [pair("bob", "2.2.2.2:2")]);
        let snap = state.snapshot(&cfg);
        assert!(snap.control_connected);
        assert_eq!(snap.control_peer_name.as_deref(), Some("bob"));
    }

    #[test]
    fn a_snapshot_from_an_older_daemon_still_parses() {
        let cfg = sample_config();
        let mut old = serde_json::to_value(SharedState::new(&cfg).snapshot(&cfg)).unwrap();
        old.as_object_mut().unwrap().remove("control_sessions");
        let snap: StatusSnapshot = serde_json::from_value(old).unwrap();
        assert!(snap.control_sessions.is_empty());
    }

    #[test]
    fn unknown_link_ids_in_config_are_skipped_gracefully() {
        // Defensive: if config and state's link map ever disagree (shouldn't
        // happen in practice since both are built from the same config),
        // snapshot must not panic.
        let mut cfg = sample_config();
        cfg.links.push(LinkConfig {
            id: "not-in-state".to_string(),
            mode: LinkMode::Forward,
            transport: Transport::Tcp,
            listen: None,
            target: Some("127.0.0.1:2".to_string()),
        });
        let state = SharedState::new(&sample_config()); // state built from the config WITHOUT the extra link
        let snap = state.snapshot(&cfg);
        assert_eq!(snap.links.len(), 1);
    }
}
