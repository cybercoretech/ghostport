//! The settings a running daemon can change without a restart: its
//! links and, on a server, its peers. Every connection watches them, so
//! one that is no longer allowed ends as soon as they change.

use crate::config::{Config, LinkConfig, Role, Transport};
use crate::peermatch::{self, ResolvedPeer};
use crate::stats::SharedState;
use crate::{reload, theme};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// One loaded version of the settings.
pub(crate) struct Settings {
    pub(crate) config: Arc<Config>,
    /// Empty on a client.
    pub(crate) peers: Arc<Vec<ResolvedPeer>>,
}

impl Settings {
    pub(crate) fn link(&self, id: &str) -> Option<&LinkConfig> {
        self.config.links.iter().find(|l| l.id == id)
    }

    /// The same peer in this version, if it's still allowed. Goes by key
    /// as well as name, so a name given to another key doesn't match.
    pub(crate) fn peer(&self, peer: &ResolvedPeer) -> Option<&ResolvedPeer> {
        self.peers
            .iter()
            .find(|p| p.name == peer.name && p.public_key == peer.public_key)
    }
}

/// The current [`Settings`], and a way to wait for them to change.
pub(crate) struct Live(watch::Sender<Arc<Settings>>);

impl Live {
    pub(crate) fn new(config: Arc<Config>, peers: Arc<Vec<ResolvedPeer>>) -> Arc<Self> {
        Arc::new(Self(watch::Sender::new(Arc::new(Settings {
            config,
            peers,
        }))))
    }

    pub(crate) fn now(&self) -> Arc<Settings> {
        self.0.borrow().clone()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<Settings>> {
        self.0.subscribe()
    }

    /// Returns once `allowed` is false, straight away if it already is.
    pub(crate) async fn until_not(&self, allowed: impl Fn(&Settings) -> bool) {
        let _ = self.0.subscribe().wait_for(|now| !allowed(now)).await;
    }
}

/// The TCP ports this side listens on for its links, as (link id, address).
fn wanted_listeners(config: &Config) -> Vec<(String, String)> {
    config
        .links
        .iter()
        // UDP links are handled by whatever plugin crate wires in UDP
        // support (see `ghostport-udp`), over its own shared channel.
        .filter(|l| l.transport == Transport::Tcp && config.link_needs_listen(l.mode))
        .filter_map(|l| Some((l.id.clone(), l.listen.clone()?)))
        .collect()
}

struct OpenListener {
    socket: Arc<TcpListener>,
    task: JoinHandle<()>,
}

/// The open link ports, and the only place that changes [`Live`].
/// `serve` starts the task that accepts connections for one link.
pub(crate) struct Listeners<F> {
    live: Arc<Live>,
    state: Arc<SharedState>,
    serve: F,
    open: HashMap<(String, String), OpenListener>,
}

impl<F: Fn(String, Arc<TcpListener>) -> JoinHandle<()>> Listeners<F> {
    /// Opens every link's port. One that can't be opened is logged and
    /// skipped, so it doesn't take the other links down with it.
    pub(crate) async fn start(live: Arc<Live>, state: Arc<SharedState>, serve: F) -> Self {
        let wanted = wanted_listeners(&live.now().config);
        let mut listeners = Self {
            live,
            state,
            serve,
            open: HashMap::new(),
        };
        for (id, addr) in wanted {
            match TcpListener::bind(&addr).await {
                Ok(socket) => listeners.open(id, addr, Arc::new(socket)),
                Err(e) => eprintln!(
                    "ghostport: [{}] {}",
                    theme::accent(&id),
                    theme::err(&format!("failed to bind {addr}: {e}"))
                ),
            }
        }
        listeners
    }

    fn open(&mut self, id: String, addr: String, socket: Arc<TcpListener>) {
        let direction = match self.live.now().config.role {
            Role::Client => "forward",
            Role::Server => "reverse",
        };
        println!(
            "ghostport: [{}] {}",
            theme::accent(&id),
            theme::ok(&format!("listening on {addr} ({direction})"))
        );
        let task = (self.serve)(id.clone(), socket.clone());
        self.open.insert((id, addr), OpenListener { socket, task });
    }

    /// Answers reload requests for as long as the daemon runs.
    pub(crate) async fn follow(mut self, config_path: PathBuf, status_socket: PathBuf) {
        let Some(requests) = reload::Requests::listen(&status_socket) else {
            return;
        };
        loop {
            let request = requests.next().await;
            let result = match load(&config_path) {
                Ok(settings) => self.apply(settings).await,
                Err(e) => Err(e),
            };
            match &result {
                Ok(done) => println!("ghostport: {}", theme::ok(&format!("reloaded: {done}"))),
                Err(e) => eprintln!("ghostport: {}", theme::err(&format!("not reloaded: {e}"))),
            }
            request.answer(result).await;
        }
    }

    /// Switches to `new`, or returns why it can't with nothing changed.
    /// Everything that can fail happens before the first change.
    async fn apply(&mut self, new: Settings) -> Result<String, String> {
        let old = self.live.now();
        let fixed = needs_restart(&old.config, &new.config);
        if !fixed.is_empty() {
            return Err(format!(
                "{} can only change with a restart",
                fixed.join(", ")
            ));
        }
        let mut done = describe_changes(&old.config, &new.config);

        let wanted = wanted_listeners(&new.config);
        let mut by_addr: HashMap<&str, &str> = HashMap::new();
        for (id, addr) in &wanted {
            if let Some(other) = by_addr.insert(addr, id) {
                return Err(format!("links \"{other}\" and \"{id}\" both use {addr}"));
            }
        }
        // A port another link has now is taken over below, not reopened.
        let mut sockets: HashMap<String, Arc<TcpListener>> = self
            .open
            .iter()
            .map(|((_, addr), listener)| (addr.clone(), listener.socket.clone()))
            .collect();
        for (id, addr) in &wanted {
            if !sockets.contains_key(addr) {
                let socket = TcpListener::bind(addr)
                    .await
                    .map_err(|e| format!("link \"{id}\" can't listen on {addr}: {e}"))?;
                sockets.insert(addr.clone(), Arc::new(socket));
                if old.link(id) == new.link(id) {
                    done.push(format!("opened {addr} for link \"{id}\""));
                }
            }
        }

        let gone: Vec<_> = self
            .open
            .keys()
            .filter(|key| !wanted.contains(key))
            .cloned()
            .collect();
        for key in gone {
            if let Some(listener) = self.open.remove(&key) {
                listener.task.abort();
                // Once it has ended, nothing accepts for the old link.
                let _ = listener.task.await;
            }
        }
        self.state.set_links(&new.config);
        self.live.0.send_replace(Arc::new(new));
        for (id, addr) in wanted {
            if self.open.contains_key(&(id.clone(), addr.clone())) {
                continue;
            }
            if let Some(socket) = sockets.remove(&addr) {
                self.open(id, addr, socket);
            }
        }

        if done.is_empty() {
            done.push("nothing to change".to_string());
        }
        Ok(done.join(", "))
    }
}

fn load(path: &std::path::Path) -> Result<Settings, String> {
    let config = Config::load(path)?;
    let errors = config.validate();
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    let peers = peermatch::resolve_peers(&config.peers)?;
    Ok(Settings {
        config: Arc::new(config),
        peers: Arc::new(peers),
    })
}

/// Settings that differ but are only read at startup.
fn needs_restart(old: &Config, new: &Config) -> Vec<&'static str> {
    let udp = |c: &Config| -> Vec<LinkConfig> {
        let links = c.links.iter();
        links
            .filter(|l| l.transport == Transport::Udp)
            .cloned()
            .collect()
    };
    let has_udp = !udp(old).is_empty();
    [
        ("role", old.role != new.role),
        (
            "private_key_path",
            old.private_key_path != new.private_key_path,
        ),
        (
            "peer_public_key",
            old.peer_public_key != new.peer_public_key,
        ),
        ("listen_control", old.listen_control != new.listen_control),
        ("listen_data", old.listen_data != new.listen_data),
        ("listen_udp", old.listen_udp != new.listen_udp),
        (
            "server_control_addr",
            old.server_control_addr != new.server_control_addr,
        ),
        (
            "server_data_addr",
            old.server_data_addr != new.server_data_addr,
        ),
        (
            "server_udp_addr",
            old.server_udp_addr != new.server_udp_addr,
        ),
        ("UDP links", udp(old) != udp(new)),
        // The UDP side keeps the peers it started with, so applying this
        // would leave a removed peer connected there.
        (
            "peers on a server with UDP links",
            has_udp && old.peers != new.peers,
        ),
    ]
    .into_iter()
    .filter_map(|(name, differs)| differs.then_some(name))
    .collect()
}

fn describe_changes(old: &Config, new: &Config) -> Vec<String> {
    let mut done = compare("link", &old.links, &new.links, |l| &l.id);
    done.extend(compare("peer", &old.peers, &new.peers, |p| &p.name));
    done
}

fn compare<T: PartialEq>(what: &str, old: &[T], new: &[T], name: fn(&T) -> &String) -> Vec<String> {
    let find = |list: &'_ [T], item: &T| list.iter().position(|i| name(i) == name(item));
    let mut done = Vec::new();
    for item in new {
        match find(old, item) {
            None => done.push(format!("added {what} \"{}\"", name(item))),
            Some(i) if old[i] != *item => {
                done.push(format!("changed {what} \"{}\"", name(item)));
            }
            Some(_) => {}
        }
    }
    for item in old {
        if find(new, item).is_none() {
            done.push(format!("removed {what} \"{}\"", name(item)));
        }
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LinkMode, PeerConfig};

    fn config(udp: bool) -> Config {
        Config {
            role: Role::Server,
            private_key_path: PathBuf::new(),
            peer_public_key: None,
            peers: vec![PeerConfig {
                name: "alice".to_string(),
                public_key: String::new(),
                links: vec![],
            }],
            listen_control: None,
            listen_data: None,
            listen_udp: None,
            server_control_addr: None,
            server_data_addr: None,
            server_udp_addr: None,
            links: vec![LinkConfig {
                id: "one".to_string(),
                mode: LinkMode::Forward,
                transport: if udp { Transport::Udp } else { Transport::Tcp },
                listen: None,
                target: Some("127.0.0.1:1".to_string()),
            }],
        }
    }

    #[test]
    fn peers_need_a_restart_only_when_udp_links_exist() {
        for udp in [false, true] {
            let old = config(udp);
            let mut new = old.clone();
            assert!(needs_restart(&old, &new).is_empty());
            new.peers.clear();
            assert_eq!(!needs_restart(&old, &new).is_empty(), udp);
        }
    }

    #[test]
    fn changing_a_udp_link_needs_a_restart() {
        let old = config(true);
        let mut new = old.clone();
        new.links[0].target = Some("127.0.0.1:2".to_string());
        assert_eq!(needs_restart(&old, &new), ["UDP links"]);
    }
}
