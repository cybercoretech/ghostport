//! Asking a running daemon to apply its edited config file. Uses its own
//! Unix socket next to the status one, because status clients only read
//! and never say what they want. Like that one it's open to the owner
//! only, and it always reloads the file the daemon was started with.

use crate::ipc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// Sent by the client, so that only connecting changes nothing.
const REQUEST: &[u8; 7] = b"reload\n";

/// How long either side waits for the other.
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Serialize, Deserialize)]
struct Answer {
    ok: bool,
    message: String,
}

fn socket_path(status_socket: &Path) -> PathBuf {
    let mut path = status_socket.as_os_str().to_owned();
    path.push(".reload");
    path.into()
}

/// Asks the daemon whose status socket is `status_socket` to reload its
/// config. Returns what changed, or why nothing did.
pub async fn request(status_socket: &Path) -> Result<String, String> {
    let path = socket_path(status_socket);
    let mut conn = UnixStream::connect(&path).await.map_err(|e| {
        format!(
            "couldn't connect to {} ({e}) — is the daemon running, and v0.3.0 or later?",
            path.display()
        )
    })?;
    let exchange = async {
        conn.write_all(REQUEST).await?;
        let mut answer = Vec::new();
        conn.read_to_end(&mut answer).await?;
        Ok::<_, std::io::Error>(answer)
    };
    let answer = tokio::time::timeout(TIMEOUT, exchange)
        .await
        .map_err(|_| "the daemon didn't answer in time; check its log".to_string())?
        .map_err(|e| format!("lost the connection to the daemon: {e}"))?;
    let answer: Answer = serde_json::from_slice(&answer)
        .map_err(|e| format!("the daemon sent an unreadable answer: {e}"))?;
    if answer.ok {
        Ok(answer.message)
    } else {
        Err(answer.message)
    }
}

/// The daemon's side: incoming reload requests, one at a time.
pub(crate) struct Requests(UnixListener);

pub(crate) struct Request(UnixStream);

impl Requests {
    /// `None` (and logged) if the socket can't be opened, which shouldn't
    /// take down actual port forwarding.
    pub(crate) fn listen(status_socket: &Path) -> Option<Self> {
        ipc::bind_owner_only(&socket_path(status_socket)).map(Self)
    }

    pub(crate) async fn next(&self) -> Request {
        loop {
            let mut conn = match self.0.accept().await {
                Ok((conn, _)) => conn,
                Err(e) => {
                    eprintln!("ghostport: reload: accept failed: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let mut asked = [0; REQUEST.len()];
            let read = tokio::time::timeout(TIMEOUT, conn.read_exact(&mut asked)).await;
            if matches!(read, Ok(Ok(_))) && asked == *REQUEST {
                return Request(conn);
            }
        }
    }
}

impl Request {
    pub(crate) async fn answer(mut self, result: Result<String, String>) {
        let ok = result.is_ok();
        let message = result.unwrap_or_else(|e| e);
        if let Ok(bytes) = serde_json::to_vec(&Answer { ok, message }) {
            let _ = tokio::time::timeout(TIMEOUT, self.0.write_all(&bytes)).await;
        }
    }
}
