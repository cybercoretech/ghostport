//! Bidirectional byte relay between an encrypted tunnel stream and a
//! plaintext local connection (the accepted local app, or the dialed
//! real destination). `tokio::io::copy_bidirectional` does the actual
//! work — `NoiseStream` already implements `AsyncRead + AsyncWrite`, so
//! there's nothing tunnel-specific to hand-roll here.

use crate::stats::LinkStats;
use crate::theme;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Adds every byte read from `inner` to `count` as it arrives, so the
/// status view moves while a stream is still open.
struct CountReads<'a, T> {
    inner: T,
    count: &'a AtomicU64,
}

impl<T: AsyncRead + Unpin> AsyncRead for CountReads<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let read = buf.filled().len() - before;
        self.count.fetch_add(read as u64, Relaxed);
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CountReads<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Counts one open stream for as long as it exists, so a relay that is
/// dropped partway (its link was removed) is counted as closed too.
struct OpenStream<'a>(&'a LinkStats);

impl<'a> OpenStream<'a> {
    fn new(stats: &'a LinkStats) -> Self {
        stats.active_streams.fetch_add(1, Relaxed);
        stats.total_streams.fetch_add(1, Relaxed);
        Self(stats)
    }
}

impl Drop for OpenStream<'_> {
    fn drop(&mut self) {
        self.0.active_streams.fetch_sub(1, Relaxed);
    }
}

/// Copies bytes both directions between `a` and `b` until either side
/// closes, updating `stats` as it goes. Logs the closure (via
/// [`theme`]) once the relay ends.
pub async fn relay<A, B>(link_id: &str, stats: &LinkStats, a: A, b: B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let open = OpenStream::new(stats);

    let mut a = CountReads {
        inner: a,
        count: &stats.bytes_forward,
    };
    let mut b = CountReads {
        inner: b,
        count: &stats.bytes_back,
    };
    let result = tokio::io::copy_bidirectional(&mut a, &mut b).await;

    drop(open);
    match result {
        Ok((a_to_b, b_to_a)) => {
            println!(
                "ghostport: [{}] stream closed ({a_to_b} bytes forward, {b_to_a} bytes back)",
                theme::accent(link_id)
            );
        }
        Err(e) => {
            eprintln!(
                "ghostport: [{}] {}",
                theme::accent(link_id),
                theme::err(&format!("stream ended with an error: {e}"))
            );
        }
    }
}

/// [`relay`], ended early if `no_longer_allowed` finishes first.
pub(crate) async fn relay_while_allowed<A, B>(
    link_id: &str,
    stats: &LinkStats,
    a: A,
    b: B,
    no_longer_allowed: impl std::future::Future<Output = ()>,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::select! {
        () = relay(link_id, stats, a, b) => {}
        () = no_longer_allowed => println!(
            "ghostport: [{}] {}",
            theme::accent(link_id),
            theme::warn("stream closed: its link or peer was changed or removed")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn bytes_are_counted_while_the_stream_is_open() {
        let (mut client, a) = tokio::io::duplex(1024);
        let (mut target, b) = tokio::io::duplex(1024);
        let stats = LinkStats::default();
        let check = async {
            client.write_all(b"hello").await.unwrap();
            target.read_exact(&mut [0u8; 5]).await.unwrap();
            target.write_all(b"hey").await.unwrap();
            client.read_exact(&mut [0u8; 3]).await.unwrap();
            let open = (
                stats.active_streams.load(Relaxed),
                stats.bytes_forward.load(Relaxed),
                stats.bytes_back.load(Relaxed),
            );
            drop((client, target));
            open
        };
        let (open, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(check, relay("t", &stats, a, b))
        })
        .await
        .unwrap();
        assert_eq!(open, (1, 5, 3));
        // Closing must not count the same bytes again.
        assert_eq!(stats.bytes_forward.load(Relaxed), 5);
        assert_eq!(stats.bytes_back.load(Relaxed), 3);
    }
}
