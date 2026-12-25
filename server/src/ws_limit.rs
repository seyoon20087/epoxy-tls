//! WebSocket transport that limits how fast a client may send ping frames.
//!
//! tokio-websockets answers every ping by queueing a pong, and that queue is unbounded. A client
//! that never reads but keeps sending pings makes the server buffer pongs forever (before any
//! Wisp authentication happens). Browsers can't send pings and well-behaved clients send them
//! rarely, so anything above a small rate is treated as abuse and the connection is dropped.
//! The rate alone doesn't bound the queue, so pings received since the last completed flush are
//! capped too.

use std::{
	fmt,
	future::Future,
	pin::Pin,
	task::{Context, Poll},
	time::{Duration, Instant},
};

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::{
	io::{AsyncRead, AsyncWrite},
	time::{sleep, Sleep},
};
use tokio_websockets::{Message, WebSocketStream};
use wisp_mux::{ws::Payload, WispError};

/// Max pings accepted per window before the connection is closed.
const MAX_PINGS_PER_WINDOW: u32 = 32;
const PING_WINDOW: Duration = Duration::from_secs(1);
/// Max pings accepted since the last completed flush, which bounds the queued pongs (~256 KiB).
/// Well above what `MAX_PINGS_PER_WINDOW` allows between the server's 30 second pings.
const MAX_UNFLUSHED_PINGS: u32 = 2048;
/// How long a client gets to answer a WebSocket close. A failed login is only reported after the
/// close, so without this a client could hide it by not answering.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct PingFlood;

impl fmt::Display for PingFlood {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("client exceeded ping rate limit")
	}
}
impl std::error::Error for PingFlood {}

pub struct PingLimiter {
	window_start: Instant,
	count: u32,
	unflushed: u32,
}

impl Default for PingLimiter {
	fn default() -> Self {
		Self {
			window_start: Instant::now(),
			count: 0,
			unflushed: 0,
		}
	}
}

impl PingLimiter {
	/// Record a ping. Returns false if the client is over the limit.
	pub fn record(&mut self) -> bool {
		let now = Instant::now();
		if now.duration_since(self.window_start) >= PING_WINDOW {
			self.window_start = now;
			self.count = 0;
		}
		self.count = self.count.saturating_add(1);
		self.unflushed = self.unflushed.saturating_add(1);
		self.count <= MAX_PINGS_PER_WINDOW && self.unflushed <= MAX_UNFLUSHED_PINGS
	}

	/// Call when a flush completes: every queued pong has been written out.
	pub fn flushed(&mut self) {
		self.unflushed = 0;
	}
}

fn map_err(x: tokio_websockets::Error) -> WispError {
	if matches!(x, tokio_websockets::Error::AlreadyClosed) {
		WispError::WsImplSocketClosed
	} else {
		WispError::WsImplError(Box::new(x))
	}
}

/// Server-side replacement for `wisp_mux::ws::TokioWebsocketsTransport` with ping limiting.
pub struct LimitedWsTransport<S: AsyncRead + AsyncWrite + Unpin> {
	ws: WebSocketStream<S>,
	pings: PingLimiter,
	flooded: bool,
	close_timeout: Option<Pin<Box<Sleep>>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> LimitedWsTransport<S> {
	pub fn new(ws: WebSocketStream<S>) -> Self {
		Self {
			ws,
			pings: PingLimiter::default(),
			flooded: false,
			close_timeout: None,
		}
	}
}

impl<S: AsyncRead + AsyncWrite + Unpin> Stream for LimitedWsTransport<S> {
	type Item = Result<Payload, WispError>;

	fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
		if self.flooded {
			return Poll::Ready(None);
		}
		loop {
			match self.ws.poll_next_unpin(cx) {
				Poll::Ready(Some(Ok(x))) => {
					if x.is_binary() {
						return Poll::Ready(Some(Ok(x.into_payload().into())));
					} else if x.is_close() {
						return Poll::Ready(None);
					} else if x.is_ping() && !self.pings.record() {
						self.flooded = true;
						return Poll::Ready(Some(Err(WispError::WsImplError(Box::new(
							PingFlood,
						)))));
					}
				}
				Poll::Ready(Some(Err(x))) => return Poll::Ready(Some(Err(map_err(x)))),
				Poll::Ready(None) => return Poll::Ready(None),
				Poll::Pending => return Poll::Pending,
			}
		}
	}
}

impl<S: AsyncRead + AsyncWrite + Unpin> Sink<Payload> for LimitedWsTransport<S> {
	type Error = WispError;

	fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.ws.poll_ready_unpin(cx).map_err(map_err)
	}

	fn start_send(mut self: Pin<&mut Self>, item: Payload) -> Result<(), Self::Error> {
		self.ws
			.start_send_unpin(Message::binary(item))
			.map_err(map_err)
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		<Self as Sink<Message>>::poll_flush(self.as_mut(), cx).map_err(map_err)
	}

	fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		<Self as Sink<Message>>::poll_close(self, cx).map_err(map_err)
	}
}

impl<S: AsyncRead + AsyncWrite + Unpin> Sink<Message> for LimitedWsTransport<S> {
	type Error = tokio_websockets::Error;

	fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.ws.poll_ready_unpin(cx)
	}

	fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
		self.ws.start_send_unpin(item)
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		let res = self.ws.poll_flush_unpin(cx);
		if matches!(res, Poll::Ready(Ok(()))) {
			self.pings.flushed();
		}
		res
	}

	fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		if let Poll::Ready(res) = self.ws.poll_close_unpin(cx) {
			return Poll::Ready(res);
		}
		self.close_timeout
			.get_or_insert_with(|| Box::pin(sleep(CLOSE_TIMEOUT)))
			.as_mut()
			.poll(cx)
			.map(Ok)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[tokio::test]
	async fn close_does_not_wait_for_a_silent_client() {
		let (ours, _client) = tokio::io::duplex(1024);
		let mut ws = LimitedWsTransport::new(tokio_websockets::ServerBuilder::new().serve(ours));
		let close = <_ as SinkExt<Message>>::close(&mut ws);
		let res = tokio::time::timeout(CLOSE_TIMEOUT * 3, close).await;
		assert!(res.expect("close hung").is_ok());
	}

	#[test]
	fn ping_limiter_allows_burst_then_trips() {
		let mut limiter = PingLimiter::default();
		for _ in 0..MAX_PINGS_PER_WINDOW {
			assert!(limiter.record());
		}
		assert!(!limiter.record());
	}

	#[test]
	fn ping_limiter_caps_unflushed_pings() {
		let mut limiter = PingLimiter::default();
		for _ in 0..MAX_UNFLUSHED_PINGS {
			limiter.window_start -= PING_WINDOW;
			assert!(limiter.record());
		}
		limiter.window_start -= PING_WINDOW;
		assert!(!limiter.record());

		limiter.flushed();
		limiter.window_start -= PING_WINDOW;
		assert!(limiter.record());
	}

	#[test]
	fn ping_limiter_resets_after_window() {
		let mut limiter = PingLimiter::default();
		for _ in 0..=MAX_PINGS_PER_WINDOW {
			limiter.record();
		}
		limiter.window_start -= PING_WINDOW;
		assert!(limiter.record());
	}
}
