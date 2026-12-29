//! Checks the multiplexors against raw packets, as described in the Wisp v1 and v2 specs.

use std::{
	pin::Pin,
	sync::{Arc, Mutex},
	task::{Context, Poll},
	time::Duration,
};

use bytes::Bytes;
use futures::{channel::mpsc, Sink, SinkExt, StreamExt};
use wisp_mux::{stream::MuxStream, ws::TransportWrite, ServerMux, WispError};

type ToMux = mpsc::UnboundedSender<Result<Bytes, WispError>>;
type FromMux = mpsc::UnboundedReceiver<Bytes>;

const CONNECT: u8 = 1;
const DATA: u8 = 2;
const CONTINUE: u8 = 3;

const TCP_HOST: &[u8] = b"\x01\x50\x00a.b";

fn pipe() -> (
	ToMux,
	mpsc::UnboundedReceiver<Result<Bytes, WispError>>,
	impl TransportWrite,
	FromMux,
) {
	let (to_mux, rx) = mpsc::unbounded();
	let (tx, from_mux) = mpsc::unbounded::<Bytes>();
	let tx = tx.sink_map_err(|_| WispError::WsImplSocketClosed);
	(to_mux, rx, tx, from_mux)
}

fn send(to_mux: &ToMux, ty: u8, id: u32, body: &[u8]) {
	let mut packet = vec![ty];
	packet.extend(id.to_le_bytes());
	packet.extend(body);
	to_mux.unbounded_send(Ok(packet.into())).unwrap();
}

/// Everything the mux sends until it goes quiet.
async fn drain(from_mux: &mut FromMux) -> Vec<Bytes> {
	let mut out = Vec::new();
	while let Ok(Some(x)) =
		tokio::time::timeout(Duration::from_millis(50), from_mux.next()).await
	{
		out.push(x);
	}
	out
}

fn continue_values(packets: &[Bytes]) -> Vec<u32> {
	packets
		.iter()
		.filter(|x| x[0] == CONTINUE)
		.map(|x| u32::from_le_bytes(x[5..9].try_into().unwrap()))
		.collect()
}

/// A v1 server with one open TCP stream (ID 1).
async fn v1_server<W: TransportWrite>(
	to_mux: &ToMux,
	rx: mpsc::UnboundedReceiver<Result<Bytes, WispError>>,
	tx: W,
	buffer_size: u32,
) -> (ServerMux<W>, MuxStream<W>) {
	let (mux, fut) = ServerMux::new(rx, tx, buffer_size, None)
		.await
		.unwrap()
		.with_no_required_extensions();
	tokio::spawn(fut);
	send(to_mux, CONNECT, 1, TCP_HOST);
	let (_, stream) = mux.wait_for_stream().await.unwrap();
	(mux, stream)
}

/// Like a websocket: packets only go out on flush, and each flush is pending once first.
#[derive(Clone, Default)]
struct BufferedSink(Arc<Mutex<(Vec<Bytes>, Vec<Bytes>, bool)>>);

impl Sink<Bytes> for BufferedSink {
	type Error = WispError;

	fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WispError>> {
		Poll::Ready(Ok(()))
	}
	fn start_send(self: Pin<&mut Self>, item: Bytes) -> Result<(), WispError> {
		self.0.lock().unwrap().0.push(item);
		Ok(())
	}
	fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), WispError>> {
		let (queued, sent, was_pending) = &mut *self.0.lock().unwrap();
		if queued.is_empty() {
			return Poll::Ready(Ok(()));
		}
		*was_pending = !*was_pending;
		if *was_pending {
			cx.waker().wake_by_ref();
			return Poll::Pending;
		}
		sent.append(queued);
		Poll::Ready(Ok(()))
	}
	fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), WispError>> {
		self.poll_flush(cx)
	}
}

#[tokio::test]
async fn continue_is_flushed_once() {
	let (to_mux, rx, _, _) = pipe();
	let sink = BufferedSink::default();
	let (_mux, mut stream) = v1_server(&to_mux, rx, sink.clone(), 10).await;
	for i in 0..10u8 {
		send(&to_mux, DATA, 1, &[i]);
	}
	for i in 0..10u8 {
		assert_eq!(stream.next().await.unwrap().unwrap()[..], [i]);
	}
	// the first is the handshake
	assert_eq!(continue_values(&sink.0.lock().unwrap().1), [10, 10]);
}
