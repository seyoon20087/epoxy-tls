//! Checks the multiplexors against raw packets, as described in the Wisp v1 and v2 specs.

use std::{
	collections::HashMap,
	pin::Pin,
	sync::{Arc, Mutex},
	task::{Context, Poll},
	time::Duration,
};

use bytes::Bytes;
use futures::{channel::mpsc, AsyncWriteExt, Sink, SinkExt, StreamExt};
use wisp_mux::{
	extensions::{password::PasswordProtocolExtensionBuilder, udp::UdpProtocolExtensionBuilder},
	packet::{CloseReason, StreamType}, stream::MuxStream, ws::TransportWrite, ClientMux, ServerMux, WispError,
	WispV2Handshake,
};

type ToMux = mpsc::UnboundedSender<Result<Bytes, WispError>>;
type FromMux = mpsc::UnboundedReceiver<Bytes>;

const CONNECT: u8 = 1;
const DATA: u8 = 2;
const CONTINUE: u8 = 3;
const CLOSE: u8 = 4;
const INFO: u8 = 5;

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

#[derive(Clone, Copy, Debug)]
enum Write {
	Send,
	FeedThenFlush,
	AsyncWrite,
}

#[tokio::test]
async fn client_respects_window() {
	for style in [Write::Send, Write::FeedThenFlush, Write::AsyncWrite] {
		let (to_mux, rx, tx, mut from_mux) = pipe();
		send(&to_mux, CONTINUE, 0, &4u32.to_le_bytes());
		let (mux, fut) = ClientMux::new(rx, tx, None)
			.await
			.unwrap()
			.with_no_required_extensions();
		tokio::spawn(fut);
		let mut stream = mux
			.new_stream(StreamType::Tcp, "a.b".into(), 80)
			.await
			.unwrap();
		let id = stream.get_stream_id();

		// writes until it fails
		let writer = tokio::spawn(async move {
			let data = Bytes::from_static(b"x");
			match style {
				Write::Send => while stream.send(data.clone()).await.is_ok() {},
				Write::FeedThenFlush => {
					while stream.feed(data.clone()).await.is_ok() {
						// flushes at every fill level of the window
						if stream.feed(data.clone()).await.is_err() || stream.flush().await.is_err()
						{
							break;
						}
					}
				}
				Write::AsyncWrite => {
					let mut stream = stream.into_async_rw();
					while stream.write_all(&data).await.is_ok() {}
				}
			}
		});
		let data = |x: Vec<Bytes>| x.iter().filter(|x| x[0] == DATA).count();
		assert_eq!(data(drain(&mut from_mux).await), 4, "{style:?}");
		for window in [1u32, 7] {
			send(&to_mux, CONTINUE, id, &window.to_le_bytes());
			assert_eq!(data(drain(&mut from_mux).await), window as usize, "{style:?}");
		}

		send(&to_mux, CLOSE, id, &[2]);
		tokio::time::timeout(Duration::from_secs(1), writer)
			.await
			.expect("writer should notice the close")
			.unwrap();
	}
}

#[tokio::test]
async fn compliant_client_never_loses_data() {
	// `in_flight`: packets the client sent that the server hasn't received yet when it renews the
	// window, which it does after reading a bit over 90% of it
	for (buffer_size, in_flight) in [(1u32, 0), (10, 0), (128, 12)] {
		let (to_mux, rx, tx, mut from_mux) = pipe();
		let (_mux, mut stream) = v1_server(&to_mux, rx, tx, buffer_size).await;
		drain(&mut from_mux).await;

		let (mut sent, mut read) = (0u32, 0u32);
		let mut window = buffer_size;
		for _ in 0..5 {
			let arrive = |sent: &mut u32, n: u32| {
				for _ in 0..n {
					send(&to_mux, DATA, 1, &sent.to_le_bytes());
					*sent += 1;
				}
			};
			arrive(&mut sent, window - in_flight);
			while read < sent {
				let data = stream.next().await.unwrap().unwrap();
				assert_eq!(data[..], read.to_le_bytes(), "buffer {buffer_size}");
				read += 1;
			}
			let continues = continue_values(&drain(&mut from_mux).await);
			arrive(&mut sent, in_flight);
			window = *continues.last().expect("window should be renewed");
			assert!(window <= buffer_size);
		}
		// spends the whole window while nothing is being read
		for _ in 0..window {
			send(&to_mux, DATA, 1, &sent.to_le_bytes());
			sent += 1;
		}
		assert!(!drain(&mut from_mux).await.iter().any(|x| x[0] == CLOSE));
		while read < sent {
			assert_eq!(stream.next().await.unwrap().unwrap()[..], read.to_le_bytes());
			read += 1;
		}
	}
}

#[tokio::test]
async fn overrunning_the_window_closes_the_stream() {
	let (to_mux, rx, tx, mut from_mux) = pipe();
	let (_mux, mut stream) = v1_server(&to_mux, rx, tx, 4).await;
	drain(&mut from_mux).await;
	for _ in 0..5 {
		send(&to_mux, DATA, 1, b"x");
	}
	assert_eq!(drain(&mut from_mux).await, [&[CLOSE, 1, 0, 0, 0, 0x49][..]]);
	assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn bad_connect_only_closes_its_own_stream() {
	let (to_mux, rx, tx, mut from_mux) = pipe();
	let (_mux, mut stream) = v1_server(&to_mux, rx, tx, 4).await;
	drain(&mut from_mux).await;

	for body in [&b"\x01\x50\x00\xff\xfe"[..], b"\x01", b""] {
		send(&to_mux, CONNECT, 2, body);
		assert_eq!(drain(&mut from_mux).await, [&[CLOSE, 2, 0, 0, 0, 0x41][..]]);
	}
	send(&to_mux, DATA, 1, b"x");
	assert_eq!(stream.next().await.unwrap().unwrap()[..], *b"x");
}

#[tokio::test]
async fn connect_on_stream_zero_ends_the_connection() {
	for body in [TCP_HOST, b"\x01"] {
		let (to_mux, rx, tx, mut from_mux) = pipe();
		let (_mux, mut stream) = v1_server(&to_mux, rx, tx, 4).await;
		send(&to_mux, CONNECT, 0, body);
		assert!(stream.next().await.is_none());
		// some v1 clients can't handle a CLOSE on stream 0
		assert!(!drain(&mut from_mux).await.iter().any(|x| x[0] == CLOSE));
	}
}

#[tokio::test]
async fn udp_needs_the_extension() {
	// the client's INFO: with and without the UDP extension
	for (info, allowed) in [(&b"\x02\x00\x01\0\0\0\0"[..], true), (b"\x02\x00", false)] {
		let (to_mux, rx, tx, mut from_mux) = pipe();
		send(&to_mux, INFO, 0, info);
		let handshake = WispV2Handshake::new(vec![UdpProtocolExtensionBuilder.into()]);
		let (mux, fut) = ServerMux::new(rx, tx, 4, Some(handshake))
			.await
			.unwrap()
			.with_no_required_extensions();
		tokio::spawn(fut);
		drain(&mut from_mux).await;

		send(&to_mux, CONNECT, 1, b"\x02\x50\x00a.b");
		if allowed {
			assert_eq!(mux.wait_for_stream().await.unwrap().0.stream_type, StreamType::Udp);
		} else {
			assert_eq!(drain(&mut from_mux).await, [&[CLOSE, 1, 0, 0, 0, 0x41][..]]);
		}
	}
}

#[tokio::test]
async fn server_rejects_handshakes_with_a_reason() {
	for (info, reason) in [
		// no credentials, wrong password, incompatible version, truncated extension
		(&b"\x02\x01"[..], Some(0xc2)),
		(b"\x02\x01\x02\x03\0\0\0\x01ux", Some(0xc0)),
		(b"\x03\x00", Some(0x04)),
		(b"\x02\x01\x02\xff\0\0\0\x01", Some(0x01)),
		(b"\x02\x01\x02\x03\0\0\0\x01up", None),
	] {
		let (to_mux, rx, tx, mut from_mux) = pipe();
		send(&to_mux, INFO, 0, info);
		let users = HashMap::from([("u".to_string(), "p".to_string())]);
		let password = PasswordProtocolExtensionBuilder::new_server(users, true);
		let handshake = WispV2Handshake::new(vec![password.into()]);
		let res = ServerMux::new(rx, tx, 4, Some(handshake)).await;
		assert_eq!(res.is_err(), reason.is_some(), "{info:?}");

		let packets = drain(&mut from_mux).await;
		assert_eq!((packets.len(), packets[0][0]), (2, INFO), "{info:?}");
		match reason {
			Some(reason) => assert_eq!(packets[1][..], [CLOSE, 0, 0, 0, 0, reason], "{info:?}"),
			None => assert_eq!(packets[1][0], CONTINUE),
		}
	}
}

#[tokio::test]
async fn client_handshake_rejections() {
	// the server rejects us
	for v2 in [false, true] {
		let (to_mux, rx, tx, mut from_mux) = pipe();
		if v2 {
			send(&to_mux, INFO, 0, b"\x02\x01");
		}
		send(&to_mux, CLOSE, 0, &[0xc2]);
		let res = ClientMux::new(rx, tx, v2.then(|| WispV2Handshake::new(Vec::new()))).await;
		assert!(matches!(
			res.err(),
			Some(WispError::HandshakeRejected(CloseReason::ExtensionsAuthRequired))
		));
		assert!(!drain(&mut from_mux).await.iter().any(|x| x[0] == CLOSE));
	}

	// the client answers with the newest version both support
	for (server, client) in [([2, 0], [2, 0]), ([2, 1], [2, 1]), ([2, 9], [2, 1])] {
		let (to_mux, rx, tx, mut from_mux) = pipe();
		send(&to_mux, INFO, 0, &server);
		send(&to_mux, CONTINUE, 0, &4u32.to_le_bytes());
		let res = ClientMux::new(rx, tx, Some(WispV2Handshake::new(Vec::new()))).await;
		assert!(res.is_ok());
		assert_eq!(drain(&mut from_mux).await[0][5..7], client);
	}

	// we reject the server
	let (to_mux, rx, tx, mut from_mux) = pipe();
	send(&to_mux, INFO, 0, b"\x03\x00");
	let res = ClientMux::new(rx, tx, Some(WispV2Handshake::new(Vec::new()))).await;
	assert!(res.is_err());
	assert_eq!(drain(&mut from_mux).await, [&[CLOSE, 0, 0, 0, 0, 0x04][..]]);
}

#[tokio::test]
async fn large_writes_are_split() {
	let (to_mux, rx, tx, mut from_mux) = pipe();
	send(&to_mux, CONTINUE, 0, &2u32.to_le_bytes());
	let (mux, fut) = ClientMux::new(rx, tx, None)
		.await
		.unwrap()
		.with_no_required_extensions();
	tokio::spawn(fut);
	let stream = mux
		.new_stream(StreamType::Tcp, "a.b".into(), 80)
		.await
		.unwrap();
	let id = stream.get_stream_id();

	let data: Vec<u8> = (0..200_000u32).map(|x| (x % 251) as u8).collect();
	let expected = data.clone();
	let writer = tokio::spawn(async move { stream.into_async_rw().write_all(&data).await });

	let mut received = Vec::new();
	// 4 packets, which takes two windows
	for _ in 0..2 {
		let packets = drain(&mut from_mux).await;
		let packets: Vec<_> = packets.iter().filter(|x| x[0] == DATA).collect();
		assert_eq!(packets.len(), 2);
		for packet in packets {
			assert!(packet.len() <= 64 * 1024);
			received.extend_from_slice(&packet[5..]);
		}
		send(&to_mux, CONTINUE, id, &2u32.to_le_bytes());
	}
	writer.await.unwrap().unwrap();
	assert!(received == expected);
}
