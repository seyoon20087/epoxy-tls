use std::{
	collections::HashMap,
	sync::Arc,
	time::Duration,
};

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use lazy_static::lazy_static;
use log::debug;
use tokio::{
	select,
	sync::{Mutex, Semaphore},
	time::{interval, timeout},
};
use uuid::Uuid;
use wisp_mux::{
	extensions::{
		AnyProtocolExtension, ProtocolExtension, ProtocolExtensionBuilder, ProtocolExtensionListExt,
	},
	packet::{CloseReason, ConnectPacket},
	stream::{MuxStream, MuxStreamCloser, MuxStreamRead, MuxStreamWrite},
	ws::{TransportRead, TransportWrite},
	ClientMux, Role, WispError, WispV2Handshake,
};

use crate::{
	route::{WispResult, WispStreamWrite},
	stream::ClientStream,
	CLIENTS,
};

struct WispnetClient {
	mux: Arc<ClientMux<WispStreamWrite>>,
	id: String,
	private: bool,
	/// Needed to open a stream to this server when it is private.
	token: u128,
	/// Bounds the connects queued in `mux` while the peer isn't reading.
	pending: Arc<Semaphore>,
}

lazy_static! {
	static ref WISPNET_SERVERS: Mutex<HashMap<u32, WispnetClient>> = Mutex::new(HashMap::new());
}

// payload:
// client (acting like wisp server) sends a bool saying if it wants to be private or not
// server (acting like wisp client) sends a u32 client id followed by a u128 access token
//
// streams reach a client through the host `<base64>.wisp`, where the base64 decodes to the
// decimal client id. A private client is only reachable with its token: the base64 then decodes
// to `<decimal id>-<token as hex>`. The 32 bit id alone can be guessed.
//
// packets:
// client sends a 0xF1 on stream id 0 with no body to probe
// server sends back a 0xF1 on stream id 0 with a body of a bunch of u32s for each public client

struct WispnetServerProtocolExtensionBuilder(u32, u128);
impl WispnetServerProtocolExtensionBuilder {
	const ID: u8 = 0xF1;
}

#[async_trait]
impl ProtocolExtensionBuilder for WispnetServerProtocolExtensionBuilder {
	fn get_id(&self) -> u8 {
		Self::ID
	}

	fn build_from_bytes(
		&mut self,
		mut bytes: Bytes,
		_: Role,
	) -> Result<AnyProtocolExtension, WispError> {
		if bytes.remaining() < 1 {
			return Err(WispError::PacketTooSmall);
		};
		Ok(WispnetServerProtocolExtension(self.0, bytes.get_u8() != 0, self.1).into())
	}

	fn build_to_extension(&mut self, _: Role) -> Result<AnyProtocolExtension, WispError> {
		Ok(WispnetServerProtocolExtension(self.0, false, self.1).into())
	}
}

#[derive(Debug, Copy, Clone)]
struct WispnetServerProtocolExtension(u32, pub bool, u128);
impl WispnetServerProtocolExtension {
	const ID: u8 = 0xF1;
}

#[async_trait]
impl ProtocolExtension for WispnetServerProtocolExtension {
	fn get_id(&self) -> u8 {
		Self::ID
	}
	fn get_supported_packets(&self) -> &'static [u8] {
		&[Self::ID]
	}
	fn get_congestion_stream_types(&self) -> &'static [u8] {
		&[]
	}
	fn encode(&self) -> Bytes {
		let mut out = BytesMut::new();
		out.put_u32_le(self.0);
		// always sent: this is encoded before the client's private flag has been read
		out.put_u128_le(self.2);
		out.freeze()
	}

	async fn handle_handshake(
		&mut self,
		_: &mut dyn TransportRead,
		_: &mut dyn TransportWrite,
	) -> Result<(), WispError> {
		Ok(())
	}

	async fn handle_packet(
		&mut self,
		packet_type: u8,
		mut packet: Bytes,
		_: &mut dyn TransportRead,
		write: &mut dyn TransportWrite,
	) -> Result<(), WispError> {
		if packet_type == Self::ID {
			if packet.remaining() < 4 {
				return Err(WispError::PacketTooSmall);
			}
			let id = packet.get_u32_le();
			if id != 0 {
				return Err(WispError::InvalidStreamId(id));
			}

			let mut out = BytesMut::new();
			out.put_u8(Self::ID);
			out.put_u32_le(0);

			let locked = WISPNET_SERVERS.lock().await;
			for client in locked.iter() {
				if !client.1.private {
					out.put_u32_le(*client.0);
				}
			}
			drop(locked);

			write.send(out.into()).await?;
		}
		Ok(())
	}

	fn box_clone(&self) -> Box<dyn ProtocolExtension + Sync + Send> {
		Box::new(*self)
	}
}

/// How long a wispnet peer gets to accept a new stream.
const WISPNET_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Max connects one wispnet peer may have waiting to be sent to it.
const MAX_PENDING_CONNECTS: usize = 16;
/// How often a wispnet peer is pinged, and how long it gets to read each ping.
const PING_INTERVAL: Duration = Duration::from_secs(30);

/// Closes a stream on the wispnet peer's mux when dropped. Dropping a `MuxStream` doesn't, which
/// would leave the stream and everything the peer queued on it in memory until the peer leaves.
pub struct PeerStreamGuard(Option<MuxStreamCloser<WispStreamWrite>>);

impl Drop for PeerStreamGuard {
	fn drop(&mut self) {
		if let Some(closer) = self.0.take() {
			tokio::spawn(async move {
				// fails if the peer already closed it
				let _ = closer.close(CloseReason::Voluntary).await;
			});
		}
	}
}

/// Compare two u128 tokens without short-circuiting, so timing doesn't leak a prefix.
fn constant_time_eq_u128(a: u128, b: u128) -> bool {
	std::hint::black_box(a ^ b) == 0
}

pub async fn route_wispnet(
	server: u32,
	token: Option<u128>,
	packet: ConnectPacket,
) -> Result<ClientStream> {
	// Copy what we need out and release the global lock *before* talking to the peer. A peer
	// that stops reading would otherwise leave `new_stream` pending with the lock held, freezing
	// wispnet routing, registration and cleanup for everyone.
	let Some((mux, id, pending)) = WISPNET_SERVERS
		.lock()
		.await
		.get(&server)
		// a wrong token looks the same as a missing server
		.filter(|x| !x.private || token.is_some_and(|t| constant_time_eq_u128(t, x.token)))
		.map(|x| (x.mux.clone(), x.id.clone(), x.pending.clone()))
	else {
		return Ok(ClientStream::NoResolvedAddrs);
	};

	let permit = pending
		.try_acquire_owned()
		.context("wispnet server has too many pending connects")?;
	// its own task: a cancelled `new_stream` stays queued in the mux and then opens a stream nobody
	// closes. This way the permit covers it and the guard closes it.
	let connect = tokio::spawn(async move {
		let _permit = permit;
		let stream = mux
			.new_stream(packet.stream_type, packet.host, packet.port)
			.await?;
		let guard = PeerStreamGuard(Some(stream.get_close_handle()));
		Ok::<_, WispError>((stream, guard))
	});
	let (stream, guard) = timeout(WISPNET_CONNECT_TIMEOUT, connect)
		.await
		.context("wispnet server timed out")??
		.context("failed to connect to wispnet server")?;
	Ok(ClientStream::Wispnet(stream, guard, id))
}

async fn copy_wisp(
	mut rx: MuxStreamRead<WispStreamWrite>,
	mut tx: MuxStreamWrite<WispStreamWrite>,
	#[cfg(feature = "speed-limit")] limiter: async_speed_limit::Limiter<
		async_speed_limit::clock::StandardClock,
	>,
) -> Result<()> {
	while let Some(data) = rx.next().await {
		let data = data?;

		#[cfg(feature = "speed-limit")]
		limiter.consume(data.len()).await;
		tx.send(data).await?;
	}
	Ok(())
}

pub async fn handle_stream(
	mux: MuxStream<WispStreamWrite>,
	wisp: MuxStream<WispStreamWrite>,
	mux_id: String,
	uuid: Uuid,
	resolved_stream: ConnectPacket,
	#[cfg(feature = "speed-limit")] read_limit: async_speed_limit::Limiter<
		async_speed_limit::clock::StandardClock,
	>,
	#[cfg(feature = "speed-limit")] write_limit: async_speed_limit::Limiter<
		async_speed_limit::clock::StandardClock,
	>,
) {
	// created before the insert: the caller cancels this future when the client disconnects
	let _guard = StreamStatsGuard(mux_id.clone(), uuid);
	if let Some(client) = CLIENTS.lock().await.get(&mux_id) {
		client
			.0
			.lock()
			.await
			.insert(uuid, (resolved_stream.clone(), resolved_stream));
	}

	let closer = mux.get_close_handle();

	let (muxread, muxwrite) = mux.into_split();
	let (wispread, wispwrite) = wisp.into_split();
	let _ = select! {
		x = copy_wisp(muxread, wispwrite, #[cfg(feature = "speed-limit")] write_limit) => x,
		x = copy_wisp(wispread, muxwrite, #[cfg(feature = "speed-limit")] read_limit) => x,
	};

	let _ = closer
		.close(closer.get_close_reason().unwrap_or(CloseReason::Unknown))
		.await;
}

/// Removes a stream from the wispnet peer's stats map on drop, so the entry also goes away when
/// the stream future is cancelled instead of finishing.
struct StreamStatsGuard(String, Uuid);

impl Drop for StreamStatsGuard {
	fn drop(&mut self) {
		let (mux_id, uuid) = (std::mem::take(&mut self.0), self.1);
		tokio::spawn(async move {
			if let Some(client) = CLIENTS.lock().await.get(&mux_id) {
				client.0.lock().await.remove(&uuid);
			}
		});
	}
}

/// Ping a wispnet peer until it stops reading or disconnects. The multiplexor can't notice the
/// former itself: it is stuck in the same write.
async fn ping_until_stuck(mux: &ClientMux<WispStreamWrite>) {
	let mut interval = interval(PING_INTERVAL);
	loop {
		interval.tick().await;
		let ping = async { super::send_ping(mux.lock_ws().await?).await };
		if !matches!(timeout(PING_INTERVAL, ping).await, Ok(Ok(()))) {
			break;
		}
	}
}

async fn new_wispnet_id() -> u32 {
	let servers = WISPNET_SERVERS.lock().await;
	loop {
		#[expect(clippy::cast_possible_truncation)]
		let id = Uuid::new_v4().as_u128() as u32;
		if !servers.contains_key(&id) {
			return id;
		}
	}
}

pub async fn handle_wispnet(stream: WispResult, id: String) -> Result<()> {
	let (read, write) = stream;
	let net_id = new_wispnet_id().await;
	// 122 random bits from the OS
	let token = Uuid::new_v4().as_u128();

	let extensions = vec![WispnetServerProtocolExtensionBuilder(net_id, token).into()];

	let (mux, fut) = tokio::time::timeout(super::HANDSHAKE_TIMEOUT, async {
		Box::pin(
			ClientMux::new(read, write, Some(WispV2Handshake::new(extensions)))
				.await
				.context("failed to create client multiplexor")?
				.with_required_extensions(&[WispnetServerProtocolExtension::ID]),
		)
		.await
		.context("wispnet client did not have wispnet extension")
	})
	.await
	.context("wispnet handshake timed out")??;

	let is_private = mux
		.get_extensions()
		.find_extension::<WispnetServerProtocolExtension>()
		.context("failed to find wispnet extension")?
		.1;

	let mux = Arc::new(mux);
	let mut servers = WISPNET_SERVERS.lock().await;
	if servers.contains_key(&net_id) {
		// another peer registered the same random id during our handshake
		drop(servers);
		let _ = mux.close().await;
		anyhow::bail!("wispnet id collision");
	}
	servers.insert(
		net_id,
		WispnetClient {
			mux: mux.clone(),
			id: id.clone(),
			private: is_private,
			token,
			pending: Arc::new(Semaphore::new(MAX_PENDING_CONNECTS)),
		},
	);
	drop(servers);

	// probably the only time someone would do this
	select! {
		ret = fut => debug!("wispnet client id {:?} multiplexor result {:?}", id, ret),
		// dropping the multiplexor frees what is queued in it
		() = ping_until_stuck(&mux) => debug!("wispnet client id {:?} stopped reading", id),
	}

	WISPNET_SERVERS.lock().await.remove(&net_id);

	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{
		listener::{ServerStream, ServerStreamExt},
		util_map_err::MapErr,
	};
	use futures_util::future::Either;
	use tokio::net::UnixStream;
	use tokio_util::codec::{Framed, FramedRead, FramedWrite, LengthDelimitedCodec};
	use wisp_mux::packet::StreamType;

	#[tokio::test]
	async fn peer_guard_closes_the_stream_on_drop() {
		let codec = || LengthDelimitedCodec::builder().little_endian().new_codec();
		let (ours, peer) = UnixStream::pair().unwrap();
		let mut peer = Framed::new(peer, codec());
		// CONTINUE on stream 0: a v1 server's handshake
		peer.send(Bytes::from_static(&[3, 0, 0, 0, 0, 128, 0, 0, 0]))
			.await
			.unwrap();

		let (read, write) = ServerStream::Three(ours).split();
		let read = MapErr(FramedRead::new(read, codec()));
		let write: WispStreamWrite = Either::Right(MapErr(FramedWrite::new(write, codec())));
		let (mux, fut) = ClientMux::new(read, write, None)
			.await
			.unwrap()
			.with_no_required_extensions();
		tokio::spawn(fut);

		let stream = mux.new_stream(StreamType::Tcp, "x".into(), 1).await.unwrap();
		let guard = PeerStreamGuard(Some(stream.get_close_handle()));
		assert_eq!(peer.next().await.unwrap().unwrap()[0], 1, "CONNECT");
		drop((stream, guard));
		let close = timeout(Duration::from_secs(5), peer.next()).await;
		assert_eq!(close.unwrap().unwrap().unwrap()[0], 4, "CLOSE");
	}

	#[tokio::test]
	async fn stats_guard_removes_entry_on_drop() {
		let (id, uuid) = ("stats-guard-test".to_string(), Uuid::new_v4());
		let packet = ConnectPacket {
			stream_type: StreamType::Tcp,
			host: "x".into(),
			port: 1,
		};
		let streams = HashMap::from([(uuid, (packet.clone(), packet))]);
		CLIENTS
			.lock()
			.await
			.insert(id.clone(), (Mutex::new(streams), String::new()));

		drop(StreamStatsGuard(id.clone(), uuid));
		tokio::task::yield_now().await;

		let clients = CLIENTS.lock().await;
		assert!(clients[&id].0.lock().await.is_empty());
	}
}
