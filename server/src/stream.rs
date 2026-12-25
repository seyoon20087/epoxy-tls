use std::{
	net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
	str::FromStr,
	time::Duration,
};

use anyhow::Context;
use base64::{prelude::BASE64_STANDARD, Engine};
use bytes::BytesMut;
use cfg_if::cfg_if;
use futures_util::{FutureExt, SinkExt, StreamExt};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use log::debug;
use regex::RegexSet;
use tokio::{
	net::{TcpStream, UdpSocket},
	time::timeout,
};
use tokio_websockets::{CloseCode, Message, Payload, WebSocketStream};
use wisp_mux::{
	packet::{ConnectPacket, StreamType},
	stream::MuxStream,
};

use crate::{
	handle::wisp::wispnet::PeerStreamGuard,
	proxy::{ProxyConfig, PROXY},
	route::WispStreamWrite,
	ws_limit::{PingFlood, PingLimiter},
	CONFIG, RESOLVER,
};

/// How long an upstream gets to accept a TCP connection. The OS default is minutes, during which
/// the stream holds its slots.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn match_addr(str: &str, allowed: &RegexSet, blocked: &RegexSet) -> bool {
	blocked.is_match(str) && !allowed.is_match(str)
}

/// Whether the host rules block `host`: a type-specific block rule unless a type-specific allow
/// rule matches, or a general block rule unless a general or type-specific allow rule matches.
fn host_blocked(
	host: &str,
	type_allowed: &RegexSet,
	type_blocked: &RegexSet,
	allowed: &RegexSet,
	blocked: &RegexSet,
) -> bool {
	match_addr(host, type_allowed, type_blocked)
		// allow stream type whitelists through
		|| (match_addr(host, allowed, blocked) && !type_allowed.is_match(host))
}

fn rules_block(host: &str, stream_type: StreamType) -> bool {
	host_blocked(
		host,
		allowed_set(stream_type),
		blocked_set(stream_type),
		CONFIG.stream.allowed_hosts(),
		CONFIG.stream.blocked_hosts(),
	)
}

/// Whether `host` only has characters the host rules see the same way the resolver does. The
/// resolver (or a remote-DNS proxy) folds non-ASCII spellings to ASCII (UTS46) and decodes
/// backslash escapes (`ex\ample.com`, `\145xample.com`), either of which would let another
/// spelling of a blocked name past the host regexes. IDNs still work in their `xn--` form.
fn is_plain_host(host: &str) -> bool {
	host.is_ascii() && !host.contains('\\')
}

fn allowed_set(stream_type: StreamType) -> &'static RegexSet {
	match stream_type {
		StreamType::Tcp => CONFIG.stream.allowed_tcp_hosts(),
		StreamType::Udp => CONFIG.stream.allowed_udp_hosts(),
		StreamType::Other(_) => unreachable!(),
	}
}

fn blocked_set(stream_type: StreamType) -> &'static RegexSet {
	match stream_type {
		StreamType::Tcp => CONFIG.stream.blocked_tcp_hosts(),
		StreamType::Udp => CONFIG.stream.blocked_udp_hosts(),
		StreamType::Other(_) => unreachable!(),
	}
}

pub enum ClientStream {
	Tcp(TcpStream),
	Udp(UdpSocket),
	#[cfg(feature = "twisp")]
	Pty(tokio::process::Child, pty_process::Pty),
	Wispnet(MuxStream<WispStreamWrite>, PeerStreamGuard, String),

	NoResolvedAddrs,
	Blocked,
	Invalid,
}

// taken from rust 1.82.0, plus multicast (which reaches the local network), deprecated site-local
// IPv6 and the Azure host
fn ipv4_is_global(addr: Ipv4Addr) -> bool {
	!(addr.octets()[0] == 0 // "This network"
            || addr.is_private()
            || (addr.octets()[0] == 100 && (addr.octets()[1] & 0b1100_0000 == 0b0100_0000)) // || addr.is_shared()
            || addr.is_loopback()
            || addr.is_link_local()
            // addresses reserved for future protocols (`192.0.0.0/24`)
            // .9 and .10 are documented as globally reachable so they're excluded
            || (
                addr.octets()[0] == 192 && addr.octets()[1] == 0 && addr.octets()[2] == 0
                && addr.octets()[3] != 9 && addr.octets()[3] != 10
            )
            || addr.is_documentation()
            || (addr.octets()[0] == 198 && (addr.octets()[1] & 0xfe) == 18) // || addr.is_benchmarking()
            || (addr.octets()[0] & 240 == 240) // || addr.is_reserved()
            || addr.is_broadcast()
            || addr.is_multicast()
            // Azure's per-host metadata and agent endpoint, a public address
            || addr.octets() == [168, 63, 129, 16])
}
fn ipv6_is_global(addr: Ipv6Addr) -> bool {
	!(
		addr.is_unspecified()
            || addr.is_loopback()
            // IPv4-mapped Address (`::ffff:0:0/96`)
            || matches!(addr.segments(), [0, 0, 0, 0, 0, 0xffff, _, _])
            // IPv4-IPv6 Translat. (`64:ff9b:1::/48`)
            || matches!(addr.segments(), [0x64, 0xff9b, 1, _, _, _, _, _])
            // Discard-Only Address Block (`100::/64`)
            || matches!(addr.segments(), [0x100, 0, 0, 0, _, _, _, _])
            // IETF Protocol Assignments (`2001::/23`)
            || (matches!(addr.segments(), [0x2001, b, _, _, _, _, _, _] if b < 0x200)
                && !(
                    // Port Control Protocol Anycast (`2001:1::1`)
                    u128::from_be_bytes(addr.octets()) == 0x2001_0001_0000_0000_0000_0000_0000_0001
                    // Traversal Using Relays around NAT Anycast (`2001:1::2`)
                    || u128::from_be_bytes(addr.octets()) == 0x2001_0001_0000_0000_0000_0000_0000_0002
                    // AMT (`2001:3::/32`)
                    || matches!(addr.segments(), [0x2001, 3, _, _, _, _, _, _])
                    // AS112-v6 (`2001:4:112::/48`)
                    || matches!(addr.segments(), [0x2001, 4, 0x112, _, _, _, _, _])
                    // ORCHIDv2 (`2001:20::/28`)
                    // Drone Remote ID Protocol Entity Tags (DETs) Prefix (`2001:30::/28`)`
                    || matches!(addr.segments(), [0x2001, b, _, _, _, _, _, _] if (0x20..=0x3F).contains(&b))
                ))
            // 6to4 (`2002::/16`) – it's not explicitly documented as globally reachable,
            // IANA says N/A.
            || matches!(addr.segments(), [0x2002, _, _, _, _, _, _, _])
            || ((addr.segments()[0] == 0x2001) && (addr.segments()[1] == 0xdb8)) // || addr.is_documentation()
            || (addr.segments()[0] & 0xfe00) == 0xfc00 // addr.is_unique_local()
            || (addr.segments()[0] & 0xffc0) == 0xfe80 // addr.is_unicast_link_local()
            || (addr.segments()[0] & 0xffc0) == 0xfec0 // deprecated site-local
            || addr.is_multicast()
	)
}

/// Addresses that reach this machine: loopback, plus the unspecified address (`0.0.0.0` / `::`),
/// which Linux treats as "connect to self".
///
/// Callers must pass a canonical address (see [`IpAddr::to_canonical`]) so IPv4-mapped IPv6
/// forms like `::ffff:127.0.0.1` are caught too.
fn is_local_host(addr: IpAddr) -> bool {
	addr.is_loopback() || addr.is_unspecified()
}

/// Whether `addr` is assigned to one of this machine's network interfaces. Connecting to one is
/// local traffic, which firewalls for outside traffic usually don't see. Read every time because
/// addresses change. If they can't be read, every address counts as our own.
fn is_own_addr(addr: IpAddr) -> bool {
	let Ok(mut interfaces) = nix::ifaddrs::getifaddrs() else {
		return true;
	};
	interfaces.any(|x| {
		x.address.is_some_and(|x| match addr {
			IpAddr::V4(addr) => x.as_sockaddr_in().is_some_and(|x| x.ip() == addr),
			IpAddr::V6(addr) => x.as_sockaddr_in6().is_some_and(|x| x.ip() == addr),
		})
	})
}

/// Whether `queried` is `host` completed with a DNS search domain. Both must be normalized.
fn is_search_expansion(queried: &str, host: &str) -> bool {
	queried
		.strip_prefix(host)
		.is_some_and(|x| x.starts_with('.'))
}

/// Whether `host` is an IP address in any form a resolver might accept: plain, bracketed IPv6
/// (`[::1]`), or the legacy `inet_aton` shorthands the system resolver understands
/// (`2130706433`, `0x7f.1`, `127.1`). Expects a lowercased host.
fn is_ip_literal(host: &str) -> bool {
	if IpAddr::from_str(host).is_ok() {
		return true;
	}
	if let Some(inner) = host.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
		if Ipv6Addr::from_str(inner).is_ok() {
			return true;
		}
	}
	let parts: Vec<&str> = host.split('.').collect();
	parts.len() <= 4
		&& parts.iter().all(|part| {
			if let Some(hex) = part.strip_prefix("0x") {
				!hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
			} else {
				!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
			}
		})
}

/// Normalize a hostname before matching it against host regexes, so `EXAMPLE.com.` can't slip
/// past a rule written for `example.com`. DNS names are case-insensitive and a trailing dot only
/// marks the name as fully qualified. Every trailing dot goes: stripping one would turn
/// `example.com..` into the resolvable `example.com.`.
fn normalize_host(host: &str) -> String {
	host.trim_end_matches('.').to_ascii_lowercase()
}
/// The address whose class decides whether a connection is allowed. IPv6 forms that carry an
/// IPv4 address get checked as that IPv4 address:
/// - `::ffff:a.b.c.d` (IPv4-mapped)
/// - `64:ff9b::a.b.c.d` (well-known NAT64 prefix, so `64:ff9b::a00:5` can't reach `10.0.0.5`
///   through a NAT64 gateway)
/// - `::a.b.c.d` (deprecated IPv4-compatible; `::` and `::1` stay as they are)
///
/// The original address is still the one connected to.
fn filter_addr(addr: IpAddr) -> IpAddr {
	let IpAddr::V6(v6) = addr.to_canonical() else {
		return addr.to_canonical();
	};
	let seg = v6.segments();
	let embedded = Ipv4Addr::from(u32::from_be_bytes(
		v6.octets()[12..16].try_into().expect("slice is 4 bytes"),
	));
	match seg {
		[0x64, 0xff9b, 0, 0, 0, 0, _, _] => IpAddr::V4(embedded),
		[0, 0, 0, 0, 0, 0, _, _] if !v6.is_unspecified() && !v6.is_loopback() => {
			IpAddr::V4(embedded)
		}
		_ => IpAddr::V6(v6),
	}
}

fn is_global(addr: IpAddr) -> bool {
	match addr {
		IpAddr::V4(x) => ipv4_is_global(x),
		IpAddr::V6(x) => ipv6_is_global(x),
	}
}

/// Parse a wispnet host: `<base64>.wisp`, where the base64 decodes to the decimal server id,
/// optionally followed by `-` and the server's access token in hex (private servers).
fn parse_wispnet_host(host: &str) -> Option<(u32, Option<u128>)> {
	let decoded = BASE64_STANDARD.decode(host.split(".wisp").next()?).ok()?;
	let decoded = std::str::from_utf8(&decoded).ok()?;
	match decoded.split_once('-') {
		Some((id, token)) => Some((
			id.parse().ok()?,
			Some(u128::from_str_radix(token, 16).ok()?),
		)),
		None => Some((decoded.parse().ok()?, None)),
	}
}

/// A host as shown in stats: the access token of a private wispnet server is left out, since
/// stats are unauthenticated and the token is what grants access.
pub fn redact_wispnet_host(host: &str) -> String {
	match parse_wispnet_host(host) {
		Some((id, Some(_))) if host.ends_with(".wisp") => {
			format!("{}.wisp", BASE64_STANDARD.encode(id.to_string()))
		}
		_ => host.to_string(),
	}
}

/// A packet as shown in logs: see [`redact_wispnet_host`].
pub fn redact_packet(packet: &ConnectPacket) -> ConnectPacket {
	ConnectPacket {
		host: redact_wispnet_host(&packet.host),
		..packet.clone()
	}
}

pub enum ResolvedPacket {
	Valid(ConnectPacket),
	/// Wispnet server id, access token (required for private servers), packet.
	ValidWispnet(u32, Option<u128>, ConnectPacket),
	NoResolvedAddrs,
	Blocked,
	Invalid,
}

impl ClientStream {
	pub async fn resolve(packet: ConnectPacket) -> anyhow::Result<ResolvedPacket> {
		if CONFIG.wisp.has_wispnet() && packet.host.ends_with(".wisp") {
			// anything after the first `.wisp` is ignored, so the host could be padded up to the
			// message size, and it is kept in memory
			if packet.host.len() > 255 {
				return Ok(ResolvedPacket::Invalid);
			}
			debug!("routing {:?} through wispnet", redact_packet(&packet));
			let (server_id, token) =
				parse_wispnet_host(&packet.host).context("invalid wispnet host")?;
			return Ok(ResolvedPacket::ValidWispnet(server_id, token, packet));
		}

		cfg_if! {
			if #[cfg(feature = "twisp")] {
				if let StreamType::Other(ty) = packet.stream_type {
					if ty == crate::handle::wisp::twisp::STREAM_TYPE && CONFIG.stream.allow_twisp && CONFIG.wisp.wisp_v2 {
						return Ok(ResolvedPacket::Valid(packet));
					}
					return Ok(ResolvedPacket::Invalid);
				}
			} else {
				if matches!(packet.stream_type, StreamType::Other(_)) {
					return Ok(ResolvedPacket::Invalid);
				}
			}
		}

		// after the wispnet and twisp branches: wispnet ids are case-sensitive base64 and a twisp
		// "host" is a command line
		let packet = ConnectPacket {
			host: normalize_host(&packet.host),
			..packet
		};

		if !is_plain_host(&packet.host) {
			return Ok(ResolvedPacket::Blocked);
		}

		// UDP can't go through the proxy, and going direct would leak the server's address
		if (!CONFIG.stream.allow_udp || PROXY.is_some()) && packet.stream_type == StreamType::Udp {
			return Ok(ResolvedPacket::Blocked);
		}

		if CONFIG
			.stream
			.blocked_ports()
			.iter()
			.any(|x| x.contains(&packet.port))
			&& !CONFIG
				.stream
				.allowed_ports()
				.iter()
				.any(|x| x.contains(&packet.port))
		{
			return Ok(ResolvedPacket::Blocked);
		}

		if is_ip_literal(&packet.host) {
			if !CONFIG.stream.allow_direct_ip {
				return Ok(ResolvedPacket::Blocked);
			}
		}

		if rules_block(&packet.host, packet.stream_type) {
			return Ok(ResolvedPacket::Blocked);
		}

		// a name an allow rule names explicitly is exempt from the resolved-address check below,
		// so `block_hosts = [".*"]` + `allow_hosts = ["example\\.com"]` keeps working
		let name_allowed = allowed_set(packet.stream_type).is_match(&packet.host)
			|| CONFIG.stream.allowed_hosts().is_match(&packet.host);

		// remote-DNS proxies resolve hostnames themselves; IP literals still get the IP checks
		if PROXY.as_ref().is_some_and(ProxyConfig::remote_dns) && !is_ip_literal(&packet.host) {
			return Ok(ResolvedPacket::Valid(packet));
		}

		let (queried, addrs) = RESOLVER
			.resolve(packet.host.clone())
			.await
			.context("failed to resolve hostname")?;

		// `secret` can resolve as `secret.corp.internal`, which may be what the rules name
		if let Some(queried) = queried.map(|x| normalize_host(&x)) {
			if !name_allowed
				&& is_search_expansion(&queried, &packet.host)
				&& rules_block(&queried, packet.stream_type)
			{
				return Ok(ResolvedPacket::Blocked);
			}
		}

		let packet = addrs
			.filter(|x| CONFIG.server.resolve_ipv6 || x.is_ipv4())
			.map(|addr| {
				// connect to `::ffff:a.b.c.d` as plain IPv4
				let addr = addr.to_canonical();
				// check addresses with an embedded IPv4 address against the IPv4 rules
				let checked = filter_addr(addr);

				// the host rules also apply to what the name resolved to, or any DNS name (or
				// other spelling of the address) pointing at a blocked IP would get through
				if !name_allowed
					&& (rules_block(&addr.to_string(), packet.stream_type)
						|| rules_block(&checked.to_string(), packet.stream_type))
				{
					return ResolvedPacket::Blocked;
				}

				if is_local_host(checked) && !CONFIG.stream.allow_loopback {
					return ResolvedPacket::Blocked;
				}

				// an allow rule can exempt a service on this machine that is meant to be public
				if !CONFIG.stream.allow_loopback && !name_allowed && is_own_addr(checked) {
					return ResolvedPacket::Blocked;
				}

				// stats are unauthenticated, and often bound to loopback to keep clients out
				if CONFIG.server.stats_port() == Some(packet.port)
					&& (is_local_host(checked) || is_own_addr(checked))
				{
					return ResolvedPacket::Blocked;
				}

				if checked.is_multicast() && !CONFIG.stream.allow_multicast {
					return ResolvedPacket::Blocked;
				}

				if (is_global(checked) && !CONFIG.stream.allow_global)
					|| (!is_global(checked) && !CONFIG.stream.allow_non_global)
				{
					return ResolvedPacket::Blocked;
				}

				ResolvedPacket::Valid(ConnectPacket {
					stream_type: packet.stream_type,
					host: addr.to_string(),
					port: packet.port,
				})
			})
			.next();

		Ok(packet.unwrap_or(ResolvedPacket::NoResolvedAddrs))
	}

	pub async fn connect(packet: ConnectPacket) -> anyhow::Result<Self> {
		match packet.stream_type {
			StreamType::Tcp => {
				let stream = if let Some(proxy) = &*PROXY {
					crate::proxy::connect(proxy, &packet.host, packet.port)
						.await
						.with_context(|| format!("failed to connect to host {} via proxy", packet.host))?
				} else {
					let ipaddr = IpAddr::from_str(&packet.host)
						.context("failed to parse hostname as ipaddr")?;
					timeout(
						CONNECT_TIMEOUT,
						TcpStream::connect(SocketAddr::new(ipaddr, packet.port)),
					)
					.await
					.context("timed out")
					.and_then(|x| x.map_err(Into::into))
					.with_context(|| format!("failed to connect to host {}", packet.host))?
				};

				if CONFIG.stream.tcp_nodelay {
					stream
						.set_nodelay(true)
						.context("failed to set tcp nodelay")?;
				}

				Ok(ClientStream::Tcp(stream))
			}
			StreamType::Udp => {
				if !CONFIG.stream.allow_udp || PROXY.is_some() {
					return Ok(ClientStream::Blocked);
				}

				let ipaddr =
					IpAddr::from_str(&packet.host).context("failed to parse hostname as ipaddr")?;

				let bind_addr = if ipaddr.is_ipv4() {
					SocketAddr::new(Ipv4Addr::new(0, 0, 0, 0).into(), 0)
				} else {
					SocketAddr::new(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0).into(), 0)
				};

				let stream = UdpSocket::bind(bind_addr).await?;

				stream.connect(SocketAddr::new(ipaddr, packet.port)).await?;

				Ok(ClientStream::Udp(stream))
			}
			#[cfg(feature = "twisp")]
			StreamType::Other(crate::handle::wisp::twisp::STREAM_TYPE) => {
				if !CONFIG.stream.allow_twisp {
					return Ok(ClientStream::Blocked);
				}

				let cmdline: Vec<std::ffi::OsString> = shell_words::split(&packet.host)?
					.into_iter()
					.map(Into::into)
					.collect();
				let (pty, pts) = pty_process::open()?;

				let Some((program, args)) = cmdline.split_first() else {
					return Ok(ClientStream::Invalid);
				};
				let cmd = pty_process::Command::new(program)
					.args(args)
					// the stream future is cancelled when the client disconnects, which skips
					// the kill at the end of `handle_twisp`
					.kill_on_drop(true)
					.spawn(pts)?;

				Ok(ClientStream::Pty(cmd, pty))
			}
			StreamType::Other(_) => Ok(ClientStream::Invalid),
		}
	}
}

pub enum WebSocketFrame {
	Data(BytesMut),
	Close,
	Ignore,
}

pub struct WebSocketStreamWrapper(pub WebSocketStream<TokioIo<Upgraded>>, pub PingLimiter);

impl WebSocketStreamWrapper {
	pub fn new(ws: WebSocketStream<TokioIo<Upgraded>>) -> Self {
		Self(ws, PingLimiter::default())
	}

	pub async fn read(&mut self) -> Option<anyhow::Result<WebSocketFrame>> {
		let frame = self.0.next().await?;
		// the pong backlog is only a problem while the client isn't reading. This wrapper is used
		// from one task, so polling the flush here can't steal another task's waker.
		if matches!(self.0.flush().now_or_never(), Some(Ok(()))) {
			self.1.flushed();
		}
		match frame {
			Ok(frame) if frame.is_binary() || frame.is_text() => {
				Some(Ok(WebSocketFrame::Data(frame.into_payload().into())))
			}
			Ok(frame) if frame.is_close() => Some(Ok(WebSocketFrame::Close)),
			Ok(frame) if frame.is_ping() && !self.1.record() => Some(Err(PingFlood.into())),
			Ok(_) => Some(Ok(WebSocketFrame::Ignore)),
			Err(err) => Some(Err(err.into())),
		}
	}

	pub async fn write(&mut self, data: impl Into<Payload>) -> Result<(), tokio_websockets::Error> {
		self.0.send(Message::binary(data)).await?;
		self.1.flushed();
		Ok(())
	}

	pub async fn close(
		&mut self,
		code: CloseCode,
		reason: &str,
	) -> Result<(), tokio_websockets::Error> {
		// `Message::close` panics on reasons over 123 bytes (which aborts the process in release),
		// and callers pass error strings we don't control
		let mut end = reason.len().min(123);
		while !reason.is_char_boundary(end) {
			end -= 1;
		}
		self.0.send(Message::close(Some(code), &reason[..end])).await?;
		self.0.close().await
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn canon(s: &str) -> IpAddr {
		IpAddr::from_str(s).unwrap().to_canonical()
	}

	#[test]
	fn local_host_covers_unspecified_and_mapped_loopback() {
		for s in ["127.0.0.1", "127.8.9.10", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "::ffff:0.0.0.0"] {
			assert!(is_local_host(canon(s)), "{s}");
		}
		for s in ["1.1.1.1", "10.0.0.1", "::ffff:1.1.1.1", "2606:4700::1111"] {
			assert!(!is_local_host(canon(s)), "{s}");
		}
	}

	#[test]
	fn link_local_v6_is_not_global() {
		assert!(!is_global(canon("fe80::1")));
		assert!(!is_global(canon("febf::1")));
		assert!(!is_global(canon("fd00::1")));
		assert!(is_global(canon("2606:4700::1111")));
		// mapped addresses get the IPv4 rules once canonicalized
		assert!(!is_global(canon("::ffff:192.168.1.1")));
		assert!(is_global(canon("::ffff:1.1.1.1")));
	}

	#[test]
	fn multicast_site_local_and_azure_host_are_not_global() {
		for s in ["224.0.0.251", "239.255.255.250", "ff02::fb", "fec0::1", "168.63.129.16"] {
			assert!(!is_global(canon(s)), "{s}");
		}
		assert!(is_global(canon("168.63.129.17")));
	}

	#[test]
	fn own_addresses() {
		assert!(is_own_addr(canon("127.0.0.1")));
		// TEST-NET-1, never assigned
		assert!(!is_own_addr(canon("192.0.2.1")));
	}

	#[test]
	fn search_expansion() {
		assert!(is_search_expansion("secret.corp.internal", "secret"));
		assert!(!is_search_expansion("secret", "secret"));
		assert!(!is_search_expansion("secrets.corp.internal", "secret"));
		assert!(!is_search_expansion("", "::1"));
	}

	#[test]
	fn embedded_ipv4_is_checked_as_ipv4() {
		let f = |s: &str| filter_addr(IpAddr::from_str(s).unwrap());
		assert_eq!(f("64:ff9b::a00:5"), canon("10.0.0.5"));
		assert_eq!(f("64:ff9b::7f00:1"), canon("127.0.0.1"));
		assert_eq!(f("::7f00:1"), canon("127.0.0.1"));
		assert_eq!(f("::ffff:192.168.1.1"), canon("192.168.1.1"));
		assert!(is_local_host(f("64:ff9b::7f00:1")));
		assert!(!is_global(f("64:ff9b::a9fe:a9fe")));
		assert!(is_global(f("64:ff9b::101:101")));
		// unchanged
		assert_eq!(f("::"), canon("::"));
		assert_eq!(f("::1"), canon("::1"));
		assert_eq!(f("2606:4700::1111"), canon("2606:4700::1111"));
		assert_eq!(f("1.1.1.1"), canon("1.1.1.1"));
	}

	#[test]
	fn ip_literal_forms() {
		for s in ["127.0.0.1", "::1", "[::1]", "2130706433", "0x7f.1", "127.1", "0x7f000001"] {
			assert!(is_ip_literal(s), "{s}");
		}
		for s in ["example.com", "deadbeef", "1.example", "0x.1", "1..2", "a.b.c.d.e"] {
			assert!(!is_ip_literal(s), "{s}");
		}
	}

	#[test]
	fn wispnet_host_forms() {
		let host = |s: &str| format!("{}.wisp", BASE64_STANDARD.encode(s));
		assert_eq!(parse_wispnet_host(&host("42")), Some((42, None)));
		assert_eq!(parse_wispnet_host(&host("42-ff")), Some((42, Some(255))));
		let token = u128::MAX - 5;
		assert_eq!(
			parse_wispnet_host(&host(&format!("7-{token:032x}"))),
			Some((7, Some(token)))
		);
		for bad in ["", "x", "42-", "42-zz", "-ff", "4294967296"] {
			assert_eq!(parse_wispnet_host(&host(bad)), None, "{bad}");
		}
		assert_eq!(parse_wispnet_host("!!!.wisp"), None);

		assert_eq!(redact_wispnet_host(&host("42-ff")), host("42"));
		assert_eq!(redact_wispnet_host(&host("42")), host("42"));
		assert_eq!(redact_wispnet_host("example.com"), "example.com");

		let packet = ConnectPacket {
			stream_type: StreamType::Tcp,
			host: host("42-ff"),
			port: 80,
		};
		let redacted = redact_packet(&packet);
		assert_eq!((redacted.host, redacted.port), (host("42"), 80));
	}

	#[test]
	fn host_normalization() {
		assert_eq!(normalize_host("EXAMPLE.Com."), "example.com");
		assert_eq!(normalize_host("example.com"), "example.com");
		assert_eq!(normalize_host("127.0.0.1"), "127.0.0.1");
		assert_eq!(normalize_host("example.com.."), "example.com");
	}

	#[test]
	fn plain_hosts() {
		for s in ["example.com", "xn--bcher-kva.example", "127.0.0.1", "::1"] {
			assert!(is_plain_host(s), "{s}");
		}
		for s in ["ex\\ample.com", "\\145xample.com", "ｅxample.com"] {
			assert!(!is_plain_host(s), "{s}");
		}
	}

	#[test]
	fn host_rules() {
		let set = |x: &[&str]| RegexSet::new(x).unwrap();
		let none = set(&[]);
		let blocked = set(&[r"^169\.254\.169\.254$", r"^example\.com$"]);

		// general block, also used on resolved addresses
		assert!(host_blocked("169.254.169.254", &none, &none, &none, &blocked));
		assert!(host_blocked("example.com", &none, &none, &none, &blocked));
		assert!(!host_blocked("1.1.1.1", &none, &none, &none, &blocked));
		// general and type-specific allow rules override a general block
		assert!(!host_blocked("example.com", &none, &none, &set(&["example"]), &blocked));
		assert!(!host_blocked("example.com", &set(&["example"]), &none, &none, &blocked));
		// only a type-specific allow rule overrides a type-specific block
		assert!(host_blocked("example.com", &none, &blocked, &set(&["example"]), &none));
		assert!(!host_blocked("example.com", &set(&["example"]), &blocked, &none, &none));
	}
}
