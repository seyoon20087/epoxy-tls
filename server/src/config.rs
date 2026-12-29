use std::{collections::HashMap, net::IpAddr, ops::RangeInclusive, path::PathBuf};

use cfg_if::cfg_if;
use clap::{Parser, ValueEnum};
use lazy_static::lazy_static;
use log::LevelFilter;
use regex::RegexSet;
use serde::{Deserialize, Serialize};
use wisp_mux::{
	extensions::{
		cert::{CertAuthProtocolExtension, CertAuthProtocolExtensionBuilder},
		motd::MotdProtocolExtensionBuilder,
		password::{PasswordProtocolExtension, PasswordProtocolExtensionBuilder},
		udp::UdpProtocolExtensionBuilder,
		AnyProtocolExtensionBuilder,
	},
	WispV2Handshake,
};

use crate::{handle::wisp::utils::get_certificates_from_paths, CLI, CONFIG, RESOLVER};

/// Parsed `certificate_extension_keys`. The config is immutable after startup, so one load is
/// enough.
static CERT_AUTH_KEYS: tokio::sync::OnceCell<Vec<wisp_mux::extensions::cert::VerifyKey>> =
	tokio::sync::OnceCell::const_new();

pub const VERSION_STRING: &str = concat!(
	"git ",
	env!("VERGEN_GIT_SHA"),
	", dirty ",
	env!("VERGEN_GIT_DIRTY"),
	", compiled with rustc ",
	env!("VERGEN_RUSTC_SEMVER"),
	" on ",
	env!("VERGEN_RUSTC_HOST_TRIPLE")
);

#[derive(Serialize, Deserialize, Default, Debug, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum SocketType {
	/// TCP socket listener.
	#[default]
	Tcp,
	/// TCP socket listener with TLS.
	TlsTcp,
	/// Unix socket listener.
	Unix,
	/// Unix socket listener with TLS.
	TlsUnix,
	/// File "socket" "listener".
	/// "Accepts" a "connection" immediately.
	File,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(rename_all = "lowercase")]
pub enum SocketTransport {
	/// WebSocket transport.
	#[default]
	WebSocket,
	/// Little-endian u32 length-delimited codec. See
	/// [tokio-util](https://docs.rs/tokio-util/latest/tokio_util/codec/length_delimited/index.html)
	/// for more information.
	LengthDelimitedLe,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeFlavor {
	/// Single-threaded tokio runtime.
	SingleThread,
	/// Multi-threaded tokio runtime.
	#[default]
	MultiThread,
	/// Alternate multi-threaded tokio runtime.
	#[cfg(tokio_unstable)]
	MultiThreadAlt,
	/// Thread-per-core tokio runtimes.
	ThreadPerCore,
}

impl RuntimeFlavor {
	pub fn is_thread_per_core(&self) -> bool {
		match self {
			Self::ThreadPerCore => true,
			_ => false,
		}
	}
}

pub type BindAddr = (SocketType, String);

#[derive(Serialize, Deserialize, Debug)]
#[serde(untagged)]
pub enum StatsEndpoint {
	/// Stats on the same listener as the Wisp server.
	SameServer(String),
	/// Stats on this address and socket type.
	SeparateServer(BindAddr),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
	/// Address and socket type to listen on.
	pub bind: BindAddr,
	/// Transport to listen on.
	pub transport: SocketTransport,
	/// Whether or not to resolve and connect to IPV6 upstream addresses.
	pub resolve_ipv6: bool,
	/// Whether or not to enable TCP nodelay on client TCP streams.
	pub tcp_nodelay: bool,
	/// Whether or not to set "raw mode" for the file.
	pub file_raw_mode: bool,
	/// Keypair (public, private) in PEM format for TLS.
	pub tls_keypair: Option<[PathBuf; 2]>,
	/// File mode applied to unix sockets after binding (e.g. `0o660` in TOML). By default the
	/// socket gets the process umask, which often makes it connectable by every local user.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub unix_socket_permissions: Option<u32>,

	/// Where to listen for stats requests over HTTP. Stats are unauthenticated and include the
	/// server config plus every connected client's address and destinations, so prefer a
	/// separate private bind address over a path on the public listener (or set
	/// `stats_hide_clients`).
	pub stats_endpoint: Option<StatsEndpoint>,
	/// Leave per-client details (addresses, destinations) and the server config (usernames,
	/// file paths, host rules) out of stats; only a client count and memory use are shown.
	pub stats_hide_clients: bool,

	/// Whether or not to search for the x-real-ip or x-forwarded-for headers. Only enable this
	/// behind a reverse proxy that sets them.
	pub use_real_ip_headers: bool,
	/// The only header to trust with `use_real_ip_headers`. Set it to the one your reverse proxy
	/// sets: by default x-real-ip wins over x-forwarded-for, so if the proxy only sets the latter,
	/// clients can send their own x-real-ip.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub real_ip_header: Option<String>,
	/// String sent to a request that is not a websocket upgrade request.
	pub non_ws_response: String,
	/// If non-empty, browser WebSocket upgrades whose `Origin` header is not in this list are
	/// rejected. Set this when the server is reachable from a user's browser (localhost or an
	/// intranet) so arbitrary websites can't use it as a proxy. Requests without an `Origin`
	/// header (non-browser clients) are always allowed.
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub allowed_origins: Vec<String>,

	/// Max WebSocket message (or length-delimited frame) size that can be recieved. This includes
	/// the 5 byte Wisp header: libcurl.js sends 64 KiB of data per packet, so it needs 65541.
	pub max_message_size: usize,
	/// Max client connections open at once (0 = unlimited). Connections over the limit are
	/// closed as soon as they are accepted. Keep this plus `stream.max_outbound_connections`
	/// below the process file descriptor limit.
	pub max_connections: usize,
	/// Max client connections open at once from one IP address (one /64 for IPv6); 0 =
	/// unlimited. Stops a single host from taking every `max_connections` slot. The address is
	/// the socket peer, or the header's with `use_real_ip_headers`. Leave this at 0 behind a
	/// reverse proxy without `use_real_ip_headers`: every client would share the proxy's address.
	/// Unix socket clients are only limited with `use_real_ip_headers`.
	pub max_connections_per_ip: usize,

	/// Server log level.
	pub log_level: LevelFilter,
	/// Runtime type.
	pub runtime: RuntimeFlavor,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolExtension {
	/// Wisp version 2 UDP protocol extension.
	Udp,
	/// Wisp version 2 MOTD protocol extension.
	Motd,
	/// Unofficial Wispnet-like protocol extension.
	Wispnet,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolExtensionAuth {
	/// Wisp version 2 password authentication protocol extension.
	Password,
	/// Wisp version 2 certificate authentication protocol extension.
	Certificate,
}

/// Never write real passwords out (serialized config is served by the stats endpoint).
#[doc(hidden)]
fn serialize_redacted_passwords<S: serde::Serializer>(
	users: &HashMap<String, String>,
	serializer: S,
) -> Result<S::Ok, S::Error> {
	use serde::ser::SerializeMap;
	let mut map = serializer.serialize_map(Some(users.len()))?;
	for user in users.keys() {
		map.serialize_entry(user, "<redacted>")?;
	}
	map.end()
}

/// Never write proxy credentials out (serialized config is served by the stats endpoint).
#[doc(hidden)]
fn serialize_redacted_proxy<S: serde::Serializer>(
	proxy: &Option<String>,
	serializer: S,
) -> Result<S::Ok, S::Error> {
	match proxy {
		Some(x) => serializer.serialize_some(&crate::proxy::redact(x)),
		None => serializer.serialize_none(),
	}
}

#[doc(hidden)]
fn default_motd() -> String {
	// no version/commit here: the MOTD goes to every client before authentication, and an exact
	// build string helps attackers match known bugs. Set `motd_extension` to advertise one.
	"epoxy_server".to_string()
}

#[doc(hidden)]
fn is_default_motd(str: &String) -> bool {
	*str == default_motd()
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WispConfig {
	/// Allow legacy wsproxy connections.
	pub allow_wsproxy: bool,
	/// Buffer size advertised to the client, in messages per stream. While an upstream is not
	/// reading, a client may keep this many messages of up to `server.max_message_size` bytes
	/// queued per stream, so server memory is bounded by `buffer_size * max_message_size`
	/// times `stream.max_streams_per_client` (per client) or `stream.max_outbound_connections`
	/// (in total).
	pub buffer_size: u32,
	/// Prefix of Wisp server. Do NOT add a trailing slash here.
	pub prefix: String,

	/// Whether or not to use Wisp version 2.
	pub wisp_v2: bool,
	/// Wisp version 2 extensions advertised.
	pub extensions: Vec<ProtocolExtension>,
	/// Wisp version 2 authentication extension advertised.
	pub auth_extension: Option<ProtocolExtensionAuth>,

	#[cfg(feature = "speed-limit")]
	/// Read limit in bytes/second for all streams in a wisp connection.
	pub read_limit: f64,
	#[cfg(feature = "speed-limit")]
	/// Write limit in bytes/second for all streams in a wisp connection.
	pub write_limit: f64,

	#[serde(
		skip_serializing_if = "HashMap::is_empty",
		serialize_with = "serialize_redacted_passwords"
	)]
	/// Wisp version 2 password authentication extension username/passwords.
	pub password_extension_users: HashMap<String, String>,
	pub password_extension_required: bool,
	#[serde(skip_serializing_if = "Vec::is_empty")]
	/// Wisp version 2 certificate authentication extension public ed25519 pem keys.
	pub certificate_extension_keys: Vec<PathBuf>,
	pub certificate_extension_required: bool,

	#[serde(skip_serializing_if = "is_default_motd")]
	/// Wisp version 2 MOTD extension message.
	pub motd_extension: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StreamConfig {
	/// Whether or not to enable TCP nodelay.
	pub tcp_nodelay: bool,
	/// Buffer size of reads from TCP sockets.
	pub buffer_size: usize,

	/// Whether or not to allow Wisp clients to create UDP streams.
	pub allow_udp: bool,
	/// Whether or not to enable nonstandard legacy wsproxy UDP streams.
	pub allow_wsproxy_udp: bool,
	/// Whether or not to allow `TWisp` streams. This lets clients run arbitrary commands as the
	/// server user: only enable it together with a required `auth_extension`.
	#[cfg(feature = "twisp")]
	pub allow_twisp: bool,

	/// DNS servers to resolve with. Will default to system configuration.
	pub dns_servers: Vec<IpAddr>,

	/// Upstream proxy for outbound TCP streams, e.g. `socks5h://user:pass@127.0.0.1:9050`.
	/// Schemes: `socks4`, `socks4a`, `socks5`, `socks5h`, `http` (CONNECT). With `socks4a` and
	/// `socks5h` the proxy resolves hostnames, so the loopback/global/non-global/multicast IP
	/// checks only apply to IP-literal hosts; host regexes and port rules still apply. UDP
	/// streams are refused while a proxy is set.
	#[serde(
		skip_serializing_if = "Option::is_none",
		serialize_with = "serialize_redacted_proxy"
	)]
	pub proxy: Option<String>,

	/// Whether or not to allow connections to IP addresses.
	pub allow_direct_ip: bool,
	/// Whether or not to allow connections to loopback IP addresses and to this machine's own
	/// addresses. For the latter, a host named by an allow rule is exempt, e.g. a public website
	/// on the same machine. A separate stats port is never reachable.
	pub allow_loopback: bool,
	/// Whether or not to allow connections to multicast IP addresses. Also needs
	/// `allow_non_global`.
	pub allow_multicast: bool,

	/// Whether or not to allow connections to globally-routable IP addresses.
	pub allow_global: bool,
	/// Whether or not to allow connections to non-globally-routable IP addresses.
	pub allow_non_global: bool,

	/// Regex exceptions to `block_tcp_hosts` and `block_hosts` for TCP connections. Allow rules
	/// only override block rules and restrict nothing on their own: for an allowlist, also set
	/// the block rule to match everything (`block_hosts = [".*"]`).
	pub allow_tcp_hosts: Vec<String>,
	/// Regex blocklist of hosts for TCP connections.
	pub block_tcp_hosts: Vec<String>,

	/// Regex exceptions to `block_udp_hosts` and `block_hosts` for UDP connections. See
	/// `allow_tcp_hosts`.
	pub allow_udp_hosts: Vec<String>,
	/// Regex blocklist of hosts for UDP connections.
	pub block_udp_hosts: Vec<String>,

	/// Regex exceptions to `block_hosts`. See `allow_tcp_hosts`.
	pub allow_hosts: Vec<String>,
	/// Regex blocklist of hosts. Also matched against the address a host resolves to.
	pub block_hosts: Vec<String>,

	/// Port ranges exempt from `block_ports`. Format is `[lower_bound, upper_bound]`. Like the
	/// host allow rules, this restricts nothing on its own: for an allowlist, also set
	/// `block_ports = [[0, 65535]]`.
	pub allow_ports: Vec<Vec<u16>>,
	/// Range blocklist of ports. Format is `[lower_bound, upper_bound]`.
	pub block_ports: Vec<Vec<u16>>,

	/// Max streams one client connection may have open at once (0 = unlimited). Streams over
	/// the limit are closed with `ServerStreamThrottled`. Each stream can hold up to
	/// `wisp.buffer_size * server.max_message_size` bytes queued (see `wisp.buffer_size`). UDP
	/// streams queue 256 messages, so each counts as `256 / wisp.buffer_size` streams (rounded up)
	/// here and in `max_outbound_connections`.
	pub max_streams_per_client: usize,
	/// Max upstream streams/connections across all clients (0 = unlimited). Set this below the
	/// process file descriptor limit so clients can't exhaust it.
	pub max_outbound_connections: usize,
}

#[derive(Debug, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
	/// Server-specific config.
	pub server: ServerConfig,
	/// Wisp-specific configuration.
	pub wisp: WispConfig,
	/// Individual stream-specific configuration.
	pub stream: StreamConfig,
}

#[doc(hidden)]
#[derive(Debug)]
struct ConfigCache {
	pub blocked_ports: Vec<RangeInclusive<u16>>,
	pub allowed_ports: Vec<RangeInclusive<u16>>,

	pub allowed_hosts: RegexSet,
	pub blocked_hosts: RegexSet,

	pub allowed_tcp_hosts: RegexSet,
	pub blocked_tcp_hosts: RegexSet,

	pub allowed_udp_hosts: RegexSet,
	pub blocked_udp_hosts: RegexSet,
}

/// Panics on anything but `[low, high]`: a reversed or longer list would silently block less than
/// it says.
#[doc(hidden)]
fn port_range(range: &Vec<u16>) -> RangeInclusive<u16> {
	match range[..] {
		[low, high] if low <= high => low..=high,
		_ => panic!("invalid port range {range:?} in allow_ports or block_ports: must be [low, high]"),
	}
}

lazy_static! {
	#[doc(hidden)]
	static ref CONFIG_CACHE: ConfigCache = {
		ConfigCache {
			allowed_ports: CONFIG
				.stream
				.allow_ports
				.iter()
				.map(port_range)
				.collect(),
			blocked_ports: CONFIG
				.stream
				.block_ports
				.iter()
				.map(port_range)
				.collect(),

			allowed_hosts: RegexSet::new(&CONFIG.stream.allow_hosts).unwrap(),
			blocked_hosts: RegexSet::new(&CONFIG.stream.block_hosts).unwrap(),

			allowed_tcp_hosts: RegexSet::new(&CONFIG.stream.allow_tcp_hosts).unwrap(),
			blocked_tcp_hosts: RegexSet::new(&CONFIG.stream.block_tcp_hosts).unwrap(),

			allowed_udp_hosts: RegexSet::new(&CONFIG.stream.allow_udp_hosts).unwrap(),
			blocked_udp_hosts: RegexSet::new(&CONFIG.stream.block_udp_hosts).unwrap(),
		}
	};
}

#[doc(hidden)]
pub async fn validate_config_cache() {
	// constructs regexes
	let _ = CONFIG_CACHE.allowed_ports;
	if let Some(header) = &CONFIG.server.real_ip_header {
		hyper::header::HeaderName::try_from(header).expect("invalid server.real_ip_header");
	}
	// validates wisp config
	CONFIG.wisp.to_opts().await.unwrap();
	// constructs resolver
	RESOLVER.clear_cache();
	// parses proxy url
	let _ = &*crate::proxy::PROXY;
}

impl StatsEndpoint {
	pub fn get_endpoint(&self) -> Option<String> {
		match self {
			Self::SameServer(x) => Some(x.clone()),
			Self::SeparateServer(_) => None,
		}
	}

	pub fn get_bindaddr(&self) -> Option<BindAddr> {
		match self {
			Self::SameServer(_) => None,
			Self::SeparateServer(x) => Some(x.clone()),
		}
	}
}

impl ServerConfig {
	/// Port of the separate TCP stats listener, if there is one.
	#[doc(hidden)]
	pub fn stats_port(&self) -> Option<u16> {
		match &self.stats_endpoint {
			Some(StatsEndpoint::SeparateServer((SocketType::Tcp | SocketType::TlsTcp, addr))) => {
				addr.rsplit_once(':')?.1.parse().ok()
			}
			_ => None,
		}
	}
}

impl Default for ServerConfig {
	fn default() -> Self {
		Self {
			bind: (SocketType::default(), "127.0.0.1:4000".to_string()),
			transport: SocketTransport::default(),
			resolve_ipv6: false,
			tcp_nodelay: true,
			file_raw_mode: false,
			tls_keypair: None,
			unix_socket_permissions: None,

			stats_endpoint: None,
			stats_hide_clients: false,

			use_real_ip_headers: false,
			real_ip_header: None,
			non_ws_response: ":3".to_string(),
			allowed_origins: Vec::new(),

			max_message_size: 64 * 1024 + 5,
			max_connections: 4096,
			max_connections_per_ip: 0,

			log_level: LevelFilter::Info,
			runtime: RuntimeFlavor::default(),
		}
	}
}

impl Default for WispConfig {
	fn default() -> Self {
		Self {
			buffer_size: 128,
			allow_wsproxy: true,
			prefix: String::new(),

			#[cfg(feature = "speed-limit")]
			read_limit: f64::INFINITY,
			#[cfg(feature = "speed-limit")]
			write_limit: f64::INFINITY,

			wisp_v2: true,
			extensions: vec![ProtocolExtension::Udp, ProtocolExtension::Motd],
			auth_extension: None,

			password_extension_users: HashMap::new(),
			password_extension_required: true,
			certificate_extension_keys: Vec::new(),
			certificate_extension_required: true,

			motd_extension: default_motd(),
		}
	}
}

impl WispConfig {
	#[doc(hidden)]
	pub fn has_wispnet(&self) -> bool {
		self.extensions.contains(&ProtocolExtension::Wispnet)
	}

	/// Whether clients must authenticate. An auth extension that is not required can simply be
	/// skipped by the client, which then gets full access.
	#[doc(hidden)]
	pub fn auth_required(&self) -> bool {
		self.wisp_v2
			&& match self.auth_extension {
				Some(ProtocolExtensionAuth::Password) => self.password_extension_required,
				Some(ProtocolExtensionAuth::Certificate) => self.certificate_extension_required,
				None => false,
			}
	}

	#[doc(hidden)]
	pub async fn to_opts(&self) -> anyhow::Result<(Option<WispV2Handshake>, Vec<u8>, u32)> {
		if self.wisp_v2 {
			let mut extensions: Vec<AnyProtocolExtensionBuilder> = Vec::new();
			let mut required_extensions: Vec<u8> = Vec::new();

			if self.extensions.contains(&ProtocolExtension::Udp) {
				extensions.push(AnyProtocolExtensionBuilder::new(
					UdpProtocolExtensionBuilder,
				));
			}

			if self.extensions.contains(&ProtocolExtension::Motd) {
				extensions.push(AnyProtocolExtensionBuilder::new(
					MotdProtocolExtensionBuilder::Server(self.motd_extension.clone()),
				));
			}

			match self.auth_extension {
				Some(ProtocolExtensionAuth::Password) => {
					extensions.push(AnyProtocolExtensionBuilder::new(
						PasswordProtocolExtensionBuilder::new_server(
							self.password_extension_users.clone(),
							self.password_extension_required,
						),
					));
					if self.password_extension_required {
						required_extensions.push(PasswordProtocolExtension::ID);
					}
				}
				Some(ProtocolExtensionAuth::Certificate) => {
					extensions.push(AnyProtocolExtensionBuilder::new(
						CertAuthProtocolExtensionBuilder::new_server(
							// read from disk once (at startup, via `validate_config_cache`), not
							// on every connection before the client has authenticated
							CERT_AUTH_KEYS
								.get_or_try_init(|| {
									get_certificates_from_paths(
										self.certificate_extension_keys.clone(),
									)
								})
								.await?
								.clone(),
							self.certificate_extension_required,
						),
					));
					if self.certificate_extension_required {
						required_extensions.push(CertAuthProtocolExtension::ID);
					}
				}
				None => {}
			}

			Ok((
				Some(WispV2Handshake::new(extensions)),
				required_extensions,
				self.buffer_size,
			))
		} else {
			// auth is a Wisp v2 extension: without v2 it would be silently dropped
			anyhow::ensure!(
				self.auth_extension.is_none(),
				"auth_extension requires wisp_v2 = true"
			);
			Ok((None, Vec::new(), self.buffer_size))
		}
	}
}

impl Default for StreamConfig {
	fn default() -> Self {
		Self {
			tcp_nodelay: true,
			buffer_size: 128 * 1024,

			allow_udp: true,
			allow_wsproxy_udp: false,
			#[cfg(feature = "twisp")]
			allow_twisp: false,

			dns_servers: Vec::new(),
			proxy: None,

			allow_direct_ip: true,
			allow_loopback: true,
			allow_multicast: true,

			allow_global: true,
			allow_non_global: true,

			allow_tcp_hosts: Vec::new(),
			block_tcp_hosts: Vec::new(),

			allow_udp_hosts: Vec::new(),
			block_udp_hosts: Vec::new(),

			allow_hosts: Vec::new(),
			block_hosts: Vec::new(),

			allow_ports: Vec::new(),
			block_ports: Vec::new(),

			max_streams_per_client: 256,
			max_outbound_connections: 16384,
		}
	}
}

impl StreamConfig {
	#[doc(hidden)]
	pub fn allowed_ports(&self) -> &'static [RangeInclusive<u16>] {
		&CONFIG_CACHE.allowed_ports
	}

	#[doc(hidden)]
	pub fn blocked_ports(&self) -> &'static [RangeInclusive<u16>] {
		&CONFIG_CACHE.blocked_ports
	}

	#[doc(hidden)]
	pub fn allowed_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.allowed_hosts
	}

	#[doc(hidden)]
	pub fn blocked_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.blocked_hosts
	}

	#[doc(hidden)]
	pub fn allowed_tcp_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.allowed_tcp_hosts
	}

	#[doc(hidden)]
	pub fn blocked_tcp_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.blocked_tcp_hosts
	}

	#[doc(hidden)]
	pub fn allowed_udp_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.allowed_udp_hosts
	}

	#[doc(hidden)]
	pub fn blocked_udp_hosts(&self) -> &RegexSet {
		&CONFIG_CACHE.blocked_udp_hosts
	}
}

impl Config {
	#[doc(hidden)]
	pub fn ser(&self) -> anyhow::Result<String> {
		Ok(match CLI.format {
			ConfigFormat::Json => serde_json::to_string_pretty(self)?,
			#[cfg(feature = "toml")]
			ConfigFormat::Toml => toml::to_string_pretty(self)?,
			#[cfg(feature = "yaml")]
			ConfigFormat::Yaml => serde_yaml::to_string(self)?,
		})
	}

	#[doc(hidden)]
	pub fn de(string: &str) -> anyhow::Result<Self> {
		Ok(match CLI.format {
			ConfigFormat::Json => serde_json::from_str(string)?,
			#[cfg(feature = "toml")]
			ConfigFormat::Toml => toml::from_str(string)?,
			#[cfg(feature = "yaml")]
			ConfigFormat::Yaml => serde_yaml::from_str(string)?,
		})
	}
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, ValueEnum)]
#[doc(hidden)]
pub enum ConfigFormat {
	Json,
	#[cfg(feature = "toml")]
	Toml,
	#[cfg(feature = "yaml")]
	Yaml,
}

impl Default for ConfigFormat {
	fn default() -> Self {
		cfg_if! {
			if #[cfg(feature = "toml")] {
				Self::Toml
			} else if #[cfg(feature = "yaml")] {
				Self::Yaml
			} else {
				Self::Json
			}
		}
	}
}

/// Performant server implementation of the Wisp protocol in Rust, made for epoxy.
#[doc(hidden)]
#[derive(Parser, Debug)]
#[command(version = VERSION_STRING)]
pub struct Cli {
	/// Config file to use.
	pub config: Option<PathBuf>,

	/// Config file format to use.
	#[arg(short, long, value_enum, default_value_t = ConfigFormat::default())]
	pub format: ConfigFormat,

	/// Show default config and exit.
	#[arg(long)]
	pub default_config: bool,
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn port_ranges() {
		assert_eq!(port_range(&vec![80, 443]), 80..=443);
		assert_eq!(port_range(&vec![80, 80]), 80..=80);
		for bad in [vec![443, 80], vec![80, 443, 8080], vec![80], vec![]] {
			assert!(std::panic::catch_unwind(|| port_range(&bad)).is_err(), "{bad:?}");
		}
	}

	#[test]
	fn stats_port_of_separate_tcp_listener() {
		let port = |endpoint| {
			ServerConfig {
				stats_endpoint: Some(endpoint),
				..ServerConfig::default()
			}
			.stats_port()
		};
		let separate = |ty, addr: &str| StatsEndpoint::SeparateServer((ty, addr.to_string()));
		assert_eq!(port(separate(SocketType::Tcp, "[::1]:4001")), Some(4001));
		assert_eq!(port(separate(SocketType::Unix, "/run/stats:1")), None);
		assert_eq!(port(StatsEndpoint::SameServer("/stats".to_string())), None);
	}

	#[test]
	fn auth_required_needs_a_required_extension() {
		let cfg = |auth, required| WispConfig {
			auth_extension: auth,
			password_extension_required: required,
			certificate_extension_required: required,
			..WispConfig::default()
		};
		assert!(!cfg(None, true).auth_required());
		assert!(cfg(Some(ProtocolExtensionAuth::Password), true).auth_required());
		assert!(!cfg(Some(ProtocolExtensionAuth::Password), false).auth_required());
		assert!(cfg(Some(ProtocolExtensionAuth::Certificate), true).auth_required());
		assert!(!cfg(Some(ProtocolExtensionAuth::Certificate), false).auth_required());
	}
}
