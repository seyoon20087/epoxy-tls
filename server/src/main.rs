#![doc(html_no_source)]
#![deny(clippy::todo)]
#![allow(unexpected_cfgs)]

use std::{collections::HashMap, fs::read_to_string, future::Future, net::IpAddr, pin::Pin};

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use config::{validate_config_cache, BindAddr, Cli, Config, RuntimeFlavor, StatsEndpoint};
use futures_util::{future::select_all, FutureExt, TryFutureExt};
use handle::{handle_wisp, handle_wsproxy, wisp::wispnet::handle_wispnet};
use hickory_resolver::{
	config::{NameServerConfig, ResolverConfig},
	net::runtime::TokioRuntimeProvider,
	system_conf::read_system_conf,
	TokioResolver,
};
use lazy_static::lazy_static;
use listener::ServerListener;
use log::{debug, error, info, trace, warn};
use route::{route_stats, ServerRouteResult};
use stats::generate_stats;
use tokio::{
	runtime,
	signal::unix::{signal, SignalKind},
	sync::{oneshot, Mutex},
};
use uuid::Uuid;
use wisp_mux::{packet::ConnectPacket, WispError};

pub mod config;
#[doc(hidden)]
mod handle;
#[doc(hidden)]
mod limits;
#[doc(hidden)]
mod listener;
#[doc(hidden)]
mod proxy;
#[doc(hidden)]
mod route;
#[doc(hidden)]
mod stats;
#[doc(hidden)]
mod stream;
#[doc(hidden)]
mod upgrade;
#[doc(hidden)]
mod util_chain;
#[doc(hidden)]
mod util_map_err;
#[doc(hidden)]
mod ws_limit;

#[doc(hidden)]
type Client = (Mutex<HashMap<Uuid, (ConnectPacket, ConnectPacket)>>, String);

#[doc(hidden)]
#[derive(Debug)]
pub enum Resolver {
	Hickory(TokioResolver),
	System,
}

impl Resolver {
	/// The name that was queried (`host`, maybe completed with a search domain) and its addresses.
	pub async fn resolve(
		&self,
		host: String,
	) -> anyhow::Result<(Option<String>, Box<dyn Iterator<Item = IpAddr>>)> {
		match self {
			Self::Hickory(resolver) => {
				let lookup = resolver.lookup_ip(host).await?;
				// not `query()`, which panics if there is none
				let query = lookup.as_lookup().message().queries.first();
				let name = query.map(|x| x.name().to_string());
				Ok((name, Box::new(lookup.into_iter())))
			}
			// shortcut: getaddrinfo doesn't say which search domain matched, so host rules can't see
			// it here. Only used without a readable resolv.conf; set stream.dns_servers to avoid it
			Self::System => Ok((
				None,
				Box::new(tokio::net::lookup_host(host + ":0").await?.map(|x| x.ip())),
			)),
		}
	}

	pub fn clear_cache(&self) {
		match self {
			Self::Hickory(resolver) => resolver.clear_cache(),
			Self::System => {}
		}
	}
}

lazy_static! {
	#[doc(hidden)]
	pub static ref CLI: Cli = Cli::parse();
	#[doc(hidden)]
	pub static ref CONFIG: Config = {
		if let Some(path) = &CLI.config {
			Config::de(
				&read_to_string(path)
					.context("failed to read config")
					.unwrap(),
			)
			.context("failed to parse config")
			.unwrap()
		} else {
			Config::default()
		}
	};
	#[doc(hidden)]
	pub static ref CLIENTS: Mutex<HashMap<String, Client>> = Mutex::new(HashMap::new());
	#[doc(hidden)]
	pub static ref RESOLVER: Resolver = {
		if CONFIG.stream.dns_servers.is_empty() {
			if let Ok(resolver) = read_system_conf().and_then(|(config, opts)| {
				TokioResolver::builder_with_config(config, TokioRuntimeProvider::default()).with_options(opts).build()
			}) {
				Resolver::Hickory(resolver)
			} else {
				warn!("unable to read system dns configuration. using system dns resolver with no caching");
				Resolver::System
			}
		} else {
			Resolver::Hickory(TokioResolver::builder_with_config(ResolverConfig::from_parts(
					None,
					Vec::new(),
					CONFIG.stream.dns_servers.iter().copied().map(NameServerConfig::udp_and_tcp).collect(),
				), TokioRuntimeProvider::default()).build().expect("failed to build dns resolver"))

		}
	};
}

#[doc(hidden)]
#[global_allocator]
static JEMALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[doc(hidden)]
fn main() -> Result<()> {
	if CLI.default_config {
		println!("{}", Config::default().ser()?);
		return Ok(());
	}

	env_logger::builder()
		.filter_level(CONFIG.server.log_level)
		.parse_default_env()
		.init();

	let mut builder: runtime::Builder = match CONFIG.server.runtime {
		RuntimeFlavor::SingleThread => runtime::Builder::new_current_thread(),
		RuntimeFlavor::MultiThread => runtime::Builder::new_multi_thread(),
		#[cfg(tokio_unstable)]
		RuntimeFlavor::MultiThreadAlt => runtime::Builder::new_multi_thread_alt(),

		// threadpercore has completely different runtime setup
		RuntimeFlavor::ThreadPerCore => return threadpercore_main(),
	};

	builder.enable_all();
	let rt = builder.build()?;

	rt.block_on(async move {
		tokio::spawn(async_main()).await??;
		Ok(())
	})
}

/// Whether the listener is a TCP socket on something other than a loopback address.
#[doc(hidden)]
fn binds_beyond_loopback((ty, addr): &BindAddr) -> bool {
	matches!(ty, config::SocketType::Tcp | config::SocketType::TlsTcp)
		&& !addr.starts_with("localhost:")
		&& addr
			.parse::<std::net::SocketAddr>()
			.map_or(true, |x| !x.ip().is_loopback())
}

/// Most bytes clients can keep queued while upstreams are not reading: (per stream, per client,
/// in total). A limit of 0 (unlimited) counts as 0 here; the caller warns about it separately.
#[doc(hidden)]
fn buffered_worst_case(
	buffer_size: u32,
	max_message_size: usize,
	max_streams_per_client: usize,
	max_outbound_connections: usize,
) -> (u64, u64, u64) {
	let per_stream = u64::from(buffer_size).saturating_mul(max_message_size as u64);
	(
		per_stream,
		per_stream.saturating_mul(max_streams_per_client as u64),
		per_stream.saturating_mul(max_outbound_connections as u64),
	)
}

/// Physical memory in bytes, from `/proc/meminfo`.
#[doc(hidden)]
fn mem_total() -> Option<u64> {
	let meminfo = read_to_string("/proc/meminfo").ok()?;
	let kb = meminfo.lines().find_map(|x| x.strip_prefix("MemTotal:"))?;
	kb.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?.checked_mul(1024)
}

#[doc(hidden)]
async fn async_init() {
	#[cfg(feature = "tokio-console")]
	console_subscriber::init();

	validate_config_cache().await;

	if CONFIG.wisp.allow_wsproxy && CONFIG.wisp.auth_extension.is_some() {
		warn!("allow_wsproxy is ignored because a Wisp auth extension is configured (wsproxy cannot authenticate)");
	}
	if matches!(CONFIG.server.stats_endpoint, Some(StatsEndpoint::SameServer(_)))
		&& !CONFIG.server.stats_hide_clients
	{
		warn!("stats are served on the main listener without authentication and include every client's address and destinations; consider a separate private bind address or stats_hide_clients = true");
	}
	if CONFIG.wisp.has_wispnet() && CONFIG.wisp.auth_extension.is_some() {
		warn!("wispnet server registration (?net) is disabled because a Wisp auth extension is configured (wispnet peers cannot authenticate)");
	}
	let allows_internal = CONFIG.stream.allow_loopback || CONFIG.stream.allow_non_global;
	let bind_type = CONFIG.server.bind.0;
	if allows_internal && binds_beyond_loopback(&CONFIG.server.bind) {
		warn!("the server is reachable from other machines and clients may connect to its loopback and private network addresses (local services, cloud metadata, internal hosts); set stream.allow_loopback = false and stream.allow_non_global = false unless that is intended");
	} else if allows_internal && !matches!(bind_type, config::SocketType::File) {
		warn!("clients may connect to this machine's loopback and private network addresses, including clients that come in through a reverse proxy; set stream.allow_loopback = false and stream.allow_non_global = false unless that is intended");
		if matches!(bind_type, config::SocketType::Tcp | config::SocketType::TlsTcp)
			&& CONFIG.server.allowed_origins.is_empty()
		{
			warn!("any website opened in a browser on this machine can use this server to reach those addresses; set server.allowed_origins to the sites that should be able to");
		}
	}
	// each client connection and each upstream stream holds a descriptor
	let wanted = CONFIG.server.max_connections + CONFIG.stream.max_outbound_connections;
	if let Ok((soft, _)) = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE) {
		if CONFIG.server.max_connections == 0
			|| CONFIG.stream.max_outbound_connections == 0
			|| wanted as u64 >= soft
		{
			warn!("the file descriptor limit ({soft}) is not above server.max_connections + stream.max_outbound_connections ({wanted}, 0 = unlimited): clients can use up every descriptor before those limits apply; raise the limit (ulimit -n / LimitNOFILE) or lower them");
		}
	}
	let (per_stream, per_client, total) = buffered_worst_case(
		CONFIG.wisp.buffer_size,
		CONFIG.server.max_message_size,
		CONFIG.stream.max_streams_per_client,
		CONFIG.stream.max_outbound_connections,
	);
	// without /proc/meminfo, assume a small machine
	let ram = mem_total().unwrap_or(4 << 30);
	if CONFIG.stream.max_streams_per_client == 0
		|| CONFIG.stream.max_outbound_connections == 0
		|| total > ram
	{
		let mib = |x: u64| x >> 20;
		warn!("clients whose upstreams stop reading can keep up to {} MiB queued per stream (wisp.buffer_size * server.max_message_size), {} MiB per client (* stream.max_streams_per_client) and {} MiB in total (* stream.max_outbound_connections; 0 = unlimited), which is more than this machine's memory ({} MiB); lower those limits, and set server.max_connections_per_ip so one host can't open many clients", mib(per_stream), mib(per_client), mib(total), mib(ram));
	}
	if CONFIG.wisp.auth_extension.is_some() && !CONFIG.wisp.auth_required() {
		warn!("a Wisp auth extension is configured but not required: clients that skip authentication get full access");
	}
	#[cfg(feature = "twisp")]
	if CONFIG.stream.allow_twisp && !CONFIG.wisp.auth_required() {
		warn!("allow_twisp is set without a required Wisp auth extension: any client can run arbitrary commands as the server user");
	}

	info!(
		"listening on {:?} with runtime flavor {:?} and socket transport {:?}",
		CONFIG.server.bind, CONFIG.server.runtime, CONFIG.server.transport
	);

	trace!("CLI: {:#?}", &*CLI);
	// serialized rather than `Debug` so passwords are redacted
	trace!("CONFIG: {}", CONFIG.ser().unwrap_or_default());
	trace!("RESOLVER: {:?}", &*RESOLVER);
}

#[doc(hidden)]
fn threadpercore_main() -> Result<()> {
	let rt = runtime::Builder::new_current_thread()
		.enable_all()
		.build()?;

	rt.block_on(async_init());

	let cores = std::thread::available_parallelism()?.get();

	let mut threads = Vec::with_capacity(cores);

	for _ in 1..cores {
		threads.push(Box::pin(
			threadpercore_init_thread(listen_wisp())
				.map_err(|x| anyhow!(x))
				.map(|x| x?),
		) as Pin<Box<dyn Future<Output = Result<()>>>>);
	}

	rt.block_on(async move {
		tokio::spawn(listen_stats_cli());

		if let Some(bind_addr) = CONFIG
			.server
			.stats_endpoint
			.as_ref()
			.and_then(StatsEndpoint::get_bindaddr)
		{
			tokio::spawn(listen_stats(bind_addr));
		}

		let wisp = Box::pin(
			tokio::spawn(listen_wisp())
				.map_err(|x| anyhow!(x))
				.map(|x| x?),
		) as Pin<Box<dyn Future<Output = Result<()>>>>;

		select_all(threads.into_iter().chain(std::iter::once(wisp)))
			.await
			.0
	})
}

#[doc(hidden)]
fn threadpercore_init_thread<T: Send + 'static>(
	func: impl Future<Output = Result<T>> + Sync + Send + 'static,
) -> oneshot::Receiver<Result<T>> {
	let (tx, rx) = oneshot::channel();
	std::thread::spawn(move || {
		let ret = (|| {
			let rt = runtime::Builder::new_current_thread()
				.enable_all()
				.build()?;

			debug!("created threadpercore thread");

			rt.block_on(func)
		})();

		let _ = tx.send(ret.context("thread per core thread failed"));
	});
	rx
}

#[doc(hidden)]
async fn async_main() -> Result<()> {
	async_init().await;

	tokio::spawn(listen_stats_cli());

	if let Some(bind_addr) = CONFIG
		.server
		.stats_endpoint
		.as_ref()
		.and_then(StatsEndpoint::get_bindaddr)
	{
		tokio::spawn(listen_stats(bind_addr));
	}

	listen_wisp().await
}

#[doc(hidden)]
async fn listen_stats_cli() {
	let mut sig = signal(SignalKind::user_defined1()).unwrap();
	while sig.recv().await.is_some() {
		match generate_stats().await {
			Ok(stats) => info!("Stats:\n{}", stats),
			Err(err) => error!("error while creating stats {:?}", err),
		}
	}
}

#[doc(hidden)]
async fn listen_stats(bind_addr: BindAddr) -> Result<()> {
	info!("stats server listening on {:?}", bind_addr);
	let mut stats_listener = ServerListener::new(&bind_addr)
		.await
		.with_context(|| format!("failed to bind to address {} for stats server", bind_addr.1))?;

	loop {
		match stats_listener.accept().await {
			Ok((stream, _, ip)) => {
				// same pool as the main listener: stats connections use the same descriptors
				let Some(permit) = limits::try_acquire_connection(ip) else {
					debug!("dropping stats client: connection limit reached");
					continue;
				};
				tokio::spawn(async move {
					let _permit = permit;
					let res = async { Box::pin(route_stats(stream.finish().await?)).await }.await;
					if let Err(e) = res {
						debug!("error while routing stats client: {:?}", e);
					}
				});
			}
			Err(e) => {
				error!("error while accepting stats client: {:?}", e);
				accept_error_backoff().await;
			}
		}
	}
}

#[doc(hidden)]
async fn listen_wisp() -> Result<()> {
	let mut listener = ServerListener::new(&CONFIG.server.bind)
		.await
		.with_context(|| format!("failed to bind to address {}", CONFIG.server.bind.1))?;

	let stats_endpoint = CONFIG
		.server
		.stats_endpoint
		.as_ref()
		.and_then(StatsEndpoint::get_endpoint);

	loop {
		let stats_endpoint = stats_endpoint.clone();
		match listener.accept().await {
			Ok((stream, client_id, ip)) => {
				// with real IP headers, `ip` is probably the proxy's: counted once they are read
				let socket_ip = ip.filter(|_| !CONFIG.server.use_real_ip_headers);
				let Some(permit) = limits::try_acquire_connection(socket_ip) else {
					debug!("dropping client {client_id:?}: connection limit reached");
					continue;
				};
				tokio::spawn(async move {
					let stream = match stream.finish().await {
						Ok(stream) => stream,
						Err(e) => {
							debug!("error while finishing client connection: {:?}", e);
							return;
						}
					};
					let route_id = client_id.clone();
					let res = Box::pin(route::route(
						stream,
						stats_endpoint,
						move |stream, maybe_ip| {
							let client_id = if let Some(ip) = maybe_ip {
								format!("{client_id} ({ip})")
							} else {
								client_id
							};

							let header_ip = maybe_ip.or(ip).filter(|_| CONFIG.server.use_real_ip_headers);
							let Some(ip_permit) = limits::try_acquire_ip(header_ip) else {
								debug!("dropping client {client_id:?}: connection limit reached");
								return;
							};

							trace!("routed {:?}: {}", client_id, stream);
							handle_stream(stream, client_id, (permit, ip_permit));
						},
					))
					.await;

					if let Err(e) = res {
						debug!("error while routing client {:?}: {:?}", route_id, e);
					}
				});
			}
			Err(e) => {
				error!("error while accepting client: {:?}", e);
				accept_error_backoff().await;
			}
		}
	}
}

/// Pause after a failed accept. Errors like EMFILE return immediately every time, so without
/// this the accept loop spins at 100% CPU and floods the log until descriptors free up.
#[doc(hidden)]
async fn accept_error_backoff() {
	tokio::time::sleep(std::time::Duration::from_millis(100)).await;
}

/// How long a client that failed to authenticate keeps its connection slot.
#[doc(hidden)]
const AUTH_FAILURE_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

#[doc(hidden)]
fn handle_stream(
	stream: ServerRouteResult,
	id: String,
	permit: (limits::ConnectionPermit, Option<limits::IpPermit>),
) {
	tokio::spawn(async move {
		let _permit = permit;
		CLIENTS.lock().await.insert(
			id.clone(),
			(Mutex::new(HashMap::new()), format!("{stream}")),
		);
		let res = match stream {
			ServerRouteResult::Wisp {
				stream,
				has_ws_protocol,
			} => Box::pin(handle_wisp(stream, has_ws_protocol, id.clone())).await,
			ServerRouteResult::Wispnet { stream } => {
				Box::pin(handle_wispnet(stream, id.clone())).await
			}
			ServerRouteResult::WsProxy { stream, path, udp } => {
				Box::pin(handle_wsproxy(stream, id.clone(), path, udp)).await
			}
		};
		if let Err(e) = res {
			if matches!(
				e.downcast_ref(),
				Some(WispError::PasswordExtensionCredsInvalid | WispError::CertAuthExtensionSigInvalid)
			) {
				warn!("client {id:?} failed to authenticate");
				// keeps the connection's slot, which limits how fast credentials can be guessed
				tokio::time::sleep(AUTH_FAILURE_DELAY).await;
			} else {
				debug!("error while handling client {id:?}: {e:?}");
			}
		}
		CLIENTS.lock().await.remove(&id)
	});
}

#[cfg(test)]
mod tests {
	use super::*;
	use config::SocketType;

	#[test]
	fn buffered_worst_case_of_defaults() {
		const MESSAGE: u64 = 64 * 1024 + 5;
		let (wisp, server, stream) = (
			config::WispConfig::default(),
			config::ServerConfig::default(),
			config::StreamConfig::default(),
		);
		assert_eq!(
			buffered_worst_case(
				wisp.buffer_size,
				server.max_message_size,
				stream.max_streams_per_client,
				stream.max_outbound_connections
			),
			(128 * MESSAGE, 256 * 128 * MESSAGE, 16384 * 128 * MESSAGE)
		);
		assert_eq!(buffered_worst_case(u32::MAX, usize::MAX, 2, 2).2, u64::MAX);
		assert!(mem_total().is_none_or(|x| x > 0));
	}

	#[test]
	fn bind_beyond_loopback() {
		let f = |ty, addr: &str| binds_beyond_loopback(&(ty, addr.to_string()));
		for addr in ["0.0.0.0:4000", "[::]:4000", "192.168.1.5:80", "example.com:80"] {
			assert!(f(SocketType::Tcp, addr), "{addr}");
			assert!(f(SocketType::TlsTcp, addr), "{addr}");
		}
		for addr in ["127.0.0.1:4000", "[::1]:4000", "localhost:4000"] {
			assert!(!f(SocketType::Tcp, addr), "{addr}");
		}
		assert!(!f(SocketType::Unix, "/tmp/wisp.sock"));
	}
}
