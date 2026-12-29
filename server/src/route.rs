use std::{fmt::Display, future::Future, io::Cursor, net::IpAddr};

use anyhow::Context;
use bytes::Bytes;
use futures_util::future::Either;
use http_body_util::Full;
use hyper::{
	body::Incoming, header::{HeaderValue, SEC_WEBSOCKET_PROTOCOL}, server::conn::http1::Builder,
	service::service_fn, upgrade::OnUpgrade, HeaderMap, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use log::{debug, error, trace};
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};
use tokio_websockets::Limits;
use wisp_mux::ws::{TransportExt, WebSocketSplitRead, WebSocketSplitWrite};

use crate::{
	config::SocketTransport,
	generate_stats,
	listener::{ServerStream, ServerStreamExt, ServerStreamRead, ServerStreamWrite},
	stream::{redact_wispnet_host, WebSocketStreamWrapper},
	upgrade::{is_upgrade_request, upgrade},
	util_chain::{chain, Chain},
	util_map_err::MapErr,
	ws_limit::LimitedWsTransport,
	CONFIG,
};

pub type WispStreamRead = Either<
	WebSocketSplitRead<LimitedWsTransport<Chain<Cursor<Bytes>, ServerStream>>>,
	MapErr<FramedRead<ServerStreamRead, LengthDelimitedCodec>>,
>;
pub type WispWsStreamWrite =
	WebSocketSplitWrite<LimitedWsTransport<Chain<Cursor<Bytes>, ServerStream>>>;
pub type WispStreamWrite =
	Either<WispWsStreamWrite, MapErr<FramedWrite<ServerStreamWrite, LengthDelimitedCodec>>>;
pub type WispResult = (WispStreamRead, WispStreamWrite);

pub enum ServerRouteResult {
	Wisp {
		stream: WispResult,
		has_ws_protocol: bool,
	},
	Wispnet {
		stream: WispResult,
	},
	WsProxy {
		stream: WebSocketStreamWrapper,
		path: String,
		udp: bool,
	},
}

impl Display for ServerRouteResult {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Wisp { .. } => write!(f, "Wisp"),
			Self::Wispnet { .. } => write!(f, "Wispnet"),
			Self::WsProxy { path, udp, .. } => {
				// shown in stats: leave out a private wispnet server's access token
				let (prefix, target) = path.rsplit_once('/').unwrap_or(("", path));
				let (host, port) = target.split_once(':').unwrap_or((target, ""));
				let path = format!("{prefix}/{}:{port}", redact_wispnet_host(host));
				write!(f, "WsProxy path {path:?} udp {udp:?}")
			}
		}
	}
}

type Body = Full<Bytes>;
fn non_ws_resp() -> anyhow::Result<Response<Body>> {
	Ok(Response::builder()
		.status(StatusCode::OK)
		.body(Body::new(CONFIG.server.non_ws_response.as_bytes().into()))?)
}

async fn send_stats() -> anyhow::Result<Response<Body>> {
	match generate_stats().await {
		Ok(x) => {
			debug!("sent server stats to http client");
			Ok(Response::builder()
				.status(StatusCode::OK)
				.body(Body::new(x.into()))?)
		}
		Err(x) => {
			error!("failed to send stats to http client: {:?}", x);
			Ok(Response::builder()
				.status(StatusCode::INTERNAL_SERVER_ERROR)
				.body(Body::new(x.to_string().into()))?)
		}
	}
}

/// Rightmost entry of the last line of a real-IP header: proxies append, either to the line or as
/// a new line, so anything before that can come from the client.
fn ip_from_header(headers: &HeaderMap, header: &str) -> Option<IpAddr> {
	let value = headers.get_all(header).iter().next_back()?.to_str().ok()?;
	value.rsplit(',').next()?.trim().parse().ok()
}

/// The client's address according to the reverse proxy: from `trusted` if set.
fn real_ip(headers: &HeaderMap, trusted: Option<&str>) -> Option<IpAddr> {
	match trusted {
		Some(header) => ip_from_header(headers, header),
		None => ip_from_header(headers, "x-real-ip")
			.or_else(|| ip_from_header(headers, "x-forwarded-for")),
	}
}

/// The subprotocol to answer with. The client may offer several, but the response can only name one.
fn choose_protocol(headers: &HeaderMap) -> Option<HeaderValue> {
	headers
		.get_all(SEC_WEBSOCKET_PROTOCOL)
		.iter()
		.filter_map(|x| x.to_str().ok())
		.flat_map(|x| x.split(','))
		.map(str::trim)
		.find(|x| !x.is_empty())
		.and_then(|x| HeaderValue::from_str(x).ok())
}

enum HttpUpgradeResult {
	Wisp {
		has_ws_protocol: bool,
		is_wispnet: bool,
	},
	WsProxy {
		path: String,
		udp: bool,
	},
}

async fn ws_upgrade<F, R>(
	mut req: Request<Incoming>,
	stats_endpoint: Option<String>,
	callback: F,
) -> anyhow::Result<Response<Body>>
where
	F: FnOnce(OnUpgrade, HttpUpgradeResult, Option<IpAddr>) -> R + Send + 'static,
	R: Future<Output = anyhow::Result<()>> + Send,
{
	let is_upgrade = is_upgrade_request(&req);

	if !is_upgrade {
		if let Some(stats_endpoint) = stats_endpoint {
			if req.uri().path() == stats_endpoint {
				return send_stats().await;
			}
		}

		debug!("sent non_ws_response to http client");
		return non_ws_resp();
	}

	// headers only: a wsproxy path can carry a private wispnet server's access token
	trace!("recieved request with headers {:?}", req.headers());

	if !CONFIG.server.allowed_origins.is_empty() {
		if let Some(origin) = req.headers().get(hyper::header::ORIGIN) {
			let allowed = origin
				.to_str()
				.is_ok_and(|o| CONFIG.server.allowed_origins.iter().any(|x| x == o));
			if !allowed {
				debug!("rejected websocket upgrade from disallowed origin {:?}", origin);
				return Ok(Response::builder()
					.status(StatusCode::FORBIDDEN)
					.body(Body::new(Bytes::new()))?);
			}
		}
	}

	let (resp, fut) = upgrade(&mut req)?;
	// replace body of Empty<Bytes> with Full<Bytes>
	let mut resp = Response::from_parts(resp.into_parts().0, Body::new(Bytes::new()));

	let headers = req.headers();
	let ip_header = if CONFIG.server.use_real_ip_headers {
		real_ip(headers, CONFIG.server.real_ip_header.as_deref())
	} else {
		None
	};

	let has_ws_protocol = headers.contains_key(SEC_WEBSOCKET_PROTOCOL);
	let ws_protocol = choose_protocol(headers);
	let req_path = req.uri().path().to_string();

	if req_path.ends_with(&(CONFIG.wisp.prefix.clone() + "/")) {
		// Wispnet peers act as the Wisp *server*, so Wisp auth can't authenticate them. When auth
		// is configured, don't let unauthenticated peers register (they'd fall through to a
		// normal, authenticated Wisp connection instead).
		let is_wispnet = CONFIG.wisp.has_wispnet()
			&& CONFIG.wisp.auth_extension.is_none()
			&& req.uri().query().unwrap_or_default() == "net";
		tokio::spawn(async move {
			if let Err(err) = (callback)(
				fut,
				HttpUpgradeResult::Wisp {
					has_ws_protocol,
					is_wispnet,
				},
				ip_header,
			)
			.await
			{
				debug!("error while serving client: {:?}", err);
			}
		});
		if let Some(protocol) = ws_protocol {
			resp.headers_mut()
				.append(SEC_WEBSOCKET_PROTOCOL, protocol);
		}
	} else if CONFIG.wisp.allow_wsproxy && CONFIG.wisp.auth_extension.is_none() {
		// wsproxy has no way to authenticate, so it must not be reachable when Wisp auth is on
		// or it becomes an unauthenticated proxy next to the authenticated one
		let udp = req.uri().query().unwrap_or_default() == "udp";
		tokio::spawn(async move {
			if let Err(err) = (callback)(
				fut,
				HttpUpgradeResult::WsProxy {
					path: req_path,
					udp,
				},
				ip_header,
			)
			.await
			{
				debug!("error while serving client: {:?}", err);
			}
		});
	} else {
		debug!("sent non_ws_response to http client");
		return non_ws_resp();
	}

	Ok(resp)
}

pub async fn route_stats(stream: ServerStream) -> anyhow::Result<()> {
	let stream = TokioIo::new(stream);
	Builder::new()
		.timer(TokioTimer::new())
		.serve_connection(stream, service_fn(move |_| async { send_stats().await }))
		.await?;
	Ok(())
}

pub async fn route(
	stream: ServerStream,
	stats_endpoint: Option<String>,
	callback: impl FnOnce(ServerRouteResult, Option<IpAddr>) + Clone + Send + 'static,
) -> anyhow::Result<()> {
	match CONFIG.server.transport {
		SocketTransport::WebSocket => {
			let stream = TokioIo::new(stream);

			// the timer enables hyper's default 30s header read timeout, which is silently
			// disabled without one
			Builder::new()
				.timer(TokioTimer::new())
				.serve_connection(
					stream,
					service_fn(move |req| {
						let callback = callback.clone();

						ws_upgrade(
							req,
							stats_endpoint.clone(),
							|fut, res, maybe_ip| async move {
								let ws = fut.await.context("failed to await upgrade future")?;

								match res {
									HttpUpgradeResult::Wisp {
										has_ws_protocol,
										is_wispnet,
									} => {
										let ws = ws.downcast::<TokioIo<ServerStream>>().unwrap();
										let ws =
											chain(Cursor::new(ws.read_buf), ws.io.into_inner());

										let ws = tokio_websockets::ServerBuilder::new()
											.limits(Limits::default().max_payload_len(Some(
												CONFIG.server.max_message_size,
											)))
											.serve(ws);
										let (read, write) =
											LimitedWsTransport::new(ws).split_fast();

										let result = if is_wispnet {
											ServerRouteResult::Wispnet {
												stream: (Either::Left(read), Either::Left(write)),
											}
										} else {
											ServerRouteResult::Wisp {
												stream: (Either::Left(read), Either::Left(write)),
												has_ws_protocol,
											}
										};

										(callback)(result, maybe_ip);
									}
									HttpUpgradeResult::WsProxy { path, udp } => {
										let ws = tokio_websockets::ServerBuilder::new()
											.limits(Limits::default().max_payload_len(Some(
												CONFIG.server.max_message_size,
											)))
											.serve(TokioIo::new(ws));
										let ws = WebSocketStreamWrapper::new(ws);
										(callback)(
											ServerRouteResult::WsProxy {
												stream: ws,
												path,
												udp,
											},
											maybe_ip,
										);
									}
								}

								Ok(())
							},
						)
					}),
				)
				.with_upgrades()
				.await?;
		}
		SocketTransport::LengthDelimitedLe => {
			let codec = LengthDelimitedCodec::builder()
				.little_endian()
				.max_frame_length(CONFIG.server.max_message_size)
				.new_codec();

			let (read, write) = stream.split();
			let read = MapErr(FramedRead::new(read, codec.clone()));
			let write = MapErr(FramedWrite::new(write, codec));

			(callback)(
				ServerRouteResult::Wisp {
					stream: (Either::Right(read), Either::Right(write)),
					has_ws_protocol: true,
				},
				None,
			);
		}
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn answers_with_one_protocol() {
		let choose = |values: &[&str]| {
			let mut headers = HeaderMap::new();
			for x in values {
				headers.append(SEC_WEBSOCKET_PROTOCOL, x.parse().unwrap());
			}
			choose_protocol(&headers)
		};
		assert_eq!(choose(&["a"]).unwrap(), "a");
		assert_eq!(choose(&["a, b"]).unwrap(), "a");
		assert_eq!(choose(&["", " ,b", "c"]).unwrap(), "b");
		assert!(choose(&[]).is_none());
	}

	#[test]
	fn real_ip_ignores_what_the_client_sent() {
		let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
		let mut headers = HeaderMap::new();
		headers.append("x-forwarded-for", "1.1.1.1".parse().unwrap());
		headers.append("x-forwarded-for", "2.2.2.2, 3.3.3.3".parse().unwrap());
		assert_eq!(real_ip(&headers, None), ip("3.3.3.3"));

		headers.append("x-real-ip", "4.4.4.4".parse().unwrap());
		assert_eq!(real_ip(&headers, None), ip("4.4.4.4"));
		assert_eq!(real_ip(&headers, Some("X-Forwarded-For")), ip("3.3.3.3"));

		headers.append("x-forwarded-for", "junk".parse().unwrap());
		assert_eq!(real_ip(&headers, Some("x-forwarded-for")), None);
	}
}
