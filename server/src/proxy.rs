//! Upstream SOCKS4/4a/5/5h and HTTP CONNECT proxy for outbound TCP streams.

use std::{net::IpAddr, str::FromStr, time::Duration};

use anyhow::{bail, ensure, Context};
use base64::{prelude::BASE64_STANDARD, Engine};
use hyper::Uri;
use lazy_static::lazy_static;
use tokio::{
	io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
	net::TcpStream,
};

use crate::CONFIG;

/// A stalled proxy must not hold a stream slot forever.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Max HTTP CONNECT response header size.
const MAX_HTTP_RESPONSE: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
	Socks4,
	Socks4a,
	Socks5,
	Socks5h,
	Http,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProxyConfig {
	pub kind: ProxyKind,
	/// `host:port` of the proxy.
	pub addr: String,
	pub auth: Option<(String, String)>,
}

lazy_static! {
	/// Parsed `stream.proxy`. Touched in `validate_config_cache` so a bad URL fails at startup.
	pub static ref PROXY: Option<ProxyConfig> = CONFIG
		.stream
		.proxy
		.as_deref()
		.map(|x| ProxyConfig::parse(x).expect("invalid stream.proxy"));
}

impl ProxyConfig {
	/// Errors never include the URL, which may hold credentials.
	pub fn parse(url: &str) -> anyhow::Result<Self> {
		let uri = Uri::from_str(url).context("invalid proxy url")?;
		let kind = match uri.scheme_str() {
			Some("socks4") => ProxyKind::Socks4,
			Some("socks4a") => ProxyKind::Socks4a,
			Some("socks5") => ProxyKind::Socks5,
			Some("socks5h") => ProxyKind::Socks5h,
			Some("http") => ProxyKind::Http,
			_ => bail!("proxy scheme must be socks4, socks4a, socks5, socks5h or http"),
		};
		let authority = uri.authority().context("proxy url has no host")?;
		ensure!(!authority.host().is_empty(), "proxy url has no host");
		let port = authority
			.port_u16()
			.unwrap_or(if kind == ProxyKind::Http { 8080 } else { 1080 });
		// shortcut: userinfo is not percent-decoded, upgrade if creds need special chars
		let auth = authority.as_str().rsplit_once('@').map(|(info, _)| {
			let (user, pass) = info.split_once(':').unwrap_or((info, ""));
			(user.to_string(), pass.to_string())
		});
		Ok(Self {
			kind,
			addr: format!("{}:{port}", authority.host()),
			auth,
		})
	}

	/// Whether hostnames are sent to the proxy to resolve instead of being resolved locally.
	pub fn remote_dns(&self) -> bool {
		matches!(self.kind, ProxyKind::Socks4a | ProxyKind::Socks5h)
	}
}

/// The proxy URL with any credentials replaced, for stats and logs.
pub fn redact(url: &str) -> String {
	match url.split_once("://") {
		Some((scheme, rest)) => match rest.rsplit_once('@') {
			Some((_, host)) => format!("{scheme}://<redacted>@{host}"),
			None => url.to_string(),
		},
		None => "<redacted>".to_string(),
	}
}

/// Connect to `host:port` through the proxy. `host` is an IP address, or a hostname for
/// remote-DNS proxies.
pub async fn connect(cfg: &ProxyConfig, host: &str, port: u16) -> anyhow::Result<TcpStream> {
	// the host goes into NUL-terminated (SOCKS4a) and line-based (HTTP) requests
	ensure!(
		!host.is_empty() && !host.bytes().any(|b| b.is_ascii_control() || b == b' '),
		"invalid host for proxy"
	);
	tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
		let mut stream = TcpStream::connect(&cfg.addr)
			.await
			.context("failed to connect to proxy")?;
		handshake(&mut stream, cfg, host, port).await?;
		Ok(stream)
	})
	.await
	.context("proxy handshake timed out")?
}

async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
	s: &mut S,
	cfg: &ProxyConfig,
	host: &str,
	port: u16,
) -> anyhow::Result<()> {
	match cfg.kind {
		ProxyKind::Socks5 | ProxyKind::Socks5h => socks5(s, cfg, host, port).await,
		ProxyKind::Socks4 | ProxyKind::Socks4a => socks4(s, cfg, host, port).await,
		ProxyKind::Http => http(s, cfg, host, port).await,
	}
}

async fn socks5<S: AsyncRead + AsyncWrite + Unpin>(
	s: &mut S,
	cfg: &ProxyConfig,
	host: &str,
	port: u16,
) -> anyhow::Result<()> {
	let method = if cfg.auth.is_some() { 2 } else { 0 };
	s.write_all(&[5, 1, method]).await?;
	let mut buf = [0u8; 2];
	s.read_exact(&mut buf).await?;
	ensure!(buf[0] == 5, "proxy is not socks5");
	ensure!(buf[1] == method, "socks5 proxy refused auth method");

	if let Some((user, pass)) = &cfg.auth {
		ensure!(user.len() <= 255 && pass.len() <= 255, "socks5 credentials too long");
		let mut req = vec![1, user.len() as u8];
		req.extend(user.as_bytes());
		req.push(pass.len() as u8);
		req.extend(pass.as_bytes());
		s.write_all(&req).await?;
		s.read_exact(&mut buf).await?;
		ensure!(buf[1] == 0, "socks5 authentication failed");
	}

	let mut req = vec![5, 1, 0];
	match IpAddr::from_str(host) {
		Ok(IpAddr::V4(ip)) => {
			req.push(1);
			req.extend(ip.octets());
		}
		Ok(IpAddr::V6(ip)) => {
			req.push(4);
			req.extend(ip.octets());
		}
		Err(_) => {
			ensure!(host.len() <= 255, "hostname too long for socks5");
			req.push(3);
			req.push(host.len() as u8);
			req.extend(host.as_bytes());
		}
	}
	req.extend(port.to_be_bytes());
	s.write_all(&req).await?;

	let mut head = [0u8; 4];
	s.read_exact(&mut head).await?;
	ensure!(head[0] == 5, "proxy is not socks5");
	ensure!(head[1] == 0, "socks5 connect failed with code {}", head[1]);
	// drain the bound address so it isn't mistaken for tunnel data
	let len = match head[3] {
		1 => 4,
		4 => 16,
		3 => s.read_u8().await? as usize,
		x => bail!("socks5 reply has invalid address type {x}"),
	};
	let mut rest = vec![0u8; len + 2];
	s.read_exact(&mut rest).await?;
	Ok(())
}

async fn socks4<S: AsyncRead + AsyncWrite + Unpin>(
	s: &mut S,
	cfg: &ProxyConfig,
	host: &str,
	port: u16,
) -> anyhow::Result<()> {
	let mut req = vec![4, 1];
	req.extend(port.to_be_bytes());
	let hostname = match IpAddr::from_str(host) {
		Ok(IpAddr::V4(ip)) => {
			req.extend(ip.octets());
			None
		}
		Ok(IpAddr::V6(_)) => bail!("socks4 does not support ipv6"),
		Err(_) => {
			ensure!(cfg.kind == ProxyKind::Socks4a, "socks4 needs an ip address");
			req.extend([0, 0, 0, 1]);
			Some(host)
		}
	};
	let user = cfg.auth.as_ref().map_or("", |(user, _)| user);
	ensure!(!user.contains('\0'), "socks4 user id contains NUL");
	req.extend(user.as_bytes());
	req.push(0);
	if let Some(hostname) = hostname {
		req.extend(hostname.as_bytes());
		req.push(0);
	}
	s.write_all(&req).await?;

	let mut reply = [0u8; 8];
	s.read_exact(&mut reply).await?;
	ensure!(reply[1] == 0x5a, "socks4 connect failed with code {}", reply[1]);
	Ok(())
}

async fn http<S: AsyncRead + AsyncWrite + Unpin>(
	s: &mut S,
	cfg: &ProxyConfig,
	host: &str,
	port: u16,
) -> anyhow::Result<()> {
	let target = if host.contains(':') {
		format!("[{host}]:{port}")
	} else {
		format!("{host}:{port}")
	};
	let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
	if let Some((user, pass)) = &cfg.auth {
		req += &format!(
			"Proxy-Authorization: Basic {}\r\n",
			BASE64_STANDARD.encode(format!("{user}:{pass}"))
		);
	}
	req += "\r\n";
	s.write_all(req.as_bytes()).await?;

	// byte at a time so no tunnel bytes after the headers get consumed
	let mut head = Vec::new();
	while !head.ends_with(b"\r\n\r\n") {
		ensure!(head.len() < MAX_HTTP_RESPONSE, "http proxy response too large");
		head.push(s.read_u8().await?);
	}
	let status_line = head.split(|&b| b == b'\r').next().unwrap_or_default();
	let mut parts = status_line.split(|&b| b == b' ');
	ensure!(
		parts.next().is_some_and(|v| v.starts_with(b"HTTP/1.")) && parts.next() == Some(b"200"),
		"http proxy refused connect: {}",
		String::from_utf8_lossy(status_line)
	);
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use tokio::io::duplex;

	fn cfg(kind: ProxyKind, auth: Option<(&str, &str)>) -> ProxyConfig {
		ProxyConfig {
			kind,
			addr: String::new(),
			auth: auth.map(|(u, p)| (u.into(), p.into())),
		}
	}

	/// Run the handshake against a fake proxy that sends `reply` and records what it was sent.
	async fn run(cfg: &ProxyConfig, host: &str, reply: &[u8]) -> (anyhow::Result<()>, Vec<u8>) {
		let (mut client, mut server) = duplex(16384);
		server.write_all(reply).await.unwrap();
		let res = handshake(&mut client, cfg, host, 443).await;
		drop(client);
		let mut sent = Vec::new();
		server.read_to_end(&mut sent).await.unwrap();
		(res, sent)
	}

	#[test]
	fn parse_urls() {
		let p = ProxyConfig::parse("socks5h://user:pa:ss@127.0.0.1:9050").unwrap();
		assert_eq!(p.kind, ProxyKind::Socks5h);
		assert_eq!(p.addr, "127.0.0.1:9050");
		assert_eq!(p.auth, Some(("user".into(), "pa:ss".into())));
		assert!(p.remote_dns());

		let p = ProxyConfig::parse("http://proxy.example").unwrap();
		assert!(!p.remote_dns());
		assert_eq!((p.kind, p.addr.as_str(), p.auth), (ProxyKind::Http, "proxy.example:8080", None));

		assert_eq!(ProxyConfig::parse("socks4://[::1]").unwrap().addr, "[::1]:1080");
		assert!(ProxyConfig::parse("socks4a://h:1").unwrap().remote_dns());
		assert!(!ProxyConfig::parse("socks5://h:1").unwrap().remote_dns());

		for bad in ["https://h:1", "ftp://h", "h:1080", "socks5://", ""] {
			assert!(ProxyConfig::parse(bad).is_err(), "{bad}");
		}
		let err = format!("{:?}", ProxyConfig::parse("https://user:secret@h").unwrap_err());
		assert!(!err.contains("secret"));
	}

	#[test]
	fn redaction() {
		assert_eq!(redact("socks5://u:p@h:1"), "socks5://<redacted>@h:1");
		assert_eq!(redact("socks5://u:p@x@h:1"), "socks5://<redacted>@h:1");
		assert_eq!(redact("http://h:1"), "http://h:1");
		assert_eq!(redact("garbage:secret"), "<redacted>");
	}

	#[tokio::test]
	async fn socks5_domain_with_auth() {
		let reply = [&[5, 2][..], &[1, 0], &[5, 0, 0, 3, 3], b"abc", &[0, 80]].concat();
		let (res, sent) = run(&cfg(ProxyKind::Socks5h, Some(("u", "pw"))), "example.com", &reply).await;
		res.unwrap();
		let expected = [
			&[5, 1, 2][..],
			&[1, 1, b'u', 2, b'p', b'w'],
			&[5, 1, 0, 3, 11],
			b"example.com",
			&[1, 187],
		]
		.concat();
		assert_eq!(sent, expected);
	}

	#[tokio::test]
	async fn socks5_errors() {
		let (res, _) = run(&cfg(ProxyKind::Socks5, None), "1.2.3.4", &[5, 0, 5, 5, 0, 1]).await;
		assert!(res.unwrap_err().to_string().contains("code 5"));
		let (res, _) = run(&cfg(ProxyKind::Socks5, None), "1.2.3.4", &[5, 0xff]).await;
		assert!(res.is_err());
	}

	#[tokio::test]
	async fn socks4a_hostname() {
		let (res, sent) = run(&cfg(ProxyKind::Socks4a, None), "ex.com", &[0, 0x5a, 0, 0, 0, 0, 0, 0]).await;
		res.unwrap();
		assert_eq!(sent, [&[4, 1, 1, 187, 0, 0, 0, 1, 0][..], b"ex.com\0"].concat());

		let (res, _) = run(&cfg(ProxyKind::Socks4, None), "ex.com", &[]).await;
		assert!(res.is_err());
		let (res, _) = run(&cfg(ProxyKind::Socks4, None), "::1", &[]).await;
		assert!(res.is_err());
	}

	#[tokio::test]
	async fn http_connect() {
		let ok = b"HTTP/1.1 200 Connection established\r\n\r\ntunnel";
		let (res, sent) = run(&cfg(ProxyKind::Http, Some(("u", "p"))), "::1", ok).await;
		res.unwrap();
		assert_eq!(
			sent,
			b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\nProxy-Authorization: Basic dTpw\r\n\r\n"
		);

		let denied = b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
		let (res, _) = run(&cfg(ProxyKind::Http, None), "1.2.3.4", denied).await;
		assert!(res.unwrap_err().to_string().contains("407"));

		let (res, _) = run(&cfg(ProxyKind::Http, None), "1.2.3.4", &[b'a'; MAX_HTTP_RESPONSE + 10]).await;
		assert!(res.unwrap_err().to_string().contains("too large"));
	}

	#[tokio::test]
	async fn rejects_injection_in_host() {
		let p = cfg(ProxyKind::Http, None);
		for host in ["a\r\nX: y", "a\0b", "a b", ""] {
			assert!(connect(&p, host, 80).await.is_err(), "{host:?}");
		}
	}
}
