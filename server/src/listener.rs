use std::{
	io::{BufReader, Cursor},
	net::{IpAddr, SocketAddr},
	os::fd::AsFd,
	path::PathBuf,
	pin::Pin,
	str::FromStr,
	sync::Arc,
	time::Duration,
};

use anyhow::Context;
use nix::sys::socket::{setsockopt, sockopt};
use rustls_pemfile::{certs, private_key};
use tokio::{
	fs::{remove_file, try_exists, File},
	io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadHalf, WriteHalf},
	net::{tcp, unix, TcpListener, TcpSocket, TcpStream, UnixListener, UnixStream},
	time::timeout,
};
use tokio_rustls::{rustls, server::TlsStream, TlsAcceptor};
use uuid::Uuid;

use crate::{
	config::{BindAddr, SocketType},
	CONFIG,
};

pub enum Quintet<A, B, C, D, E> {
	One(A),
	Two(B),
	Three(C),
	Four(D),
	Five(E),
}

impl<
		A: AsyncRead + Unpin,
		B: AsyncRead + Unpin,
		C: AsyncRead + Unpin,
		D: AsyncRead + Unpin,
		E: AsyncRead + Unpin,
	> AsyncRead for Quintet<A, B, C, D, E>
{
	fn poll_read(
		self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
		buf: &mut tokio::io::ReadBuf<'_>,
	) -> std::task::Poll<std::io::Result<()>> {
		match self.get_mut() {
			Self::One(x) => Pin::new(x).poll_read(cx, buf),
			Self::Two(x) => Pin::new(x).poll_read(cx, buf),
			Self::Three(x) => Pin::new(x).poll_read(cx, buf),
			Self::Four(x) => Pin::new(x).poll_read(cx, buf),
			Self::Five(x) => Pin::new(x).poll_read(cx, buf),
		}
	}
}

impl<
		A: AsyncBufRead + Unpin,
		B: AsyncBufRead + Unpin,
		C: AsyncBufRead + Unpin,
		D: AsyncBufRead + Unpin,
		E: AsyncBufRead + Unpin,
	> AsyncBufRead for Quintet<A, B, C, D, E>
{
	fn poll_fill_buf(
		self: Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<std::io::Result<&[u8]>> {
		match self.get_mut() {
			Self::One(x) => Pin::new(x).poll_fill_buf(cx),
			Self::Two(x) => Pin::new(x).poll_fill_buf(cx),
			Self::Three(x) => Pin::new(x).poll_fill_buf(cx),
			Self::Four(x) => Pin::new(x).poll_fill_buf(cx),
			Self::Five(x) => Pin::new(x).poll_fill_buf(cx),
		}
	}

	fn consume(self: Pin<&mut Self>, amt: usize) {
		match self.get_mut() {
			Self::One(x) => Pin::new(x).consume(amt),
			Self::Two(x) => Pin::new(x).consume(amt),
			Self::Three(x) => Pin::new(x).consume(amt),
			Self::Four(x) => Pin::new(x).consume(amt),
			Self::Five(x) => Pin::new(x).consume(amt),
		}
	}
}

impl<
		A: AsyncWrite + Unpin,
		B: AsyncWrite + Unpin,
		C: AsyncWrite + Unpin,
		D: AsyncWrite + Unpin,
		E: AsyncWrite + Unpin,
	> AsyncWrite for Quintet<A, B, C, D, E>
{
	fn poll_write(
		self: Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
		buf: &[u8],
	) -> std::task::Poll<Result<usize, std::io::Error>> {
		match self.get_mut() {
			Self::One(x) => Pin::new(x).poll_write(cx, buf),
			Self::Two(x) => Pin::new(x).poll_write(cx, buf),
			Self::Three(x) => Pin::new(x).poll_write(cx, buf),
			Self::Four(x) => Pin::new(x).poll_write(cx, buf),
			Self::Five(x) => Pin::new(x).poll_write(cx, buf),
		}
	}

	fn is_write_vectored(&self) -> bool {
		match self {
			Self::One(x) => x.is_write_vectored(),
			Self::Two(x) => x.is_write_vectored(),
			Self::Three(x) => x.is_write_vectored(),
			Self::Four(x) => x.is_write_vectored(),
			Self::Five(x) => x.is_write_vectored(),
		}
	}

	fn poll_write_vectored(
		self: Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
		bufs: &[std::io::IoSlice<'_>],
	) -> std::task::Poll<Result<usize, std::io::Error>> {
		match self.get_mut() {
			Self::One(x) => Pin::new(x).poll_write_vectored(cx, bufs),
			Self::Two(x) => Pin::new(x).poll_write_vectored(cx, bufs),
			Self::Three(x) => Pin::new(x).poll_write_vectored(cx, bufs),
			Self::Four(x) => Pin::new(x).poll_write_vectored(cx, bufs),
			Self::Five(x) => Pin::new(x).poll_write_vectored(cx, bufs),
		}
	}

	fn poll_flush(
		self: Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Result<(), std::io::Error>> {
		match self.get_mut() {
			Self::One(x) => Pin::new(x).poll_flush(cx),
			Self::Two(x) => Pin::new(x).poll_flush(cx),
			Self::Three(x) => Pin::new(x).poll_flush(cx),
			Self::Four(x) => Pin::new(x).poll_flush(cx),
			Self::Five(x) => Pin::new(x).poll_flush(cx),
		}
	}

	fn poll_shutdown(
		self: Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Result<(), std::io::Error>> {
		match self.get_mut() {
			Self::One(x) => Pin::new(x).poll_shutdown(cx),
			Self::Two(x) => Pin::new(x).poll_shutdown(cx),
			Self::Three(x) => Pin::new(x).poll_shutdown(cx),
			Self::Four(x) => Pin::new(x).poll_shutdown(cx),
			Self::Five(x) => Pin::new(x).poll_shutdown(cx),
		}
	}
}

pub struct Duplex<A, B>(A, B);

impl<A, B> Duplex<A, B> {
	pub fn new(a: A, b: B) -> Self {
		Self(a, b)
	}

	pub fn into_split(self) -> (A, B) {
		(self.0, self.1)
	}
}

impl<A: AsyncRead + Unpin, B: Unpin> AsyncRead for Duplex<A, B> {
	fn poll_read(
		self: Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
		buf: &mut tokio::io::ReadBuf<'_>,
	) -> std::task::Poll<std::io::Result<()>> {
		Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
	}
}

impl<A: AsyncBufRead + Unpin, B: Unpin> AsyncBufRead for Duplex<A, B> {
	fn poll_fill_buf(
		self: Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<std::io::Result<&[u8]>> {
		Pin::new(&mut self.get_mut().0).poll_fill_buf(cx)
	}

	fn consume(self: Pin<&mut Self>, amt: usize) {
		Pin::new(&mut self.get_mut().0).consume(amt);
	}
}

impl<A: Unpin, B: AsyncWrite + Unpin> AsyncWrite for Duplex<A, B> {
	fn poll_write(
		self: Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
		buf: &[u8],
	) -> std::task::Poll<Result<usize, std::io::Error>> {
		Pin::new(&mut self.get_mut().1).poll_write(cx, buf)
	}

	fn is_write_vectored(&self) -> bool {
		self.1.is_write_vectored()
	}

	fn poll_write_vectored(
		self: Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
		bufs: &[std::io::IoSlice<'_>],
	) -> std::task::Poll<Result<usize, std::io::Error>> {
		Pin::new(&mut self.get_mut().1).poll_write_vectored(cx, bufs)
	}

	fn poll_flush(
		self: Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Result<(), std::io::Error>> {
		Pin::new(&mut self.get_mut().1).poll_flush(cx)
	}

	fn poll_shutdown(
		self: Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<Result<(), std::io::Error>> {
		Pin::new(&mut self.get_mut().1).poll_shutdown(cx)
	}
}

pub type ServerStream =
	Quintet<TcpStream, TlsStream<TcpStream>, UnixStream, TlsStream<UnixStream>, Duplex<File, File>>;
pub type ServerStreamRead = Quintet<
	tcp::OwnedReadHalf,
	ReadHalf<TlsStream<TcpStream>>,
	unix::OwnedReadHalf,
	ReadHalf<TlsStream<UnixStream>>,
	File,
>;
pub type ServerStreamWrite = Quintet<
	tcp::OwnedWriteHalf,
	WriteHalf<TlsStream<TcpStream>>,
	unix::OwnedWriteHalf,
	WriteHalf<TlsStream<UnixStream>>,
	File,
>;

pub trait ServerStreamExt {
	fn split(self) -> (ServerStreamRead, ServerStreamWrite);
}

impl ServerStreamExt for ServerStream {
	fn split(self) -> (ServerStreamRead, ServerStreamWrite) {
		match self {
			Self::One(x) => {
				let (r, w) = x.into_split();
				(Quintet::One(r), Quintet::One(w))
			}
			Self::Two(x) => {
				let (r, w) = tokio::io::split(x);
				(Quintet::Two(r), Quintet::Two(w))
			}
			Self::Three(x) => {
				let (r, w) = x.into_split();
				(Quintet::Three(r), Quintet::Three(w))
			}
			Self::Four(x) => {
				let (r, w) = tokio::io::split(x);
				(Quintet::Four(r), Quintet::Four(w))
			}
			Self::Five(x) => {
				let (r, w) = x.into_split();
				(Quintet::Five(r), Quintet::Five(w))
			}
		}
	}
}

/// How long a client gets to finish the TLS handshake.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// An accepted connection whose TLS handshake (if any) has not been done yet.
///
/// The handshake is done by [`PendingStream::finish`] in the per-connection task, so a client
/// that never sends a ClientHello can't stall the accept loop for everyone else.
pub enum PendingStream {
	Ready(ServerStream),
	TlsTcp(TcpStream, TlsAcceptor),
	TlsUnix(UnixStream, TlsAcceptor),
}

impl PendingStream {
	pub async fn finish(self) -> anyhow::Result<ServerStream> {
		match self {
			Self::Ready(x) => Ok(x),
			Self::TlsTcp(x, tls) => Ok(Quintet::Two(
				timeout(TLS_HANDSHAKE_TIMEOUT, tls.accept(x))
					.await
					.context("tls handshake timed out")??,
			)),
			Self::TlsUnix(x, tls) => Ok(Quintet::Four(
				timeout(TLS_HANDSHAKE_TIMEOUT, tls.accept(x))
					.await
					.context("tls handshake timed out")??,
			)),
		}
	}
}

pub enum ServerListener {
	Tcp(TcpListener),
	TlsTcp(TcpListener, TlsAcceptor),
	Unix(UnixListener),
	TlsUnix(UnixListener, TlsAcceptor),
	File(Option<PathBuf>),
}

impl ServerListener {
	async fn bind_tcp(bind: &BindAddr) -> anyhow::Result<TcpListener> {
		if CONFIG.server.runtime.is_thread_per_core() {
			let listener = TcpSocket::new_v4()?;
			listener
				.set_reuseport(true)
				.context("failed to set SO_REUSEPORT")?;
			listener
				.bind(SocketAddr::from_str(&bind.1)?)
				.with_context(|| format!("failed to bind to tcp address `{}`", bind.1))?;
			Ok(listener.listen(64)?)
		} else {
			TcpListener::bind(&bind.1)
				.await
				.with_context(|| format!("failed to bind to tcp address `{}`", bind.1))
		}
	}

	async fn bind_unix(bind: &BindAddr) -> anyhow::Result<UnixListener> {
		if try_exists(&bind.1).await? {
			remove_file(&bind.1).await?;
		}
		// create the socket with no access at all, then chmod: binding under the normal umask
		// leaves a window where local users outside the configured mode can connect. The umask
		// is process-wide, so there is no await until it is restored, and the lock keeps another
		// thread's bind from interleaving its own swap (which could restore the wrong umask).
		static UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
		let umask_guard = UMASK_LOCK.lock().unwrap();
		let old_umask = CONFIG
			.server
			.unix_socket_permissions
			.map(|_| nix::sys::stat::umask(nix::sys::stat::Mode::all()));
		let listener = UnixListener::bind(&bind.1);
		if let Some(old_umask) = old_umask {
			nix::sys::stat::umask(old_umask);
		}
		drop(umask_guard);
		let listener = listener
			.with_context(|| format!("failed to bind to unix socket at `{}`", bind.1))?;
		if let Some(mode) = CONFIG.server.unix_socket_permissions {
			use std::os::unix::fs::PermissionsExt;
			tokio::fs::set_permissions(&bind.1, std::fs::Permissions::from_mode(mode))
				.await
				.with_context(|| format!("failed to set permissions on unix socket `{}`", bind.1))?;
		}
		Ok(listener)
	}

	async fn create_tls() -> anyhow::Result<TlsAcceptor> {
		let tls_keypair = CONFIG
			.server
			.tls_keypair
			.as_ref()
			.context("no tls keypair provided")?;

		let mut public = BufReader::new(Cursor::new(
			tokio::fs::read(&tls_keypair[0])
				.await
				.context("failed to read public key")?,
		));
		let public = certs(&mut public)
			.collect::<Result<Vec<_>, _>>()
			.context("failed to parse public key")?;
		let mut private = BufReader::new(Cursor::new(
			tokio::fs::read(&tls_keypair[1])
				.await
				.context("failed to read private key")?,
		));
		let private = private_key(&mut private)
			.context("failed to parse private key")?
			.context("no private key found")?;

		// explicit: the client crate enables `ring`, and rustls panics if it has to pick between two
		let mut provider = rustls::crypto::aws_lc_rs::default_provider();
		// implemented by rustls but not in its default groups
		provider
			.kx_groups
			.push(rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768);

		let cfg = Arc::new(
			rustls::ServerConfig::builder_with_provider(Arc::new(provider))
				.with_safe_default_protocol_versions()
				.context("failed to set tls versions")?
				.with_no_client_auth()
				.with_single_cert(public, private)
				.context("failed to create server config")?,
		);

		Ok(TlsAcceptor::from(cfg))
	}

	pub async fn new(bind: &BindAddr) -> anyhow::Result<Self> {
		Ok(match bind.0 {
			SocketType::Tcp => Self::Tcp(Self::bind_tcp(bind).await?),
			SocketType::TlsTcp => {
				Self::TlsTcp(Self::bind_tcp(bind).await?, Self::create_tls().await?)
			}
			SocketType::Unix => Self::Unix(Self::bind_unix(bind).await?),
			SocketType::TlsUnix => {
				Self::TlsUnix(Self::bind_unix(bind).await?, Self::create_tls().await?)
			}
			SocketType::File => Self::File(Some(bind.1.clone().into())),
		})
	}

	async fn accept_tcp(listener: &mut TcpListener) -> anyhow::Result<(TcpStream, String)> {
		let (stream, addr) = listener
			.accept()
			.await
			.context("failed to accept tcp connection")?;
		if CONFIG.server.tcp_nodelay {
			stream
				.set_nodelay(true)
				.context("failed to set tcp nodelay")?;
		}
		// a client that vanished without closing would otherwise keep its slot while idle
		setsockopt(&stream, sockopt::KeepAlive, &true).context("failed to set tcp keepalive")?;
		#[cfg(target_os = "linux")]
		setsockopt(&stream, sockopt::TcpKeepIdle, &60)
			.context("failed to set tcp keepalive idle time")?;
		Ok((stream, addr.to_string()))
	}

	async fn accept_unix(listener: &mut UnixListener) -> anyhow::Result<(UnixStream, String)> {
		let (stream, addr) = listener
			.accept()
			.await
			.context("failed to accept unix socket connection")?;

		Ok((
			stream,
			addr.as_pathname().and_then(|x| x.to_str()).map_or_else(
				|| Uuid::new_v4().to_string() + "-unix_socket",
				ToString::to_string,
			),
		))
	}

	/// Returns the connection, its client id, and the peer's IP address if it has one.
	pub async fn accept(&mut self) -> anyhow::Result<(PendingStream, String, Option<IpAddr>)> {
		match self {
			Self::Tcp(x) => {
				let (x, y) = Self::accept_tcp(x).await?;
				let ip = x.peer_addr().ok().map(|x| x.ip());
				Ok((PendingStream::Ready(Quintet::One(x)), y, ip))
			}
			Self::TlsTcp(tcp, tls) => {
				let (x, y) = Self::accept_tcp(tcp).await?;
				let ip = x.peer_addr().ok().map(|x| x.ip());
				Ok((PendingStream::TlsTcp(x, tls.clone()), y, ip))
			}
			Self::Unix(x) => {
				let (x, y) = Self::accept_unix(x).await?;
				Ok((PendingStream::Ready(Quintet::Three(x)), y, None))
			}
			Self::TlsUnix(unix, tls) => {
				let (x, y) = Self::accept_unix(unix).await?;
				Ok((PendingStream::TlsUnix(x, tls.clone()), y, None))
			}
			Self::File(path) => {
				if let Some(path) = path.take() {
					let rx = File::options()
						.read(true)
						.write(false)
						.open(&path)
						.await
						.context("failed to open read file")?;

					if CONFIG.server.file_raw_mode {
						let mut termios = nix::sys::termios::tcgetattr(rx.as_fd())
							.context("failed to get termios for read file")?
							.clone();
						nix::sys::termios::cfmakeraw(&mut termios);
						nix::sys::termios::tcsetattr(
							rx.as_fd(),
							nix::sys::termios::SetArg::TCSANOW,
							&termios,
						)
						.context("failed to set raw mode for read file")?;
					}

					let tx = File::options()
						.read(false)
						.write(true)
						.open(&path)
						.await
						.context("failed to open write file")?;

					if CONFIG.server.file_raw_mode {
						let mut termios = nix::sys::termios::tcgetattr(tx.as_fd())
							.context("failed to get termios for write file")?
							.clone();
						nix::sys::termios::cfmakeraw(&mut termios);
						nix::sys::termios::tcsetattr(
							tx.as_fd(),
							nix::sys::termios::SetArg::TCSANOW,
							&termios,
						)
						.context("failed to set raw mode for write file")?;
					}

					Ok((
						PendingStream::Ready(Quintet::Five(Duplex::new(rx, tx))),
						path.to_string_lossy().to_string(),
						None,
					))
				} else {
					std::future::pending().await
				}
			}
		}
	}
}
