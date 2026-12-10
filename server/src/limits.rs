//! Caps on how many upstream streams clients can hold open, so one client (or many) can't
//! exhaust the server's file descriptors.

use std::{
	collections::HashMap,
	net::{IpAddr, Ipv6Addr},
	sync::{Arc, Mutex},
};

use lazy_static::lazy_static;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::CONFIG;

lazy_static! {
	static ref OUTBOUND: Option<Arc<Semaphore>> = match CONFIG.stream.max_outbound_connections {
		0 => None,
		n => Some(Arc::new(Semaphore::new(n))),
	};
}

lazy_static! {
	static ref INBOUND: Option<Arc<Semaphore>> = match CONFIG.server.max_connections {
		0 => None,
		n => Some(Arc::new(Semaphore::new(n))),
	};
}

/// Open connections per source address, for `server.max_connections_per_ip`.
static PER_IP: Mutex<Option<HashMap<IpAddr, usize>>> = Mutex::new(None);

/// One connection's slot in [`PER_IP`]; frees it when dropped.
struct IpPermit(IpAddr);

impl IpPermit {
	/// `None` if `ip` already has `max` connections open.
	fn try_new(ip: IpAddr, max: usize) -> Option<Self> {
		// an IPv6 host usually controls a whole /64, so that is what gets counted
		let ip = match ip.to_canonical() {
			IpAddr::V6(x) => IpAddr::V6(Ipv6Addr::from_bits(x.to_bits() & (!0 << 64))),
			x => x,
		};
		let mut map = PER_IP.lock().unwrap();
		let count = map.get_or_insert_default().entry(ip).or_insert(0);
		if *count >= max {
			return None;
		}
		*count += 1;
		Some(Self(ip))
	}
}

impl Drop for IpPermit {
	fn drop(&mut self) {
		let mut map = PER_IP.lock().unwrap();
		if let Some(map) = map.as_mut() {
			if let Some(count) = map.get_mut(&self.0) {
				*count -= 1;
				if *count == 0 {
					map.remove(&self.0);
				}
			}
		}
	}
}

pub struct ConnectionSlots {
	_ip: Option<IpPermit>,
	_global: Option<OwnedSemaphorePermit>,
}

/// Held for a client connection's lifetime. Shared because the route callback is `Clone`.
pub type ConnectionPermit = Arc<ConnectionSlots>;

/// Take a slot from `server.max_connections_per_ip` (when the peer has an IP address) and from
/// `server.max_connections`. `None` if either is full.
pub fn try_acquire_connection(ip: Option<IpAddr>) -> Option<ConnectionPermit> {
	let ip = match (ip, CONFIG.server.max_connections_per_ip) {
		(None, _) | (_, 0) => None,
		(Some(ip), max) => Some(IpPermit::try_new(ip, max)?),
	};
	let global = match &*INBOUND {
		Some(x) => Some(x.clone().try_acquire_owned().ok()?),
		None => None,
	};
	Some(Arc::new(ConnectionSlots {
		_ip: ip,
		_global: global,
	}))
}

/// Per-client stream limiter, from `stream.max_streams_per_client`.
pub fn new_client_limit() -> Option<Arc<Semaphore>> {
	match CONFIG.stream.max_streams_per_client {
		0 => None,
		n => Some(Arc::new(Semaphore::new(n))),
	}
}

/// Held for a stream's lifetime; releases its slots when dropped.
pub struct StreamPermits {
	_client: Option<OwnedSemaphorePermit>,
	_global: Option<OwnedSemaphorePermit>,
}

/// Take a slot from the client's limit (if any) and the global limit. `None` if either is full.
pub fn try_acquire(client: Option<&Arc<Semaphore>>) -> Option<StreamPermits> {
	let client = match client {
		Some(x) => Some(x.clone().try_acquire_owned().ok()?),
		None => None,
	};
	let global = match &*OUTBOUND {
		Some(x) => Some(x.clone().try_acquire_owned().ok()?),
		None => None,
	};
	Some(StreamPermits {
		_client: client,
		_global: global,
	})
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn per_ip_limit_counts_and_frees() {
		let ip = |s: &str| s.parse::<IpAddr>().unwrap();
		let a = IpPermit::try_new(ip("192.0.2.1"), 2).unwrap();
		// the IPv4-mapped spelling is the same host
		let _b = IpPermit::try_new(ip("::ffff:192.0.2.1"), 2).unwrap();
		assert!(IpPermit::try_new(ip("192.0.2.1"), 2).is_none());
		assert!(IpPermit::try_new(ip("192.0.2.2"), 2).is_some());
		drop(a);
		assert!(IpPermit::try_new(ip("192.0.2.1"), 2).is_some());

		// one /64 is one host
		let _c = IpPermit::try_new(ip("2001:db8::1"), 1).unwrap();
		assert!(IpPermit::try_new(ip("2001:db8::2"), 1).is_none());
		assert!(IpPermit::try_new(ip("2001:db8:0:1::1"), 1).is_some());
	}
}
