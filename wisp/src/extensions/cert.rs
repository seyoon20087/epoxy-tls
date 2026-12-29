//! Certificate authentication protocol extension.
//!

use std::sync::Arc;

use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use ed25519::{
	signature::{Signer, Verifier},
	Signature,
};

use crate::{Role, WispError};

use super::{AnyProtocolExtension, ProtocolExtension, ProtocolExtensionBuilder};

/// Certificate authentication protocol extension error.
#[derive(Debug)]
pub enum CertAuthError {
	/// ED25519 error
	Ed25519(ed25519::Error),
	/// Getrandom error
	Getrandom(getrandom::Error),
}

impl std::fmt::Display for CertAuthError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Ed25519(x) => write!(f, "ED25519: {x:?}"),
			Self::Getrandom(x) => write!(f, "getrandom: {x:?}"),
		}
	}
}
impl std::error::Error for CertAuthError {}

impl From<ed25519::Error> for CertAuthError {
	fn from(value: ed25519::Error) -> Self {
		CertAuthError::Ed25519(value)
	}
}
impl From<getrandom::Error> for CertAuthError {
	fn from(value: getrandom::Error) -> Self {
		CertAuthError::Getrandom(value)
	}
}
impl From<CertAuthError> for WispError {
	fn from(value: CertAuthError) -> Self {
		WispError::ExtensionImplError(Box::new(value))
	}
}

bitflags::bitflags! {
	/// Supported certificate types for certificate authentication.
	#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
	pub struct SupportedCertificateTypes: u8 {
		/// ED25519 certificate.
		const Ed25519 = 0b0000_0001;
	}
}

/// Verification key.
#[derive(Clone)]
pub struct VerifyKey {
	/// Certificate type of the keypair.
	pub cert_type: SupportedCertificateTypes,
	/// SHA-256 hash of the public key.
	pub hash: [u8; 32],
	/// Verifier.
	pub verifier: Arc<dyn Verifier<Signature> + Sync + Send>,
}

impl VerifyKey {
	/// Create a new ED25519 verification key.
	pub fn new_ed25519(
		verifier: Arc<dyn Verifier<Signature> + Sync + Send>,
		hash: [u8; 32],
	) -> Self {
		Self {
			cert_type: SupportedCertificateTypes::Ed25519,
			hash,
			verifier,
		}
	}
}

/// Signing key.
#[derive(Clone)]
pub struct SigningKey {
	/// Certificate type of the keypair.
	pub cert_type: SupportedCertificateTypes,
	/// Username to send, at most 255 bytes. `None` uses the Wisp v2.0 format, which has no
	/// username. The client multiplexor does this by itself for v2.0 servers.
	pub username: Option<String>,
	/// SHA-256 hash of the public key.
	pub hash: [u8; 32],
	/// Signer.
	pub signer: Arc<dyn Signer<Signature> + Sync + Send>,
}
impl SigningKey {
	/// Create a new ED25519 signing key.
	pub fn new_ed25519(
		username: String,
		signer: Arc<dyn Signer<Signature> + Sync + Send>,
		hash: [u8; 32],
	) -> Self {
		Self {
			cert_type: SupportedCertificateTypes::Ed25519,
			username: Some(username),
			hash,
			signer,
		}
	}
}

/// Length of the client's message in Wisp v2.0: certificate type, public key hash, signature.
const V2_0_CLIENT_LEN: usize = 1 + 32 + Signature::BYTE_SIZE;

/// Certificate authentication protocol extension.
#[derive(Debug, Clone)]
pub enum CertAuthProtocolExtension {
	/// Server variant of certificate authentication protocol extension.
	Server {
		/// Supported certificate types on the server.
		cert_types: SupportedCertificateTypes,
		/// Random challenge for the client.
		challenge: Bytes,
		/// Whether the server requires this authentication method.
		required: bool,
	},
	/// Client variant of certificate authentication protocol extension.
	Client {
		/// Username, or `None` for the Wisp v2.0 format.
		username: Option<String>,
		/// Chosen certificate type.
		cert_type: SupportedCertificateTypes,
		/// SHA-256 hash of public key.
		hash: [u8; 32],
		/// Signature of challenge.
		signature: Bytes,
	},
	/// Marker that client has successfully recieved the challenge.
	ClientRecieved,
	/// Marker that server has successfully verified the client.
	ServerVerified,
}

impl CertAuthProtocolExtension {
	/// ID of certificate authentication protocol extension.
	pub const ID: u8 = 0x03;
}

#[async_trait]
impl ProtocolExtension for CertAuthProtocolExtension {
	fn get_id(&self) -> u8 {
		Self::ID
	}

	fn encode(&self) -> Bytes {
		match self {
			Self::Server {
				cert_types,
				challenge,
				required,
			} => {
				let mut out = BytesMut::with_capacity(2 + challenge.len());
				out.put_u8(u8::from(*required));
				out.put_u8(cert_types.bits());
				out.extend_from_slice(challenge);
				out.freeze()
			}
			Self::Client {
				username,
				cert_type,
				hash,
				signature,
			} => {
				let mut out = BytesMut::new();
				if let Some(username) = username {
					out.put_u8(username.len().try_into().unwrap());
					out.extend_from_slice(username.as_bytes());
				}
				out.put_u8(cert_type.bits());
				out.extend_from_slice(hash);
				out.extend_from_slice(signature);
				out.freeze()
			}
			Self::ServerVerified | Self::ClientRecieved => Bytes::new(),
		}
	}

	fn box_clone(&self) -> Box<dyn ProtocolExtension + Sync + Send> {
		Box::new(self.clone())
	}
}

/// Certificate authentication protocol extension builder.
pub enum CertAuthProtocolExtensionBuilder {
	/// Server variant of certificate authentication protocol extension before the challenge has
	/// been sent.
	ServerBeforeChallenge {
		/// Keypair verifiers.
		verifiers: Vec<VerifyKey>,
		/// Whether the server requires this authentication method.
		required: bool,
	},
	/// Server variant of certificate authentication protocol extension after the challenge has
	/// been sent.
	ServerAfterChallenge {
		/// Keypair verifiers.
		verifiers: Vec<VerifyKey>,
		/// Challenge to verify against.
		challenge: Bytes,
		/// Whether the server requires this authentication method.
		required: bool,
	},
	/// Client variant of certificate authentication protocol extension before the challenge has
	/// been recieved.
	ClientBeforeChallenge {
		/// Keypair signer.
		signer: Option<SigningKey>,
	},
	/// Client variant of certificate authentication protocol extension after the challenge has
	/// been recieved.
	ClientAfterChallenge {
		/// Keypair signer.
		signer: Option<SigningKey>,
		/// Supported certificate types recieved from the server.
		cert_types: SupportedCertificateTypes,
		/// Challenge recieved from the server.
		challenge: Bytes,
		/// Whether the server requires this authentication method.
		required: bool,
	},
}

impl CertAuthProtocolExtensionBuilder {
	/// Create a new server variant of the certificate authentication protocol extension.
	pub fn new_server(verifiers: Vec<VerifyKey>, required: bool) -> Self {
		Self::ServerBeforeChallenge {
			verifiers,
			required,
		}
	}

	/// Create a new client variant of the certificate authentication protocol extension.
	pub fn new_client(signer: Option<SigningKey>) -> Self {
		Self::ClientBeforeChallenge { signer }
	}

	/// Get whether this authentication method is required. Could return None if the server has not
	/// sent the certificate authentication protocol extension.
	pub fn is_required(&self) -> Option<bool> {
		match self {
			Self::ServerBeforeChallenge { required, .. }
			| Self::ServerAfterChallenge { required, .. }
			| Self::ClientAfterChallenge { required, .. } => Some(*required),
			Self::ClientBeforeChallenge { .. } => None,
		}
	}

	/// Use the Wisp v2.0 format, if this is a client variant.
	pub(crate) fn remove_username(&mut self) {
		if let Self::ClientBeforeChallenge { signer } | Self::ClientAfterChallenge { signer, .. } =
			self
		{
			if let Some(signer) = signer {
				signer.username = None;
			}
		}
	}

	/// Set the credentials sent to the server, if this is a client variant.
	pub fn set_signing_key(&mut self, key: SigningKey) {
		match self {
			Self::ClientBeforeChallenge { signer } | Self::ClientAfterChallenge { signer, .. } => {
				*signer = Some(key);
			}
			Self::ServerBeforeChallenge { .. } | Self::ServerAfterChallenge { .. } => {}
		}
	}
}

#[async_trait]
impl ProtocolExtensionBuilder for CertAuthProtocolExtensionBuilder {
	fn get_id(&self) -> u8 {
		CertAuthProtocolExtension::ID
	}

	// client: 1
	// server: 2
	fn build_from_bytes(
		&mut self,
		mut bytes: Bytes,
		_: Role,
	) -> Result<AnyProtocolExtension, WispError> {
		match self {
			Self::ServerAfterChallenge {
				verifiers,
				challenge,
				..
			} => {
				// validate and parse response
				// Wisp v2.0 has no username, and is always shorter than v2.1
				if bytes.len() != V2_0_CLIENT_LEN {
					if bytes.remaining() < 1 {
						return Err(WispError::PacketTooSmall);
					}
					let username_len = usize::from(bytes.get_u8());
					if bytes.remaining() < username_len {
						return Err(WispError::PacketTooSmall);
					}
					// only has to be valid: the key identifies the client
					std::str::from_utf8(&bytes.split_to(username_len))?;
				}
				if bytes.remaining() < 1 + 32 {
					return Err(WispError::PacketTooSmall);
				}
				let cert_type = SupportedCertificateTypes::from_bits(bytes.get_u8())
					.ok_or(WispError::CertAuthExtensionSigInvalid)?;
				let hash = bytes.split_to(32);
				let sig = Signature::from_slice(&bytes)
					.map_err(|_| WispError::CertAuthExtensionSigInvalid)?;
				let is_valid = verifiers
					.iter()
					.filter(|x| x.cert_type == cert_type && x.hash == *hash)
					.any(|x| x.verifier.verify(challenge, &sig).is_ok());

				if is_valid {
					Ok(CertAuthProtocolExtension::ServerVerified.into())
				} else {
					Err(WispError::CertAuthExtensionSigInvalid)
				}
			}
			Self::ClientBeforeChallenge { signer } => {
				if bytes.remaining() < 2 {
					return Err(WispError::PacketTooSmall);
				}
				let required = bytes.get_u8() != 0;
				// sign challenge
				let cert_types = SupportedCertificateTypes::from_bits(bytes.get_u8())
					.ok_or(WispError::CertAuthExtensionCertTypeInvalid)?;

				*self = Self::ClientAfterChallenge {
					signer: signer.clone(),
					cert_types,
					challenge: bytes,
					required,
				};

				Ok(CertAuthProtocolExtension::ClientRecieved.into())
			}

			// client has already recieved a challenge or
			// server should have already sent the challenge before recieving a response to parse
			Self::ClientAfterChallenge { .. } | Self::ServerBeforeChallenge { .. } => {
				Err(WispError::ExtensionImplNotSupported)
			}
		}
	}

	// client: 2
	// server: 1
	fn build_to_extension(&mut self, _: Role) -> Result<AnyProtocolExtension, WispError> {
		match self {
			Self::ServerBeforeChallenge {
				verifiers,
				required,
			} => {
				let mut challenge = [0u8; 64];
				getrandom::fill(&mut challenge).map_err(CertAuthError::from)?;
				let challenge = Bytes::from(challenge.to_vec());

				let required = *required;

				*self = Self::ServerAfterChallenge {
					verifiers: verifiers.clone(),
					challenge: challenge.clone(),
					required,
				};

				Ok(CertAuthProtocolExtension::Server {
					cert_types: SupportedCertificateTypes::Ed25519,
					challenge,
					required,
				}
				.into())
			}
			Self::ClientAfterChallenge {
				signer,
				challenge,
				cert_types,
				..
			} => {
				let signer = signer.as_ref().ok_or(WispError::CertAuthExtensionNoKey)?;
				if !cert_types.iter().any(|x| x == signer.cert_type) {
					return Err(WispError::CertAuthExtensionCertTypeInvalid);
				}
				if let Some(username) = &signer.username {
					// has to fit its length field
					u8::try_from(username.len())?;
				}

				let signature: Bytes = signer
					.signer
					.try_sign(challenge)
					.map_err(CertAuthError::from)?
					.to_vec()
					.into();

				Ok(CertAuthProtocolExtension::Client {
					username: signer.username.clone(),
					cert_type: signer.cert_type,
					hash: signer.hash,
					signature: signature.clone(),
				}
				.into())
			}

			// server has already sent a challenge or
			// client needs to recieve a challenge
			Self::ClientBeforeChallenge { .. } | Self::ServerAfterChallenge { .. } => {
				Err(WispError::ExtensionImplNotSupported)
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use bytes::Bytes;

	use super::*;

	#[test]
	fn short_input_is_an_error_not_a_panic() {
		for len in [0usize, 1, 32] {
			let mut server = CertAuthProtocolExtensionBuilder::new_server(Vec::new(), true);
			// move the server into the after-challenge state
			server.build_to_extension(Role::Server).unwrap();
			let res = server.build_from_bytes(Bytes::from(vec![1u8; len]), Role::Server);
			assert!(matches!(res, Err(WispError::PacketTooSmall)), "len {len}");
		}
		for len in [0usize, 1] {
			let res = CertAuthProtocolExtensionBuilder::new_client(None)
				.build_from_bytes(Bytes::from(vec![1u8; len]), Role::Client);
			assert!(matches!(res, Err(WispError::PacketTooSmall)), "len {len}");
		}
	}

	/// "Signs" by repeating the first byte of the message.
	struct TestKey;
	impl Signer<Signature> for TestKey {
		fn try_sign(&self, msg: &[u8]) -> Result<Signature, ed25519::Error> {
			Ok(Signature::from_bytes(&[msg[0] & 0x0f; 64]))
		}
	}
	impl Verifier<Signature> for TestKey {
		fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), ed25519::Error> {
			(*sig == self.try_sign(msg)?)
				.then_some(())
				.ok_or_else(ed25519::Error::new)
		}
	}

	#[test]
	fn both_versions_authenticate() {
		for (username, v2_0) in [("", false), ("user", false), ("user", true)] {
			let mut server = CertAuthProtocolExtensionBuilder::new_server(
				vec![VerifyKey::new_ed25519(Arc::new(TestKey), [7; 32])],
				true,
			);
			let mut client = CertAuthProtocolExtensionBuilder::new_client(Some(
				SigningKey::new_ed25519(username.to_string(), Arc::new(TestKey), [7; 32]),
			));
			let challenge = server.build_to_extension(Role::Server).unwrap().encode();
			client.build_from_bytes(challenge, Role::Client).unwrap();
			if v2_0 {
				client.remove_username();
			}
			let msg = client.build_to_extension(Role::Client).unwrap().encode();

			let mut start = vec![1];
			start.extend([7; 32]);
			if !v2_0 {
				start.splice(0..0, username.bytes());
				start.insert(0, username.len().try_into().unwrap());
			}
			assert!(msg.starts_with(&start));
			assert_eq!(msg.len(), start.len() + 64);

			for (offset, change) in [(1, 0xf0), (65, 1)] {
				// the signature, then the key hash
				let mut bad = msg.to_vec();
				let i = bad.len() - offset;
				bad[i] ^= change;
				assert!(matches!(
					server.build_from_bytes(bad.into(), Role::Server),
					Err(WispError::CertAuthExtensionSigInvalid)
				));
			}
			for len in 0..msg.len() {
				assert!(server
					.build_from_bytes(msg.slice(..len), Role::Server)
					.is_err());
			}
			assert!(server.build_from_bytes(msg, Role::Server).is_ok());
		}
	}

	#[test]
	fn long_username_is_an_error_not_a_panic() {
		let key = SigningKey::new_ed25519("a".repeat(256), Arc::new(TestKey), [7; 32]);
		let mut client = CertAuthProtocolExtensionBuilder::new_client(Some(key));
		client
			.build_from_bytes(Bytes::from_static(&[1, 1, 5]), Role::Client)
			.unwrap();
		assert!(client.build_to_extension(Role::Client).is_err());
	}
}
