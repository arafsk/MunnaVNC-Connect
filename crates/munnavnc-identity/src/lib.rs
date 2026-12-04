#![forbid(unsafe_code)]
//! Device identity, Ed25519 signatures, certificate fingerprints, and pinned
//! TLS configuration.
//!
//! Phase 1 uses one self-signed Ed25519 TLS certificate per device. The
//! certificate is only trusted when the peer's certificate is already in the
//! local enrollment record: there is no system CA store and no
//! "accept anything" verifier.

pub mod cert;
pub mod fingerprint;
pub mod key;
pub mod tls;

pub use cert::CertifiedIdentity;
pub use fingerprint::Fingerprint;
pub use key::{DeviceKey, PublicKeyBytes, SignatureBytes, verify};
pub use tls::{ALPN_SESSION_V1, client_config, require_session_alpn, server_config};

use thiserror::Error;

/// Identity and TLS setup failure.
#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("random number generation failed")]
    Random,

    #[error("certificate generation failed: {0}")]
    Certificate(String),

    #[error("certificate could not be parsed")]
    CertificateEncoding,

    #[error("TLS configuration failed: {0}")]
    Tls(String),

    #[error("invalid public key length")]
    InvalidPublicKey,

    #[error("invalid signature length")]
    InvalidSignature,
}
