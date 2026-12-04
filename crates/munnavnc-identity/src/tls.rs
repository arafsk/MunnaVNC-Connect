//! Pinned mutual-TLS configuration.
//!
//! Both directions trust exactly one already-enrolled self-signed certificate.
//! The system trust store is never consulted, and there is no API here that
//! accepts an unverified peer.

use std::sync::Arc;

use rustls::client::ClientConfig;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::IdentityError;
use crate::cert::CertifiedIdentity;

/// ALPN protocol identifier for a Phase 1 session.
pub const ALPN_SESSION_V1: &[u8] = b"munnavnc-session/1";

/// Reject a TLS session that did not negotiate exactly the session ALPN.
///
/// ADR 0004 requires this. Rustls leaves ALPN unset when a peer offers none,
/// so completion of the TLS handshake is not enough.
pub fn require_session_alpn(negotiated: Option<&[u8]>) -> Result<(), IdentityError> {
    if negotiated == Some(ALPN_SESSION_V1) {
        Ok(())
    } else {
        Err(IdentityError::Tls(match negotiated {
            Some(other) => format!("unexpected ALPN protocol {other:?}"),
            None => "peer did not negotiate the session ALPN".to_owned(),
        }))
    }
}

#[allow(deprecated)] // The ring provider is deliberately pinned for M1 reproducibility.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn cert_der(identity: &CertifiedIdentity) -> CertificateDer<'static> {
    CertificateDer::from(identity.cert_der.clone())
}

fn private_key(identity: &CertifiedIdentity) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.clone()))
}

/// Build a server config that requires a client certificate matching exactly
/// the enrolled viewer certificate.
pub fn server_config(
    server: &CertifiedIdentity,
    enrolled_client_cert_der: &[u8],
) -> Result<ServerConfig, IdentityError> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(enrolled_client_cert_der.to_vec()))
        .map_err(|_| IdentityError::CertificateEncoding)?;

    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|error| IdentityError::Tls(error.to_string()))?;

    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| IdentityError::Tls(error.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert_der(server)], private_key(server))
        .map_err(|error| IdentityError::Tls(error.to_string()))?;
    config.alpn_protocols = vec![ALPN_SESSION_V1.to_vec()];
    Ok(config)
}

/// Build a client config that trusts exactly the enrolled host certificate and
/// presents the viewer's own certificate.
pub fn client_config(
    client: &CertifiedIdentity,
    enrolled_server_cert_der: &[u8],
) -> Result<ClientConfig, IdentityError> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(enrolled_server_cert_der.to_vec()))
        .map_err(|_| IdentityError::CertificateEncoding)?;

    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| IdentityError::Tls(error.to_string()))?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![cert_der(client)], private_key(client))
        .map_err(|error| IdentityError::Tls(error.to_string()))?;
    config.alpn_protocols = vec![ALPN_SESSION_V1.to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_build_with_pinned_certificates() {
        let host = CertifiedIdentity::generate("localhost").unwrap();
        let viewer = CertifiedIdentity::generate("localhost").unwrap();

        let server = server_config(&host, &viewer.cert_der).unwrap();
        assert_eq!(server.alpn_protocols, vec![ALPN_SESSION_V1.to_vec()]);

        let client = client_config(&viewer, &host.cert_der).unwrap();
        assert_eq!(client.alpn_protocols, vec![ALPN_SESSION_V1.to_vec()]);
    }

    #[test]
    fn alpn_must_match() {
        require_session_alpn(Some(ALPN_SESSION_V1)).unwrap();
        assert!(require_session_alpn(None).is_err());
        assert!(require_session_alpn(Some(b"http/1.1")).is_err());
    }

    #[test]
    fn malformed_pin_is_rejected() {
        let host = CertifiedIdentity::generate("localhost").unwrap();
        let viewer = CertifiedIdentity::generate("localhost").unwrap();
        assert!(server_config(&host, &[0, 1, 2]).is_err());
        assert!(client_config(&viewer, &[0, 1, 2]).is_err());
    }
}
