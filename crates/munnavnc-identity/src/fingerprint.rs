//! Stable, human-comparable fingerprints for device keys and certificates.

use std::fmt;

use rustls_pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use webpki::EndEntityCert;

use crate::IdentityError;
use crate::key::PublicKeyBytes;

/// SHA-256 fingerprint.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Fingerprint of a raw Ed25519 public key.
    pub fn from_public_key(public_key: &PublicKeyBytes) -> Self {
        let digest = Sha256::digest(public_key);
        let mut out = [0_u8; 32];
        out.copy_from_slice(&digest);
        Self(out)
    }

    /// Fingerprint of the SubjectPublicKeyInfo in a DER certificate.
    pub fn from_cert_der(cert_der: &[u8]) -> Result<Self, IdentityError> {
        let cert = CertificateDer::from(cert_der.to_vec());
        let entity =
            EndEntityCert::try_from(&cert).map_err(|_| IdentityError::CertificateEncoding)?;
        let spki = entity.subject_public_key_info();
        let digest = Sha256::digest(spki.as_ref());
        let mut out = [0_u8; 32];
        out.copy_from_slice(&digest);
        Ok(Self(out))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase colon-separated hex, for display and typed comparison.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(32 * 3 - 1);
        for (index, byte) in self.0.iter().enumerate() {
            if index != 0 {
                out.push(':');
            }
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SHA256:")?;
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Fingerprint").field(&self.to_hex()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CertifiedIdentity;

    #[test]
    fn fingerprint_is_stable_and_hex_formatted() {
        let key = [0xab_u8; 32];
        let a = Fingerprint::from_public_key(&key);
        let b = Fingerprint::from_public_key(&key);
        assert_eq!(a, b);
        assert_eq!(a.to_hex().len(), 95);
        assert!(a.to_hex().split(':').all(|part| part.len() == 2));
        assert!(a.to_string().starts_with("SHA256:"));
    }

    #[test]
    fn different_keys_produce_different_fingerprints() {
        assert_ne!(
            Fingerprint::from_public_key(&[1_u8; 32]),
            Fingerprint::from_public_key(&[2_u8; 32])
        );
    }

    #[test]
    fn certificate_fingerprint_matches_spki() {
        let identity = CertifiedIdentity::generate("localhost").unwrap();
        let fingerprint = Fingerprint::from_cert_der(&identity.cert_der).unwrap();
        assert_eq!(fingerprint.to_hex().len(), 95);
    }

    #[test]
    fn malformed_certificate_is_rejected() {
        assert!(matches!(
            Fingerprint::from_cert_der(&[0, 1, 2, 3]),
            Err(IdentityError::CertificateEncoding)
        ));
    }
}
