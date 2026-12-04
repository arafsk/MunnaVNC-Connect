//! Self-signed Ed25519 certificate generation for a device identity.
//!
//! The certificate is not a public CA trust signal. Peers trust it only after
//! an out-of-band pairing step records its fingerprint.

use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ED25519, SerialNumber};

use crate::IdentityError;
use crate::fingerprint::Fingerprint;
use crate::key::{DeviceKey, PublicKeyBytes};

/// A device certificate and its private key.
pub struct CertifiedIdentity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub public_key: PublicKeyBytes,
    pub fingerprint: Fingerprint,
}

impl std::fmt::Debug for CertifiedIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertifiedIdentity")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl CertifiedIdentity {
    /// Generate a self-signed Ed25519 certificate for `common_name`.
    ///
    /// `common_name` is also used as the DNS SAN so a loopback client can
    /// verify the certificate for `localhost`.
    pub fn generate(common_name: &str) -> Result<Self, IdentityError> {
        let key_pair = KeyPair::generate_for(&PKCS_ED25519)
            .map_err(|error| IdentityError::Certificate(error.to_string()))?;
        let params = CertificateParams::new(vec![common_name.to_owned()])
            .map_err(|error| IdentityError::Certificate(error.to_string()))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|error| IdentityError::Certificate(error.to_string()))?;
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();
        let raw = key_pair.public_key_raw();
        if raw.len() != 32 {
            return Err(IdentityError::InvalidPublicKey);
        }
        let mut public_key = [0_u8; 32];
        public_key.copy_from_slice(raw);
        let fingerprint = Fingerprint::from_cert_der(&cert_der)?;
        Ok(Self {
            cert_der,
            key_der,
            public_key,
            fingerprint,
        })
    }

    /// Build the TLS certificate for an existing device key.
    ///
    /// ADR 0004 requires the certificate to carry the device's Ed25519 public
    /// key, so the pinned TLS peer and the consent-signing identity are the
    /// same key. Use this instead of [`CertifiedIdentity::generate`] whenever a
    /// [`DeviceKey`] already exists.
    pub fn from_device_key(
        common_name: &str,
        device_key: &DeviceKey,
    ) -> Result<Self, IdentityError> {
        Self::from_seed(common_name, device_key.seed())
    }

    /// Build a deterministic identity from a 32-byte Ed25519 seed.
    ///
    /// This exists for reproducible tests and the M1 demo harness. Production
    /// identities must use [`CertifiedIdentity::generate`] or an OS key store.
    pub fn from_seed(common_name: &str, seed: [u8; 32]) -> Result<Self, IdentityError> {
        // RFC 8410 PKCS#8 v1 prefix for an Ed25519 private key.
        const PKCS8_PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut pkcs8 = Vec::with_capacity(PKCS8_PREFIX.len() + seed.len());
        pkcs8.extend_from_slice(&PKCS8_PREFIX);
        pkcs8.extend_from_slice(&seed);
        let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(
            &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8),
            &PKCS_ED25519,
        )
        .map_err(|error| IdentityError::Certificate(error.to_string()))?;

        let mut params = CertificateParams::new(vec![common_name.to_owned()])
            .map_err(|error| IdentityError::Certificate(error.to_string()))?;
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.serial_number = Some(SerialNumber::from_slice(&seed[..16]));
        let cert = params
            .self_signed(&key_pair)
            .map_err(|error| IdentityError::Certificate(error.to_string()))?;
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();
        let raw = key_pair.public_key_raw();
        if raw.len() != 32 {
            return Err(IdentityError::InvalidPublicKey);
        }
        let mut public_key = [0_u8; 32];
        public_key.copy_from_slice(raw);
        let fingerprint = Fingerprint::from_cert_der(&cert_der)?;
        Ok(Self {
            cert_der,
            key_der,
            public_key,
            fingerprint,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_certificate_has_expected_shape() {
        let identity = CertifiedIdentity::generate("localhost").unwrap();
        assert!(!identity.cert_der.is_empty());
        assert!(!identity.key_der.is_empty());
        assert_ne!(identity.public_key, [0_u8; 32]);
    }

    #[test]
    fn generated_identities_are_distinct() {
        let a = CertifiedIdentity::generate("localhost").unwrap();
        let b = CertifiedIdentity::generate("localhost").unwrap();
        assert_ne!(a.cert_der, b.cert_der);
        assert_ne!(a.fingerprint, b.fingerprint);
    }

    #[test]
    fn certificate_carries_the_device_public_key() {
        let device = DeviceKey::from_seed([42_u8; 32]);
        let identity = CertifiedIdentity::from_device_key("localhost", &device).unwrap();
        assert_eq!(identity.public_key, device.public_key());
    }

    #[test]
    fn seeded_identity_is_reproducible() {
        let a = CertifiedIdentity::from_seed("localhost", [9_u8; 32]).unwrap();
        let b = CertifiedIdentity::from_seed("localhost", [9_u8; 32]).unwrap();
        assert_eq!(a.cert_der, b.cert_der);
        assert_eq!(a.fingerprint, b.fingerprint);
        let c = CertifiedIdentity::from_seed("localhost", [10_u8; 32]).unwrap();
        assert_ne!(a.cert_der, c.cert_der);
    }

    #[test]
    fn debug_does_not_leak_private_key() {
        let identity = CertifiedIdentity::generate("localhost").unwrap();
        let debug = format!("{identity:?}");
        assert!(debug.contains("fingerprint"));
        assert!(!debug.contains("key_der"));
    }
}
