//! Ed25519 device keys used for pairing and consent-record signatures.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroize;

use crate::IdentityError;

pub type PublicKeyBytes = [u8; 32];
pub type SignatureBytes = [u8; 64];

/// A device's Ed25519 signing key. The secret is zeroized on drop by
/// `ed25519-dalek`'s `zeroize` feature.
pub struct DeviceKey {
    signing: SigningKey,
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKey")
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

impl DeviceKey {
    /// Generate a fresh key from the operating system CSPRNG.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut seed = [0_u8; 32];
        getrandom::fill(&mut seed).map_err(|_| IdentityError::Random)?;
        let signing = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self { signing })
    }

    /// Deterministic constructor for tests and golden vectors. Production
    /// callers must use [`DeviceKey::generate`].
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    pub fn public_key(&self) -> PublicKeyBytes {
        self.signing.verifying_key().to_bytes()
    }

    /// Seed used to build the matching self-signed certificate.
    ///
    /// Crate-private: callers receive a [`CertifiedIdentity`] instead of the
    /// raw secret.
    pub(crate) fn seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> SignatureBytes {
        self.signing.sign(message).to_bytes()
    }
}

/// Verify an Ed25519 signature with strict canonical checks.
pub fn verify(
    public_key: &PublicKeyBytes,
    message: &[u8],
    signature: &SignatureBytes,
) -> Result<(), IdentityError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| IdentityError::InvalidPublicKey)?;
    let signature = Signature::from_bytes(signature);
    key.verify_strict(message, &signature)
        .map_err(|_| IdentityError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_round_trip() {
        let key = DeviceKey::from_seed([7_u8; 32]);
        let signature = key.sign(b"consent");
        verify(&key.public_key(), b"consent", &signature).unwrap();
    }

    #[test]
    fn wrong_message_is_rejected() {
        let key = DeviceKey::from_seed([7_u8; 32]);
        let signature = key.sign(b"consent");
        assert!(verify(&key.public_key(), b"other", &signature).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let key = DeviceKey::from_seed([7_u8; 32]);
        let other = DeviceKey::from_seed([8_u8; 32]);
        let signature = key.sign(b"consent");
        assert!(verify(&other.public_key(), b"consent", &signature).is_err());
    }

    #[test]
    fn generated_keys_differ() {
        let a = DeviceKey::generate().unwrap();
        let b = DeviceKey::generate().unwrap();
        assert_ne!(a.public_key(), b.public_key());
    }
}
