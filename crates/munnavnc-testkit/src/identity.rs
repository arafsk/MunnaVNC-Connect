//! In-memory test identities.

use munnavnc_identity::{CertifiedIdentity, DeviceKey};
use sha2::{Digest, Sha256};

/// A matched host/viewer pair for loopback tests.
pub struct TestPeers {
    pub host_device: DeviceKey,
    pub viewer_device: DeviceKey,
    pub host_tls: CertifiedIdentity,
    pub viewer_tls: CertifiedIdentity,
}

/// Build deterministic device keys and matching self-signed TLS certificates.
///
/// Deterministic keys are acceptable only in tests and golden vectors.
pub fn test_peers() -> TestPeers {
    let host_device = DeviceKey::from_seed([0x11; 32]);
    let viewer_device = DeviceKey::from_seed([0x22; 32]);
    TestPeers {
        host_tls: CertifiedIdentity::from_device_key("localhost", &host_device).unwrap(),
        viewer_tls: CertifiedIdentity::from_device_key("localhost", &viewer_device).unwrap(),
        host_device,
        viewer_device,
    }
}

fn derive(seed: &str, purpose: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"munnavnc-demo-v1|");
    hasher.update(seed.as_bytes());
    hasher.update(b"|");
    hasher.update(purpose.as_bytes());
    hasher.finalize().into()
}

/// Derive the same host/viewer identities in two processes from a shared demo
/// seed. This is a test harness only and must never be used for a real device.
pub fn demo_peers(seed: &str) -> TestPeers {
    let host_device = DeviceKey::from_seed(derive(seed, "host-device"));
    let viewer_device = DeviceKey::from_seed(derive(seed, "viewer-device"));
    TestPeers {
        host_tls: CertifiedIdentity::from_device_key("localhost", &host_device)
            .expect("seeded host identity"),
        viewer_tls: CertifiedIdentity::from_device_key("localhost", &viewer_device)
            .expect("seeded viewer identity"),
        host_device,
        viewer_device,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_are_distinct() {
        let peers = test_peers();
        assert_ne!(
            peers.host_device.public_key(),
            peers.viewer_device.public_key()
        );
        assert_ne!(peers.host_tls.cert_der, peers.viewer_tls.cert_der);
        assert_eq!(peers.host_tls.public_key, peers.host_device.public_key());
        assert_eq!(
            peers.viewer_tls.public_key,
            peers.viewer_device.public_key()
        );
    }

    #[test]
    fn demo_peers_are_reproducible() {
        let a = demo_peers("demo");
        let b = demo_peers("demo");
        assert_eq!(a.host_tls.cert_der, b.host_tls.cert_der);
        assert_eq!(a.viewer_tls.cert_der, b.viewer_tls.cert_der);
        assert_eq!(a.host_device.public_key(), b.host_device.public_key());

        let c = demo_peers("other");
        assert_ne!(a.host_tls.cert_der, c.host_tls.cert_der);
    }
}
