//! Consent-record signing and verification.
//!
//! The host signs the exact capability set it is granting. The viewer checks
//! the signature, the transcript, both device keys, the validity window, and
//! that the granted set is a subset of what the viewer is willing to accept.
//! A relay or coordination service never sees a usable consent signature.

use munnavnc_identity::{DeviceKey, PublicKeyBytes, verify};
use munnavnc_protocol::{Capabilities, ConsentRecord, PROTOCOL_VERSION, ProtocolError};

use crate::SessionError;

/// Maximum tolerated clock skew when checking `issued_at`.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Sign a consent record in place with the host device key.
pub fn sign_consent(record: &mut ConsentRecord, host_key: &DeviceKey) -> Result<(), SessionError> {
    let input = record.signing_input()?;
    record.signature = host_key.sign(&input);
    Ok(())
}

/// Verify a consent record.
///
/// `allowed` is the capability set the viewer is willing to accept. In Phase 1
/// this is `view` only. Any additional granted capability is a protocol
/// violation, not something the viewer silently ignores.
pub fn verify_consent(
    record: &ConsentRecord,
    expected_host_key: &PublicKeyBytes,
    expected_viewer_key: &PublicKeyBytes,
    expected_transcript: &[u8; 32],
    allowed: Capabilities,
    now: u64,
) -> Result<(), SessionError> {
    if record.version != PROTOCOL_VERSION {
        return Err(SessionError::Protocol(ProtocolError::UnsupportedVersion(
            record.version,
        )));
    }
    if record.host_key != *expected_host_key || record.viewer_key != *expected_viewer_key {
        return Err(SessionError::Unauthorized);
    }
    if record.transcript_hash != *expected_transcript {
        return Err(SessionError::TranscriptMismatch);
    }
    if record.expires_at <= record.issued_at {
        return Err(SessionError::Protocol(ProtocolError::Malformed(
            "consent validity window is empty or reversed",
        )));
    }
    if record.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(SessionError::Protocol(ProtocolError::Malformed(
            "consent record issued in the future",
        )));
    }
    if record.expires_at <= now {
        return Err(SessionError::ConsentDenied);
    }
    if !record.capabilities.contains(Capabilities::VIEW) {
        return Err(SessionError::Unauthorized);
    }
    if record.capabilities.bits() & !allowed.bits() != 0 {
        return Err(SessionError::Unauthorized);
    }

    let input = record.signing_input()?;
    verify(expected_host_key, &input, &record.signature).map_err(|_| SessionError::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use munnavnc_protocol::compute_transcript;

    const NOW: u64 = 1_000_000;

    fn fixture() -> (DeviceKey, PublicKeyBytes, ConsentRecord) {
        let host = DeviceKey::from_seed([1_u8; 32]);
        let viewer_key = DeviceKey::from_seed([2_u8; 32]).public_key();
        let transcript =
            compute_transcript(&[3_u8; 32], &[4_u8; 32], &[5_u8; 32], Capabilities::VIEW);
        let mut record = ConsentRecord {
            version: PROTOCOL_VERSION,
            session_id: [6_u8; 32],
            viewer_key,
            host_key: host.public_key(),
            capabilities: Capabilities::VIEW,
            monitor_ids: vec![0],
            issued_at: NOW - 10,
            expires_at: NOW + 60,
            transcript_hash: transcript,
            signature: [0_u8; 64],
        };
        sign_consent(&mut record, &host).unwrap();
        (host, viewer_key, record)
    }

    #[test]
    fn valid_record_verifies() {
        let (_, viewer_key, record) = fixture();
        verify_consent(
            &record,
            &record.host_key,
            &viewer_key,
            &record.transcript_hash,
            Capabilities::VIEW,
            NOW,
        )
        .unwrap();
    }

    #[test]
    fn wrong_transcript_is_rejected() {
        let (_, viewer_key, record) = fixture();
        assert_eq!(
            verify_consent(
                &record,
                &record.host_key,
                &viewer_key,
                &[9_u8; 32],
                Capabilities::VIEW,
                NOW,
            ),
            Err(SessionError::TranscriptMismatch)
        );
    }

    #[test]
    fn tampered_capabilities_break_signature() {
        let (_, viewer_key, mut record) = fixture();
        record.capabilities = Capabilities::VIEW | Capabilities::INPUT;
        assert_eq!(
            verify_consent(
                &record,
                &record.host_key,
                &viewer_key,
                &record.transcript_hash,
                Capabilities::VIEW | Capabilities::INPUT,
                NOW,
            ),
            Err(SessionError::Signature)
        );
    }

    #[test]
    fn granted_capability_must_be_allowed_by_viewer() {
        let (host, viewer_key, mut record) = fixture();
        record.capabilities = Capabilities::VIEW | Capabilities::INPUT;
        sign_consent(&mut record, &host).unwrap();
        assert_eq!(
            verify_consent(
                &record,
                &record.host_key,
                &viewer_key,
                &record.transcript_hash,
                Capabilities::VIEW,
                NOW,
            ),
            Err(SessionError::Unauthorized)
        );
    }

    #[test]
    fn expired_record_is_rejected() {
        let (_, viewer_key, record) = fixture();
        assert_eq!(
            verify_consent(
                &record,
                &record.host_key,
                &viewer_key,
                &record.transcript_hash,
                Capabilities::VIEW,
                NOW + 61,
            ),
            Err(SessionError::ConsentDenied)
        );
    }

    #[test]
    fn future_record_is_rejected() {
        let (_, viewer_key, mut record) = fixture();
        record.issued_at = NOW + MAX_CLOCK_SKEW_SECS + 1;
        record.expires_at = record.issued_at + 60;
        // Re-sign so only the time check fails.
        let host = DeviceKey::from_seed([1_u8; 32]);
        sign_consent(&mut record, &host).unwrap();
        assert!(matches!(
            verify_consent(
                &record,
                &record.host_key,
                &viewer_key,
                &record.transcript_hash,
                Capabilities::VIEW,
                NOW,
            ),
            Err(SessionError::Protocol(ProtocolError::Malformed(_)))
        ));
    }

    #[test]
    fn wrong_viewer_key_is_rejected() {
        let (_, _, record) = fixture();
        assert_eq!(
            verify_consent(
                &record,
                &record.host_key,
                &[0_u8; 32],
                &record.transcript_hash,
                Capabilities::VIEW,
                NOW,
            ),
            Err(SessionError::Unauthorized)
        );
    }

    #[test]
    fn missing_view_is_rejected() {
        let (host, viewer_key, mut record) = fixture();
        record.capabilities = Capabilities::NONE;
        sign_consent(&mut record, &host).unwrap();
        assert_eq!(
            verify_consent(
                &record,
                &record.host_key,
                &viewer_key,
                &record.transcript_hash,
                Capabilities::VIEW,
                NOW,
            ),
            Err(SessionError::Unauthorized)
        );
    }
}
