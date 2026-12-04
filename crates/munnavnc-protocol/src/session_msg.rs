//! Session handshake messages and the signed consent record.
//!
//! The handshake runs inside the pinned TLS 1.3 channel, before any RFB
//! profile message. Integers are big-endian. The consent record has a fixed
//! binary layout so a body whose length is inconsistent with its monitor count
//! is rejected before signature verification.

use sha2::{Digest, Sha256};

use crate::capabilities::Capabilities;
use crate::codec::{Reader, Writer};
use crate::error::ProtocolError;
use crate::limits::{MAX_CONSENT_BODY_LEN, MAX_ERROR_TEXT_LEN, MAX_MONITORS};

/// TLS exporter label for the session channel binding.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-MunnaVNC-session-v1";

/// Domain separator for the session transcript hash.
pub const SESSION_DOMAIN: &[u8] = b"munnavnc-session-v1";

/// Domain separator for the host's consent-record signature.
pub const CONSENT_DOMAIN: &[u8] = b"munnavnc-consent-v1";

/// Fixed consent body length without monitor IDs.
const CONSENT_BODY_BASE_LEN: usize = 2 + 32 + 32 + 32 + 4 + 1 + 8 + 8 + 32;

/// Error codes carried by `Error` messages and profile errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    Protocol = 0x01,
    Unsupported = 0x02,
    Unauthorized = 0x03,
    ConsentDenied = 0x04,
    Revoked = 0x05,
    Locked = 0x06,
    RateLimited = 0x07,
    Internal = 0x08,
}

impl ErrorCode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Protocol),
            0x02 => Some(Self::Unsupported),
            0x03 => Some(Self::Unauthorized),
            0x04 => Some(Self::ConsentDenied),
            0x05 => Some(Self::Revoked),
            0x06 => Some(Self::Locked),
            0x07 => Some(Self::RateLimited),
            0x08 => Some(Self::Internal),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::Unsupported => "unsupported",
            Self::Unauthorized => "unauthorized",
            Self::ConsentDenied => "consent_denied",
            Self::Revoked => "revoked",
            Self::Locked => "locked",
            Self::RateLimited => "rate_limited",
            Self::Internal => "internal",
        }
    }
}

/// First handshake message from the viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub version: u16,
    pub nonce: [u8; 32],
    pub capabilities: Capabilities,
    pub channel_binding: [u8; 32],
}

/// Host reply to `Hello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloAck {
    pub version: u16,
    pub nonce: [u8; 32],
    pub capabilities: Capabilities,
    pub channel_binding: [u8; 32],
}

/// Host-signed record of the attended consent decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRecord {
    pub version: u16,
    pub session_id: [u8; 32],
    pub viewer_key: [u8; 32],
    pub host_key: [u8; 32],
    pub capabilities: Capabilities,
    pub monitor_ids: Vec<u32>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub transcript_hash: [u8; 32],
    pub signature: [u8; 64],
}

impl ConsentRecord {
    /// Encode the unsigned body exactly as it is signed.
    pub fn encode_body(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.monitor_ids.len() > MAX_MONITORS {
            return Err(ProtocolError::LimitExceeded("monitor count"));
        }
        let mut w = Writer::with_capacity(CONSENT_BODY_BASE_LEN + 4 * self.monitor_ids.len());
        w.u16(self.version);
        w.bytes(&self.session_id);
        w.bytes(&self.viewer_key);
        w.bytes(&self.host_key);
        w.u32(self.capabilities.bits());
        w.u8(self.monitor_ids.len() as u8);
        for id in &self.monitor_ids {
            w.u32(*id);
        }
        w.u64(self.issued_at);
        w.u64(self.expires_at);
        w.bytes(&self.transcript_hash);
        Ok(w.into_vec())
    }

    /// Parse the unsigned body, validating the monitor count against the
    /// actual body length.
    pub fn decode_body(input: &[u8]) -> Result<Self, ProtocolError> {
        if input.len() > MAX_CONSENT_BODY_LEN {
            return Err(ProtocolError::LimitExceeded("consent body"));
        }
        let mut r = Reader::new(input);
        let version = r.u16()?;
        let session_id = r.array()?;
        let viewer_key = r.array()?;
        let host_key = r.array()?;
        let capabilities = Capabilities::from_bits(r.u32()?);
        let monitor_count = r.u8()? as usize;
        if monitor_count > MAX_MONITORS {
            return Err(ProtocolError::LimitExceeded("monitor count"));
        }
        let expected = CONSENT_BODY_BASE_LEN + 4 * monitor_count;
        if input.len() != expected {
            return Err(ProtocolError::Malformed(
                "consent body length does not match monitor count",
            ));
        }
        let mut monitor_ids = Vec::with_capacity(monitor_count);
        for _ in 0..monitor_count {
            monitor_ids.push(r.u32()?);
        }
        let issued_at = r.u64()?;
        let expires_at = r.u64()?;
        let transcript_hash = r.array()?;
        r.finish()?;
        Ok(Self {
            version,
            session_id,
            viewer_key,
            host_key,
            capabilities,
            monitor_ids,
            issued_at,
            expires_at,
            transcript_hash,
            signature: [0_u8; 64],
        })
    }

    /// Bytes covered by the Ed25519 signature: domain separator plus body.
    pub fn signing_input(&self) -> Result<Vec<u8>, ProtocolError> {
        let body = self.encode_body()?;
        let mut out = Vec::with_capacity(CONSENT_DOMAIN.len() + body.len());
        out.extend_from_slice(CONSENT_DOMAIN);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Encode the full message, including the signature.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let body = self.encode_body()?;
        if body.len() > MAX_CONSENT_BODY_LEN {
            return Err(ProtocolError::LimitExceeded("consent body"));
        }
        let mut w = Writer::with_capacity(1 + 2 + body.len() + 64);
        w.u8(3);
        w.u16(body.len() as u16);
        w.bytes(&body);
        w.bytes(&self.signature);
        Ok(w.into_vec())
    }
}

/// Handshake message envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionMessage {
    Hello(Hello),
    HelloAck(HelloAck),
    Consent(ConsentRecord),
    Ready,
    Error { code: ErrorCode, message: String },
}

impl SessionMessage {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::Hello(hello) => {
                let mut w = Writer::with_capacity(1 + 2 + 32 + 4 + 32);
                w.u8(1);
                w.u16(hello.version);
                w.bytes(&hello.nonce);
                w.u32(hello.capabilities.bits());
                w.bytes(&hello.channel_binding);
                Ok(w.into_vec())
            }
            Self::HelloAck(ack) => {
                let mut w = Writer::with_capacity(1 + 2 + 32 + 4 + 32);
                w.u8(2);
                w.u16(ack.version);
                w.bytes(&ack.nonce);
                w.u32(ack.capabilities.bits());
                w.bytes(&ack.channel_binding);
                Ok(w.into_vec())
            }
            Self::Consent(record) => record.encode(),
            Self::Ready => Ok(vec![4]),
            Self::Error { code, message } => {
                if message.len() > MAX_ERROR_TEXT_LEN {
                    return Err(ProtocolError::LimitExceeded("error text"));
                }
                let mut w = Writer::with_capacity(1 + 1 + 2 + message.len());
                w.u8(5);
                w.u8(code.as_u8());
                w.u16(message.len() as u16);
                w.bytes(message.as_bytes());
                Ok(w.into_vec())
            }
        }
    }

    /// Decode one handshake message from the front of `input`.
    ///
    /// The transport passes exactly one frame payload, so a caller can enforce
    /// [`MAX_HANDSHAKE_LEN`] before calling this function.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), ProtocolError> {
        let mut r = Reader::new(input);
        let kind = r.u8()?;
        let message = match kind {
            1 => Self::Hello(Hello {
                version: r.u16()?,
                nonce: r.array()?,
                capabilities: Capabilities::from_bits(r.u32()?),
                channel_binding: r.array()?,
            }),
            2 => Self::HelloAck(HelloAck {
                version: r.u16()?,
                nonce: r.array()?,
                capabilities: Capabilities::from_bits(r.u32()?),
                channel_binding: r.array()?,
            }),
            3 => {
                let body_len = r.u16()? as usize;
                if body_len > MAX_CONSENT_BODY_LEN {
                    return Err(ProtocolError::LimitExceeded("consent body"));
                }
                let body = r.take(body_len)?;
                let signature: [u8; 64] = r.array()?;
                let mut record = ConsentRecord::decode_body(body)?;
                record.signature = signature;
                Self::Consent(record)
            }
            4 => Self::Ready,
            5 => {
                let code = ErrorCode::from_u8(r.u8()?)
                    .ok_or(ProtocolError::Malformed("unknown error code"))?;
                let len = r.u16()? as usize;
                if len > MAX_ERROR_TEXT_LEN {
                    return Err(ProtocolError::LimitExceeded("error text"));
                }
                let text = r.take(len)?;
                let message = std::str::from_utf8(text)
                    .map_err(|_| ProtocolError::InvalidUtf8)?
                    .to_owned();
                Self::Error { code, message }
            }
            other => return Err(ProtocolError::UnknownMessageKind(other)),
        };
        Ok((message, r.offset()))
    }
}

/// Compute the session transcript hash bound to the TLS exporter value.
///
/// `SHA-256("munnavnc-session-v1" || channel_binding || viewer_nonce ||
/// host_nonce || capabilities_be)`.
pub fn compute_transcript(
    channel_binding: &[u8; 32],
    viewer_nonce: &[u8; 32],
    host_nonce: &[u8; 32],
    capabilities: Capabilities,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SESSION_DOMAIN);
    hasher.update(channel_binding);
    hasher.update(viewer_nonce);
    hasher.update(host_nonce);
    hasher.update(capabilities.bits().to_be_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> ConsentRecord {
        ConsentRecord {
            version: 1,
            session_id: [1_u8; 32],
            viewer_key: [2_u8; 32],
            host_key: [3_u8; 32],
            capabilities: Capabilities::VIEW,
            monitor_ids: vec![0, 1],
            issued_at: 1_000,
            expires_at: 2_000,
            transcript_hash: [4_u8; 32],
            signature: [5_u8; 64],
        }
    }

    #[test]
    fn hello_round_trip() {
        let message = SessionMessage::Hello(Hello {
            version: 1,
            nonce: [7_u8; 32],
            capabilities: Capabilities::VIEW | Capabilities::INPUT,
            channel_binding: [8_u8; 32],
        });
        let encoded = message.encode().unwrap();
        let (decoded, used) = SessionMessage::decode(&encoded).unwrap();
        assert_eq!(used, encoded.len());
        assert_eq!(decoded, message);
    }

    #[test]
    fn consent_round_trip() {
        let message = SessionMessage::Consent(record());
        let encoded = message.encode().unwrap();
        let (decoded, used) = SessionMessage::decode(&encoded).unwrap();
        assert_eq!(used, encoded.len());
        assert_eq!(decoded, message);
    }

    #[test]
    fn consent_body_length_is_derived_from_monitor_count() {
        let record = record();
        let body = record.encode_body().unwrap();
        assert_eq!(body.len(), CONSENT_BODY_BASE_LEN + 8);

        let mut bad = body.clone();
        bad[102] = 5; // monitor count lives at offset 2 + 32 + 32 + 32 + 4
        let err = ConsentRecord::decode_body(&bad).unwrap_err();
        assert_eq!(
            err,
            ProtocolError::Malformed("consent body length does not match monitor count")
        );
    }

    #[test]
    fn consent_rejects_too_many_monitors() {
        let mut record = record();
        record.monitor_ids = vec![0; MAX_MONITORS + 1];
        assert_eq!(
            record.encode_body(),
            Err(ProtocolError::LimitExceeded("monitor count"))
        );
    }

    #[test]
    fn error_text_is_capped() {
        let message = SessionMessage::Error {
            code: ErrorCode::Protocol,
            message: "x".repeat(MAX_ERROR_TEXT_LEN + 1),
        };
        assert_eq!(
            message.encode(),
            Err(ProtocolError::LimitExceeded("error text"))
        );
    }

    #[test]
    fn error_round_trip() {
        let message = SessionMessage::Error {
            code: ErrorCode::ConsentDenied,
            message: "denied by local user".to_owned(),
        };
        let encoded = message.encode().unwrap();
        let (decoded, _) = SessionMessage::decode(&encoded).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn invalid_utf8_is_rejected() {
        let bytes = vec![5, 1, 0, 2, 0xff, 0xfe];
        assert_eq!(
            SessionMessage::decode(&bytes),
            Err(ProtocolError::InvalidUtf8)
        );
    }

    #[test]
    fn transcript_changes_with_inputs() {
        let base = compute_transcript(&[1; 32], &[2; 32], &[3; 32], Capabilities::VIEW);
        let changed = compute_transcript(&[1; 32], &[2; 32], &[4; 32], Capabilities::VIEW);
        assert_ne!(base, changed);
    }

    #[test]
    fn signing_input_includes_domain_separator() {
        let record = record();
        let input = record.signing_input().unwrap();
        assert!(input.starts_with(CONSENT_DOMAIN));
        assert_eq!(
            input.len(),
            CONSENT_DOMAIN.len() + record.encode_body().unwrap().len()
        );
    }
}
