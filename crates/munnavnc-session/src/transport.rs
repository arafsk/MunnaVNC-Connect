//! Bounded framed transport and the Phase 1 handshake exchange.
//!
//! These functions are generic over `AsyncRead`/`AsyncWrite`; the TLS layer
//! supplies the channel binding (TLS exporter) separately so this module has
//! no way to skip or replace it.

use munnavnc_identity::{DeviceKey, PublicKeyBytes};
use munnavnc_protocol::{
    Capabilities, ConsentRecord, ErrorCode, FrameKind, Hello, HelloAck, PROTOCOL_VERSION,
    ProtocolError, SessionMessage, compute_transcript, encode_frame,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::capability::negotiate_phase1;
use crate::consent::{sign_consent, verify_consent};
use crate::{SessionError, SessionState};

use crate::state::StateError;

/// How long an attended consent decision is valid.
pub const CONSENT_TTL_SECS: u64 = 300;

/// A frame whose payload is owned by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedFrame {
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

/// Read exactly one bounded frame.
pub async fn read_frame<R>(reader: &mut R) -> Result<OwnedFrame, SessionError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0_u8; munnavnc_protocol::FRAME_HEADER_LEN];
    reader
        .read_exact(&mut header)
        .await
        .map_err(|error| SessionError::Transport(format!("reading frame header: {error}")))?;

    // Decode the header through the same codec used by tests and fuzzing.
    let mut probe = Vec::with_capacity(header.len());
    probe.extend_from_slice(&header);
    let (kind, flags, length) = parse_header(&probe)?;
    if flags != 0 {
        return Err(SessionError::Protocol(ProtocolError::Malformed(
            "frame flags must be zero",
        )));
    }

    let mut payload = vec![0_u8; length];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|error| SessionError::Transport(format!("reading frame payload: {error}")))?;

    Ok(OwnedFrame { kind, payload })
}

fn parse_header(header: &[u8]) -> Result<(FrameKind, u8, usize), SessionError> {
    // `decode_frame` expects the payload too, so parse the fixed header
    // fields explicitly and reuse the shared constants.
    let mut reader = munnavnc_protocol::codec::Reader::new(header);
    let magic: [u8; 4] = reader.array()?;
    if magic != munnavnc_protocol::PROTOCOL_MAGIC {
        return Err(SessionError::Protocol(ProtocolError::InvalidMagic));
    }
    let version = reader.u16()?;
    if version != PROTOCOL_VERSION {
        return Err(SessionError::Protocol(ProtocolError::UnsupportedVersion(
            version,
        )));
    }
    let kind = FrameKind::try_from(reader.u8()?)?;
    let flags = reader.u8()?;
    let length = reader.u32()? as usize;
    if length > munnavnc_protocol::MAX_MESSAGE_LEN {
        return Err(SessionError::Protocol(ProtocolError::MessageTooLarge {
            declared: length as u64,
            limit: munnavnc_protocol::MAX_MESSAGE_LEN,
        }));
    }
    Ok((kind, flags, length))
}

/// Write one bounded frame and flush it.
pub async fn write_frame<W>(
    writer: &mut W,
    kind: FrameKind,
    payload: &[u8],
) -> Result<(), SessionError>
where
    W: AsyncWrite + Unpin,
{
    let bytes = encode_frame(kind, payload)?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|error| SessionError::Transport(format!("writing frame: {error}")))?;
    writer
        .flush()
        .await
        .map_err(|error| SessionError::Transport(format!("flushing frame: {error}")))
}

async fn send_session<W>(writer: &mut W, message: &SessionMessage) -> Result<(), SessionError>
where
    W: AsyncWrite + Unpin,
{
    let payload = message.encode()?;
    write_frame(writer, FrameKind::Handshake, &payload).await
}

async fn recv_session<R>(reader: &mut R) -> Result<SessionMessage, SessionError>
where
    R: AsyncRead + Unpin,
{
    let frame = read_frame(reader).await?;
    if frame.kind != FrameKind::Handshake {
        return Err(SessionError::Protocol(ProtocolError::Malformed(
            "expected a handshake frame",
        )));
    }
    if frame.payload.len() > munnavnc_protocol::MAX_HANDSHAKE_LEN {
        return Err(SessionError::Protocol(ProtocolError::LimitExceeded(
            "handshake message",
        )));
    }
    let (message, used) = SessionMessage::decode(&frame.payload)?;
    if used != frame.payload.len() {
        return Err(SessionError::Protocol(ProtocolError::Malformed(
            "trailing bytes in handshake message",
        )));
    }
    Ok(message)
}

fn random_bytes<const N: usize>() -> Result<[u8; N], SessionError> {
    let mut out = [0_u8; N];
    getrandom::fill(&mut out)
        .map_err(|_| SessionError::Transport("random source failed".into()))?;
    Ok(out)
}

/// Host-side result of a completed handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSession {
    pub capabilities: Capabilities,
    pub transcript: [u8; 32],
    pub session_id: [u8; 32],
    pub viewer_key: PublicKeyBytes,
}

/// Viewer-side result of a completed handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerSession {
    pub capabilities: Capabilities,
    pub transcript: [u8; 32],
    pub session_id: [u8; 32],
}

/// Local consent decision supplied by the host UI or a test harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentDecision {
    Approved,
    Denied,
}

/// Run the host side of the handshake.
///
/// `host_capabilities` and `grant` are host policy inputs. Phase 1 negotiation
/// masks both down to `view`, so this function cannot grant input even when a
/// caller passes a wider set.
#[allow(clippy::too_many_arguments)]
pub async fn host_handshake<S>(
    stream: &mut S,
    host_key: &DeviceKey,
    expected_viewer_key: &PublicKeyBytes,
    host_capabilities: Capabilities,
    grant: Capabilities,
    channel_binding: &[u8; 32],
    now: u64,
    consent: ConsentDecision,
) -> Result<HostSession, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let state = SessionState::Idle
        .transition(SessionState::Connecting)?
        .transition(SessionState::Authenticating)?;

    let hello = match recv_session(stream).await? {
        SessionMessage::Hello(hello) => hello,
        SessionMessage::Error { .. } => {
            return Err(SessionError::Transport("peer sent error".into()));
        }
        _ => {
            return Err(SessionError::Protocol(ProtocolError::Malformed(
                "expected Hello",
            )));
        }
    };
    if hello.version != PROTOCOL_VERSION {
        return Err(SessionError::Protocol(ProtocolError::UnsupportedVersion(
            hello.version,
        )));
    }
    if hello.channel_binding != *channel_binding {
        return Err(SessionError::Protocol(ProtocolError::Malformed(
            "channel binding mismatch",
        )));
    }

    let negotiated = negotiate_phase1(hello.capabilities, host_capabilities, grant)?;
    let host_nonce: [u8; 32] = random_bytes()?;
    send_session(
        stream,
        &SessionMessage::HelloAck(HelloAck {
            version: PROTOCOL_VERSION,
            nonce: host_nonce,
            capabilities: negotiated,
            channel_binding: *channel_binding,
        }),
    )
    .await?;

    if consent == ConsentDecision::Denied {
        send_session(
            stream,
            &SessionMessage::Error {
                code: ErrorCode::ConsentDenied,
                message: "consent denied by local user".to_owned(),
            },
        )
        .await?;
        return Err(SessionError::ConsentDenied);
    }

    let state = state.transition(SessionState::AwaitingConsent)?;
    let transcript = compute_transcript(channel_binding, &hello.nonce, &host_nonce, negotiated);
    let session_id: [u8; 32] = random_bytes()?;

    let mut record = ConsentRecord {
        version: PROTOCOL_VERSION,
        session_id,
        viewer_key: *expected_viewer_key,
        host_key: host_key.public_key(),
        capabilities: negotiated,
        monitor_ids: Vec::new(),
        issued_at: now,
        expires_at: now.saturating_add(CONSENT_TTL_SECS),
        transcript_hash: transcript,
        signature: [0_u8; 64],
    };
    sign_consent(&mut record, host_key)?;
    send_session(stream, &SessionMessage::Consent(record)).await?;

    match recv_session(stream).await? {
        SessionMessage::Ready => {}
        SessionMessage::Error { .. } => {
            return Err(SessionError::Transport("viewer aborted handshake".into()));
        }
        _ => {
            return Err(SessionError::Protocol(ProtocolError::Malformed(
                "expected Ready",
            )));
        }
    }

    state.transition(SessionState::Active)?;
    Ok(HostSession {
        capabilities: negotiated,
        transcript,
        session_id,
        viewer_key: *expected_viewer_key,
    })
}

/// Run the viewer side of the handshake.
#[allow(clippy::too_many_arguments)]
pub async fn viewer_handshake<S>(
    stream: &mut S,
    viewer_requested: Capabilities,
    allowed: Capabilities,
    channel_binding: &[u8; 32],
    expected_host_key: &PublicKeyBytes,
    expected_viewer_key: &PublicKeyBytes,
    now: u64,
) -> Result<ViewerSession, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _state = SessionState::Idle
        .transition(SessionState::Connecting)?
        .transition(SessionState::Authenticating)?;

    let viewer_nonce: [u8; 32] = random_bytes()?;
    send_session(
        stream,
        &SessionMessage::Hello(Hello {
            version: PROTOCOL_VERSION,
            nonce: viewer_nonce,
            capabilities: viewer_requested,
            channel_binding: *channel_binding,
        }),
    )
    .await?;

    let ack = match recv_session(stream).await? {
        SessionMessage::HelloAck(ack) => ack,
        SessionMessage::Error { code, .. } => return Err(map_remote_error(code)),
        _ => {
            return Err(SessionError::Protocol(ProtocolError::Malformed(
                "expected HelloAck",
            )));
        }
    };
    if ack.version != PROTOCOL_VERSION {
        return Err(SessionError::Protocol(ProtocolError::UnsupportedVersion(
            ack.version,
        )));
    }
    if ack.channel_binding != *channel_binding {
        return Err(SessionError::Protocol(ProtocolError::Malformed(
            "channel binding mismatch",
        )));
    }
    if !ack.capabilities.contains(Capabilities::VIEW) {
        return Err(SessionError::ViewRequired);
    }
    if ack.capabilities.bits() & !allowed.bits() != 0 {
        return Err(SessionError::Unauthorized);
    }

    let transcript =
        compute_transcript(channel_binding, &viewer_nonce, &ack.nonce, ack.capabilities);

    let record = match recv_session(stream).await? {
        SessionMessage::Consent(record) => record,
        SessionMessage::Error { code, .. } => return Err(map_remote_error(code)),
        _ => {
            return Err(SessionError::Protocol(ProtocolError::Malformed(
                "expected ConsentRecord",
            )));
        }
    };

    verify_consent(
        &record,
        expected_host_key,
        expected_viewer_key,
        &transcript,
        allowed,
        now,
    )?;

    send_session(stream, &SessionMessage::Ready).await?;

    Ok(ViewerSession {
        capabilities: ack.capabilities,
        transcript,
        session_id: record.session_id,
    })
}

fn map_remote_error(code: ErrorCode) -> SessionError {
    match code {
        ErrorCode::ConsentDenied => SessionError::ConsentDenied,
        ErrorCode::Unauthorized | ErrorCode::Revoked => SessionError::Unauthorized,
        ErrorCode::Unsupported => SessionError::Protocol(ProtocolError::Malformed(
            "peer rejected a required capability",
        )),
        _ => SessionError::Transport(format!("peer error: {}", code.name())),
    }
}

impl From<StateError> for SessionError {
    fn from(error: StateError) -> Self {
        Self::InvalidTransition {
            from: error.from,
            to: error.to,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn keys() -> (DeviceKey, DeviceKey) {
        (
            DeviceKey::from_seed([1_u8; 32]),
            DeviceKey::from_seed([2_u8; 32]),
        )
    }

    #[tokio::test]
    async fn handshake_negotiates_view_only() {
        let (host, viewer) = keys();
        let (mut host_io, mut viewer_io) = duplex(64 * 1024);
        let channel_binding = [7_u8; 32];
        let now = 1_000_000;
        let host_key = host.public_key();
        let viewer_key = viewer.public_key();

        let host_task = tokio::spawn(async move {
            host_handshake(
                &mut host_io,
                &host,
                &viewer_key,
                Capabilities::VIEW | Capabilities::INPUT,
                Capabilities::VIEW | Capabilities::INPUT,
                &channel_binding,
                now,
                ConsentDecision::Approved,
            )
            .await
        });

        let viewer_session = viewer_handshake(
            &mut viewer_io,
            Capabilities::VIEW | Capabilities::INPUT,
            Capabilities::VIEW,
            &channel_binding,
            &host_key,
            &viewer_key,
            now,
        )
        .await
        .unwrap();
        assert_eq!(viewer_session.capabilities, Capabilities::VIEW);

        let host_session = host_task.await.unwrap().unwrap();
        assert_eq!(host_session.capabilities, Capabilities::VIEW);
        assert_eq!(host_session.transcript, viewer_session.transcript);
    }

    #[tokio::test]
    async fn consent_denial_is_reported() {
        let (host, viewer) = keys();
        let (mut host_io, mut viewer_io) = duplex(64 * 1024);
        let channel_binding = [7_u8; 32];
        let host_key = host.public_key();
        let viewer_key = viewer.public_key();

        let host_task = tokio::spawn(async move {
            host_handshake(
                &mut host_io,
                &host,
                &viewer_key,
                Capabilities::VIEW,
                Capabilities::VIEW,
                &channel_binding,
                1_000_000,
                ConsentDecision::Denied,
            )
            .await
        });

        let viewer_result = viewer_handshake(
            &mut viewer_io,
            Capabilities::VIEW,
            Capabilities::VIEW,
            &channel_binding,
            &host_key,
            &viewer_key,
            1_000_000,
        )
        .await;
        assert_eq!(viewer_result, Err(SessionError::ConsentDenied));
        assert_eq!(host_task.await.unwrap(), Err(SessionError::ConsentDenied));
    }

    #[tokio::test]
    async fn wrong_channel_binding_is_rejected() {
        let (host, viewer) = keys();
        let (mut host_io, mut viewer_io) = duplex(64 * 1024);
        let host_key = host.public_key();
        let viewer_key = viewer.public_key();

        let _host_task = tokio::spawn(async move {
            host_handshake(
                &mut host_io,
                &host,
                &viewer_key,
                Capabilities::VIEW,
                Capabilities::VIEW,
                &[1_u8; 32],
                1_000_000,
                ConsentDecision::Approved,
            )
            .await
        });

        let viewer_result = viewer_handshake(
            &mut viewer_io,
            Capabilities::VIEW,
            Capabilities::VIEW,
            &[2_u8; 32],
            &host_key,
            &viewer_key,
            1_000_000,
        )
        .await;
        // The host aborts on the mismatched binding, so the viewer observes
        // either the close or a malformed-message error.
        assert!(matches!(
            viewer_result,
            Err(SessionError::Transport(_))
                | Err(SessionError::Protocol(ProtocolError::Malformed(_)))
        ));
    }
}
