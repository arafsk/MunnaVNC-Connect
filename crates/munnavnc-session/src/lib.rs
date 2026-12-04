#![forbid(unsafe_code)]
//! Session state machine, capability negotiation, consent verification, and
//! the bounded post-TLS transport.

pub mod capability;
pub mod consent;
pub mod state;
pub mod transport;

pub use capability::negotiate_phase1;
pub use consent::{MAX_CLOCK_SKEW_SECS, sign_consent, verify_consent};
pub use state::{SessionState, StateError};

use thiserror::Error;

/// Session-layer failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SessionError {
    #[error("invalid state transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: SessionState,
        to: SessionState,
    },

    #[error("protocol error: {0}")]
    Protocol(#[from] munnavnc_protocol::ProtocolError),

    #[error("viewer did not request the required view capability")]
    ViewRequired,

    #[error("unknown critical capability {0:#010x}")]
    UnknownCriticalCapability(u32),

    #[error("peer key is not enrolled")]
    Unauthorized,

    #[error("consent was denied or expired")]
    ConsentDenied,

    #[error("consent transcript does not match the session")]
    TranscriptMismatch,

    #[error("signature verification failed")]
    Signature,

    #[error("transport error: {0}")]
    Transport(String),
}
