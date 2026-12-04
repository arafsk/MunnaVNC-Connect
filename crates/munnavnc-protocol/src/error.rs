use thiserror::Error;

/// A typed protocol failure. No variant carries peer-controlled text that is
/// rendered without sanitisation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("unexpected end of input")]
    UnexpectedEof,

    #[error("invalid protocol magic")]
    InvalidMagic,

    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),

    #[error("message too large: declared {declared} bytes, limit {limit}")]
    MessageTooLarge { declared: u64, limit: usize },

    #[error("unknown message kind {0}")]
    UnknownMessageKind(u8),

    #[error("unsupported encoding {0}")]
    UnsupportedEncoding(i32),

    #[error("malformed message: {0}")]
    Malformed(&'static str),

    #[error("limit exceeded: {0}")]
    LimitExceeded(&'static str),

    #[error("unknown critical capability {0:#010x}")]
    UnknownCriticalCapability(u32),

    #[error("invalid UTF-8")]
    InvalidUtf8,

    #[error("signature verification failed")]
    Signature,

    #[error("I/O error: {0}")]
    Io(String),
}
