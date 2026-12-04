//! Input interface. Phase 1 policy never enables it.

use thiserror::Error;

/// A normalized input event. Platform backends translate this into XTEST or
/// libei/EIS only after the session layer has authorized `input`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEvent {
    Key { down: bool, keysym: u32 },
    Pointer { mask: u8, x: u16, y: u16 },
}

/// Input failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum InputError {
    #[error("input capability is not granted")]
    Denied,
    #[error("input backend is not implemented in this milestone")]
    Unsupported,
    #[error("input backend is unavailable")]
    Unavailable,
}

/// A sink for authorized input events.
pub trait InputSink {
    fn apply(&mut self, event: InputEvent) -> Result<(), InputError>;
}

/// A sink that always denies input. This is the Phase 1 default and the
/// fallback when a capability check fails.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeniedInput;

impl InputSink for DeniedInput {
    fn apply(&mut self, _event: InputEvent) -> Result<(), InputError> {
        Err(InputError::Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denied_input_never_applies() {
        let mut sink = DeniedInput;
        assert_eq!(
            sink.apply(InputEvent::Key {
                down: true,
                keysym: 0x61
            }),
            Err(InputError::Denied)
        );
    }
}
