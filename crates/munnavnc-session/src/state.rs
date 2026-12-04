//! Explicit session state machine.
//!
//! The host is the only side allowed to move a session into `Active`, and
//! `AwaitingConsent` can only be left by a local consent decision. The state
//! machine does not itself display consent; it refuses impossible orderings.

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    Connecting,
    Authenticating,
    AwaitingConsent,
    Active,
    Closing,
    Closed,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid state transition from {from:?} to {to:?}")]
pub struct StateError {
    pub from: SessionState,
    pub to: SessionState,
}

impl SessionState {
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Closed)
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        if matches!(next, Self::Closing) && !matches!(self, Self::Closed | Self::Closing) {
            return true;
        }
        matches!(
            (self, next),
            (Self::Idle, Self::Connecting)
                | (Self::Connecting, Self::Authenticating)
                | (Self::Authenticating, Self::AwaitingConsent)
                | (Self::Authenticating, Self::Active)
                | (Self::AwaitingConsent, Self::Active)
                | (Self::Closing, Self::Closed)
        )
    }

    pub fn transition(self, next: Self) -> Result<Self, StateError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(StateError {
                from: self,
                to: next,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attended_happy_path() {
        let mut state = SessionState::Idle;
        for next in [
            SessionState::Connecting,
            SessionState::Authenticating,
            SessionState::AwaitingConsent,
            SessionState::Active,
            SessionState::Closing,
            SessionState::Closed,
        ] {
            state = state.transition(next).unwrap();
        }
        assert!(state.is_terminal());
    }

    #[test]
    fn cannot_skip_authentication() {
        assert!(SessionState::Idle.transition(SessionState::Active).is_err());
        assert!(
            SessionState::Connecting
                .transition(SessionState::AwaitingConsent)
                .is_err()
        );
    }

    #[test]
    fn cannot_reopen_closed_session() {
        assert!(
            SessionState::Closed
                .transition(SessionState::Active)
                .is_err()
        );
        assert!(
            SessionState::Closed
                .transition(SessionState::Closing)
                .is_err()
        );
    }

    #[test]
    fn any_live_state_can_close() {
        for state in [
            SessionState::Idle,
            SessionState::Connecting,
            SessionState::Authenticating,
            SessionState::AwaitingConsent,
            SessionState::Active,
        ] {
            assert!(state.transition(SessionState::Closing).is_ok());
        }
    }

    #[test]
    fn unattended_path_skips_consent_only_from_authenticating() {
        assert!(
            SessionState::Authenticating
                .transition(SessionState::Active)
                .is_ok()
        );
        assert!(
            SessionState::Connecting
                .transition(SessionState::Active)
                .is_err()
        );
    }
}
