//! Phase 1 host policy.

use munnavnc_protocol::Capabilities;

/// Host-side policy inputs for capability negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostPolicy {
    pub supported: Capabilities,
    pub grant: Capabilities,
    pub attended_only: bool,
}

impl HostPolicy {
    /// Phase 1: attended, view-only, no clipboard, files, audio, or input.
    pub const fn phase1_attended() -> Self {
        Self {
            supported: Capabilities::VIEW,
            grant: Capabilities::VIEW,
            attended_only: true,
        }
    }
}

impl Default for HostPolicy {
    fn default() -> Self {
        Self::phase1_attended()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase1_policy_is_view_only_and_attended() {
        let policy = HostPolicy::phase1_attended();
        assert_eq!(policy.supported, Capabilities::VIEW);
        assert_eq!(policy.grant, Capabilities::VIEW);
        assert!(policy.attended_only);
    }
}
