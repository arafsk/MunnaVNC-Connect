//! Capability negotiation.
//!
//! Phase 1 is view-only. Even if a host build or an enrollment grant offers
//! more, the Phase 1 policy mask removes every capability except `view`.
//! A viewer cannot enable `input` by sending a message.

use munnavnc_protocol::Capabilities;

use crate::SessionError;

/// Capabilities the Phase 1 host policy can grant.
pub const PHASE1_ALLOWED_CAPABILITIES: Capabilities = Capabilities::VIEW;

/// Intersect viewer request, host support, and local grant, then apply the
/// Phase 1 view-only policy.
pub fn negotiate_phase1(
    viewer: Capabilities,
    host: Capabilities,
    grant: Capabilities,
) -> Result<Capabilities, SessionError> {
    if viewer.has_critical_flag()
        && let Some(unknown) = viewer.unknown_critical(host)
    {
        return Err(SessionError::UnknownCriticalCapability(unknown));
    }

    let negotiated =
        Capabilities::from_bits((viewer & host & grant & PHASE1_ALLOWED_CAPABILITIES).bits());

    if !negotiated.contains(Capabilities::VIEW) {
        return Err(SessionError::ViewRequired);
    }

    // The Phase 1 mask already guarantees this, but keep the invariant local
    // and testable if the mask changes in a later phase.
    if negotiated.intersects(Capabilities::INPUT) {
        return Err(SessionError::Unauthorized);
    }

    Ok(negotiated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_only_is_negotiated() {
        let result = negotiate_phase1(
            Capabilities::VIEW | Capabilities::INPUT,
            Capabilities::VIEW | Capabilities::INPUT,
            Capabilities::VIEW | Capabilities::INPUT,
        )
        .unwrap();
        assert_eq!(result, Capabilities::VIEW);
    }

    #[test]
    fn view_is_required() {
        assert_eq!(
            negotiate_phase1(
                Capabilities::INPUT,
                Capabilities::VIEW | Capabilities::INPUT,
                Capabilities::VIEW | Capabilities::INPUT,
            ),
            Err(SessionError::ViewRequired)
        );
    }

    #[test]
    fn grant_intersection_is_enforced() {
        let result = negotiate_phase1(Capabilities::VIEW, Capabilities::VIEW, Capabilities::NONE);
        assert_eq!(result, Err(SessionError::ViewRequired));
    }

    #[test]
    fn reserved_capabilities_are_denied() {
        for reserved in [
            Capabilities::CLIPBOARD_READ,
            Capabilities::CLIPBOARD_WRITE,
            Capabilities::FILE_SEND,
            Capabilities::FILE_RECEIVE,
            Capabilities::MULTI_MONITOR,
            Capabilities::AUDIO,
            Capabilities::INPUT,
        ] {
            let result = negotiate_phase1(
                Capabilities::VIEW | reserved,
                Capabilities::VIEW | reserved,
                Capabilities::VIEW | reserved,
            )
            .unwrap();
            assert_eq!(result, Capabilities::VIEW);
        }
    }

    #[test]
    fn unknown_critical_capability_aborts() {
        let unknown = Capabilities::from_bits(Capabilities::CRITICAL_FLAG | (1 << 20));
        assert_eq!(
            negotiate_phase1(unknown, Capabilities::VIEW, Capabilities::VIEW),
            Err(SessionError::UnknownCriticalCapability(1 << 20))
        );
    }

    #[test]
    fn unknown_non_critical_capability_is_ignored() {
        let unknown = Capabilities::from_bits(1 << 20);
        let result = negotiate_phase1(
            Capabilities::VIEW | unknown,
            Capabilities::VIEW,
            Capabilities::VIEW,
        )
        .unwrap();
        assert_eq!(result, Capabilities::VIEW);
    }
}
