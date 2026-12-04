# Architecture Decision Records

All ADRs are `Proposed` until the maintainers approve them. Approval is
recorded by changing the status to `Accepted` in the ADR and in this index.
A `Proposed` ADR is not an implementation authorization.

| ADR | Title | Status | Blocks |
|---|---|---|---|
| [0001](0001-linux-first-development.md) | Linux-first development | Accepted | Phase 1 platform work |
| [0002](0002-rust-workspace-and-components.md) | Rust workspace and component layout | Accepted | All code |
| [0003](0003-linux-capture-and-input.md) | Linux capture and input backends | Accepted | Phase 1 capture/input |
| [0004](0004-session-security-and-transport.md) | Session security, transport, E2EE | Accepted | Phase 1 networking |
| [0005](0005-wire-protocol-rfb-profile.md) | Wire protocol — RFB 3.8 profile | Accepted | Phase 1 protocol |
| [0006](0006-identity-enrollment-consent-authorization.md) | Identity, enrollment, consent, authorization | Accepted | Phase 1 auth/consent |
| [0007](0007-relay-and-coordination-trust-boundary.md) | Relay and coordination trust boundary | Accepted | Phase 3 |
| [0008](0008-dependency-license-and-supply-chain.md) | Dependency, license, supply chain | Accepted | Every dependency |
| [0009](0009-updates-and-release-integrity.md) | Updates and release integrity | Accepted | Packaging/release |
| [0010](0010-data-channels-clipboard-and-file-transfer.md) | Clipboard and file transfer | Accepted | Phase 2 |

## Approval order

1. 0002 (workspace), 0003 (capture/input), 0004 (session security),
   0005 (protocol), 0006 (identity/consent), 0008 (dependencies).
2. 0007 before any relay work.
3. 0009 before any packaging or auto-update work.
4. 0010 before clipboard or file-transfer work.

## Review requirements

- Architecture review for every ADR.
- Security review for 0003, 0004, 0005, 0006, 0007, 0009, and 0010.
- License review for 0008.
- Test review for 0004, 0005, 0006, and 0010.
