# ADR 0009: Updates and release integrity

- Status: Accepted
- Date: 2026-12-04
- Deciders: MunnaVNC maintainers
- Related: ADR 0008

## Context

A remote-access tool that can update itself is a fleet-wide remote-code-
execution capability. An unsigned update channel, or one that trusts the same
CA as the relay, turns any relay or hosting compromise into code execution on
every host. The current requirements mention reproducible builds but do not
define an update mechanism, signing, or rollback protection.

Phase 1 is a LAN MVP and may ship without an updater. That is acceptable only
if it is stated explicitly and packaging does not silently enable unattended
access.

## Decision

### Phase 1

- No auto-update mechanism is shipped in Phase 1.
- Release notes and `security/SECURITY_LIMITATIONS.md` state that users must
  update manually.
- Packages must not auto-start unattended access on first install.
- Release artifacts are built reproducibly where practical and published with
  a SHA-256 checksum and a detached signature.

### Future update channel (required before any auto-update)

- Update metadata is signed with an offline release key using minisign or
  sigstore. The public key is shipped in the repository and in the binary.
- The client verifies **both** TLS and the detached signature. TLS alone is
  never sufficient.
- Metadata contains: version, channel, minimum compatible version, artifact
  URL, artifact SHA-256, signature, issue time, and expiry.
- Rollback/freeze protection: the client stores the highest seen version and
  rejects older or expired metadata unless a signed revocation/rollback
  statement explicitly allows it.
- The update channel is independent of the session/relay trust path. It must
  not accept updates over an authenticated session from a peer.
- An unprivileged user process must not update a root/system component. Any
  privileged update requires the OS package manager or an explicit
  administrative action.
- Delta updates, if added, are verified against the signed full-artifact hash
  after reconstruction.

### Release integrity

- CI builds from a clean checkout with `--locked` and a pinned toolchain.
- Two independent builds are compared; the published hash must match.
- The SBOM and license inventory from ADR 0008 are attached to the release.
- Signing keys are offline or hardware-backed; the release process documents
  key custody and rotation.
- Compromised-key response: publish a signed revocation, rotate the key,
  and require a manual update for affected versions.

## Alternatives considered

### Trust the relay or coordination service for updates

Convenient, but makes the relay a code-execution path and collapses the
trust boundary from ADR 0007. Rejected.

### No signatures, HTTPS only

HTTPS protects transit, not a compromised host, mirror, or CA. Rejected.

### Auto-update from a mutable “latest” URL

No rollback protection and no pinning. Rejected.

## Trade-offs

- Manual updates in Phase 1 are less convenient and slower to patch.
- Reproducible builds and dual builds add release engineering work.
- Offline signing adds friction but protects the release key.

## Consequences

- Phase 1 makes no auto-update claim.
- A future updater has a defined, testable security contract.
- Packaging must be explicit about whether it enables the host at login.
- Release signing and SBOM become part of the release checklist.
