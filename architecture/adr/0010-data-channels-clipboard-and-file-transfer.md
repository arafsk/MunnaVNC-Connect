# ADR 0010: Data channels — clipboard and file transfer

- Status: Accepted
- Date: 2026-12-04
- Deciders: MunnaVNC maintainers
- Related: ADR 0005, ADR 0006

## Context

Clipboard synchronization and file transfer are Phase 2 features, but they
are the highest-value data-exfiltration and malware-ingress channels in a
remote-support product. They must not slip into the MVP by convenience, and
their permission model has to be designed before the first line of code.

The Phase 1 protocol reserves `ClientCutText` and `ServerCutText` but disables
them. This ADR defines the constraints that any Phase 2 implementation must
meet.

## Decision

### Clipboard

- Off by default. Enabling requires a per-session, direction-specific consent
  (`clipboard_read`, `clipboard_write`). A session cannot gain clipboard
  access by protocol message after consent.
- Phase 2 supports `text/plain;charset=utf-8` only, maximum 256 KiB. HTML,
  RTF, images, URI lists, and `x-special/gnome-copied-files` are rejected.
- Clipboard is never synchronized while the host is locked, logged out, or at
  the greeter. Lock ends the clipboard channel.
- The viewer shows a persistent indicator while clipboard sync is active.
- A “clear remote clipboard” action is available on both sides.
- Content is never logged. Audit records contain direction, MIME type, size,
  and result only.
- On X11, clipboard access is best-effort and subject to the same
  untrusted-session warning as capture (ADR 0003). On Wayland, use the
  portal clipboard interface where available; do not use `wlr-data-control`
  as a silent fallback.

### File transfer

- Off by default. Each transfer requires explicit consent showing direction,
  filename, size, and SHA-256. There is no wildcard, recursive, or
  auto-accepted transfer.
- Phase 2 supports single regular files only. No archive extraction, no
  directory trees, no device files, no FIFOs, and no symlinks.
- Path handling:
  - reject absolute paths, `..` after NFKC and separator normalization, NUL,
    control characters, and leading `-`;
  - cap the name at 255 bytes;
  - open the destination directory with `openat`/`openat2` and use
    `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` where available;
  - create files with `O_EXCL | O_NOFOLLOW`, mode `0600` (or `0644 & ~umask`
    for explicitly shared files), never setuid/setgid/sticky/exec;
  - write to a temporary name and `renameat2` into place after verification;
  - verify each path component with `fstatat(..., AT_SYMLINK_NOFOLLOW)`.
- Quotas: maximum files per session, maximum single-file size, maximum total
  bytes, and a free-space reserve. Abort on `ENOSPC` and remove partial files.
- Received files are never auto-opened. The UI offers “reveal in file
  manager” only.
- Resume tokens, if added, are single-use and bound to the session transcript
  and file hash.
- File content is never logged. Audit records contain name (sanitised), size,
  hash, direction, and result.

### Failure behavior

- Any path validation failure, quota breach, hash mismatch, or permission
  error aborts the transfer with a typed error.
- No partial file is left in the destination.
- The session remains usable after a failed transfer unless the failure
  indicates a protocol violation.

## Alternatives considered

### Clipboard on by default

A one-click password/2FA exfiltration channel and a classic support-scam
primitive. Rejected.

### Full MIME clipboard synchronization

Large attack surface and easy to abuse for data exfiltration. Rejected for
Phase 2; revisit with a richer consent model.

### Recursive folder transfer

Hard to make safe (symlinks, quotas, partial failure). Rejected.

### Archive extraction

Zip-slip, zip bombs, and symlink entries. Rejected; no extraction in the
product.

## Trade-offs

- Text-only clipboard is less convenient than commercial tools.
- Single-file transfers are slower for many files.
- Strict path handling can reject legitimate but unusual filenames.

## Consequences

- Clipboard and file transfer remain Phase 2; Phase 1 ships neither.
- The consent UI must be able to show per-direction capability grants.
- Tests must cover traversal, symlink/TOCTOU, quotas, MIME allowlists,
  lock-state behavior, and log redaction before either feature is exposed.
