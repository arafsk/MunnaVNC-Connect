# ADR 0008: Dependency, license, and supply-chain policy

- Status: Accepted
- Date: 2026-12-04
- Deciders: MunnaVNC maintainers
- Related: ADR 0002, ADR 0009

## Context

MunnaVNC is distributed under Apache-2.0. `docs/REQUIREMENTS.md` requires a
dependency license inventory and a documented protocol and threat model.
Remote-access software is a high-value target, and the build pipeline is part
of the attack surface. A single GPL/AGPL dependency linked into the product
would force relicensing or removal late, and a compromised crate or CI action
would be a fleet-wide compromise.

This ADR records the policy and the automated gates. It is based on upstream
license files and crate metadata checked on 2026-12-04. License facts must be
re-checked before adoption and at every release.

## Decision

### Allowed licenses

Allowed for distributed binaries, subject to `cargo deny`:

- MIT
- Apache-2.0
- BSD-2-Clause and BSD-3-Clause
- ISC
- Zlib
- Unicode-3.0
- CDLA-Permissive-2.0 (data only, e.g. root certificates)
- MPL-2.0 only for isolated, replaceable components (for example a future
  web client) after legal review; modifications to MPL files must be
  published.
- LGPL-2.1-or-later or LGPL-3.0 only for dynamically linked system libraries
  (for example GTK if a native shell is adopted), with relink compliance and
  legal review. The default UI does not require LGPL code.

Denied for distributed binaries:

- GPL-2.0, GPL-3.0, AGPL-3.0, SSPL, BUSL, Commons Clause, and any
  non-commercial or field-of-use restricted license.
- Unknown or missing licenses.
- Any dependency fetched from an unknown registry or an unpinned git source.

### Reference-only projects

The following are useful as behavioral references. No source code, assets,
branding, or private protocol definitions may be copied:

| Project | License | Use |
|---|---|---|
| TigerVNC | GPL-2.0 | Behavior/reference only |
| libvncserver | GPL-2.0 | Reference only |
| GNOME Remote Desktop | GPL-2.0 | Behavior/reference only |
| RustDesk | AGPL-3.0 | Reference only |
| Sunshine / Moonlight | GPL-3.0 | Reference only (encoder tuning) |
| noVNC | MPL-2.0 | Possible future isolated web client, with review |
| FreeRDP | Apache-2.0 | Possible future RDP adapter; server side immature |
| Apache Guacamole | Apache-2.0 | Possible future browser gateway, not the host protocol |

### Approved dependency set for Phase 1

Versions are minimums and must be pinned in `Cargo.lock`:

| Concern | Crate | License |
|---|---|---|
| Async runtime | `tokio` | MIT |
| TLS | `rustls`, `tokio-rustls` | Apache-2.0/ISC/MIT; MIT/Apache-2.0 |
| Certificates | `rcgen`, `x509-cert` | MIT/Apache-2.0; Apache-2.0/MIT |
| D-Bus | `zbus` | MIT |
| Portals | `ashpd` (features `screencast`, `remote_desktop`, `pipewire`) | MIT |
| PipeWire | `pipewire` | MIT |
| X11 | `x11rb` (features `shm`, `damage`, `composite`, `randr`, `xfixes`, `xtest`) | MIT/Apache-2.0 |
| Wayland | `wayland-client`, `wayland-protocols`, `smithay-client-toolkit` | MIT |
| Input emulation (later) | `reis` | MIT |
| Serialization | `serde`, `bincode` or `postcard` | MIT/Apache-2.0; MIT/Apache-2.0 |
| Errors/logging | `thiserror`, `anyhow`, `tracing` | MIT/Apache-2.0; MIT/Apache-2.0; MIT |
| Secrets | `secrecy`, `zeroize`, `argon2` | Apache-2.0/MIT; Apache-2.0/MIT; MIT/Apache-2.0 |
| Hashing/KDF | `sha2`, `hkdf`, `chacha20poly1305` | MIT/Apache-2.0; MIT/Apache-2.0; Apache-2.0/MIT |
| UI | `egui`, `eframe`, `pixels`, `tray-icon` | MIT/Apache-2.0; MIT/Apache-2.0; MIT; MIT/Apache-2.0 |
| Compression | `flate2` (prefer `zlib-rs` backend) | MIT/Apache-2.0 |
| Platform syscalls | `libc` (confined to platform crates) | MIT/Apache-2.0 |

Notes:

- `ed25519-dalek` is BSD-3-Clause and allowed. Verify its version and API
  before use.
- `webpki-roots` is CDLA-Permissive-2.0; it is data, not code, and is allowed
  for the system trust store only.
- `pipewire`, `reis`, and any 0.x crate are pinned exactly and reviewed per
  upgrade.
- Do not add a dependency without checking maintenance status, license,
  advisory history, `build.rs`, and transitive `unsafe`.

### Media and patent policy

- The long-term native media path should use royalty-free codecs (VP9/AV1).
- H.264 is optional and requires a separate legal review before any binary
  ships with it. Do not bundle a GPL FFmpeg build.
- Hardware encoder use (VA-API, NVENC) has its own terms and is reviewed
  before packaging.

### Supply-chain gates

Required in CI:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check advisories bans licenses sources
cargo audit --deny warnings
cargo tree -d
cargo build --locked
```

Required repository practices:

- `Cargo.lock` committed; `--locked` in CI and release builds.
- `rust-toolchain.toml` pins the toolchain, including `rustfmt`, `clippy`, and
  `llvm-tools`.
- `deny.toml` allowlist as above; exceptions have an owner and an expiry date.
- CycloneDX SBOM generated per release; license inventory updated.
- GitHub Actions pinned by commit SHA, not a floating tag.
- New dependencies and any `build.rs` require a second reviewer.
- `unsafe` is confined to platform crates; `cargo-geiger` or an equivalent
  report is reviewed per release.
- `cargo vet` (or documented manual audit records) for cryptography, parser,
  and FFI dependencies.
- Release artifacts are reproducible and signed (ADR 0009).

### Exceptions

An exception must be recorded in `docs/DEPENDENCY_EXCEPTIONS.md` with the
package, version, reason, owner, compensating control, and expiry. Expired
exceptions fail CI.

## Alternatives considered

### Allow all OSI licenses

Simple, but GPL/AGPL linking would force the whole product to change license.
Rejected.

### Permissive-only

Safest, but excludes MPL-2.0 noVNC and LGPL system libraries such as GTK.
Rejected as an absolute rule; these are handled as isolated exceptions.

### Manual review only

Does not scale and is easy to skip under deadline. Rejected; automated gates
are mandatory.

## Trade-offs

- Some mature components (TigerVNC, Sunshine) cannot be used. The project
  must implement its own host and viewer.
- LGPL dynamic linking adds packaging and relink obligations if GTK is used.
- Pinning exact 0.x versions increases upgrade work.
- SBOM and reproducibility add release effort.

## Consequences

- The dependency tree is auditable and license-compatible from the first
  commit.
- GPL projects remain behavioral references only.
- A future web client can use noVNC only as an isolated MPL-2.0 component,
  with legal review.
- CI fails on new advisories, unknown licenses, wildcard versions, and
  unpinned sources.
