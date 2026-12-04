# ADR 0002: Rust workspace and component layout

- Status: Accepted
- Date: 2026-12-04
- Deciders: MunnaVNC maintainers
- Related: ADR 0001, ADR 0004, ADR 0008, ADR 0009

## Context

MunnaVNC needs a Linux-first host, viewer, shared session protocol, and
self-hostable relay. The first implementation must be memory-safe, auditable,
and distributable under the repository's Apache-2.0 license. Platform capture
and input code is necessarily FFI-heavy; the protocol, identity, authorization,
and session state machines should not be.

The project currently has no code. This ADR fixes the primary language and
workspace shape so later ADRs and issues have a stable target.

## Decision

Use Rust (2024 edition) with a pinned toolchain (`rust-toolchain.toml`) as the
primary language for host, viewer, relay, and shared libraries. Use one Cargo
workspace with the following boundaries:

```
crates/
  munnavnc-protocol/      RFB 3.8 message profile, codecs, limits; no I/O,
                          no unsafe, no legacy RFB security negotiation
  munnavnc-session/       Session state machine, capability negotiation,
                          channel binding, consent transcript; no I/O
  munnavnc-identity/      Device keys, certificates, pairing, grants,
                          rotation/revocation; no unsafe
  munnavnc-host-core/     Host orchestration, authorization, audit, capture/
                          input traits; no unsafe
  munnavnc-platform-linux/ X11 and Wayland backends; audited unsafe FFI
  munnavnc-viewer-core/   RFB client, decode/render model, input mapping
  munnavnc-viewer-ui/     Desktop UI and framebuffer presentation
  munnavnc-relay/         Opaque relay and coordination logic
  munnavnc-testkit/       Mocks, test PKI, synthetic capture/input, portal mock
apps/
  hostd/                  Per-user host daemon (no root, no setuid)
  host-ui/                Consent, tray, indicator, kill switch
  viewer/                 Viewer application
  relayd/                 Self-hosted relay/coordination binary
```

Rules:

- `munnavnc-protocol`, `munnavnc-session`, `munnavnc-identity`, and
  `munnavnc-host-core` use `#![forbid(unsafe_code)]`.
- `munnavnc-platform-linux`, `munnavnc-viewer-ui`, and the app crates may use
  `unsafe` only behind small, documented modules. Every unsafe block needs a
  safety comment and a testable boundary. `cargo-geiger` or an equivalent
  audit is run in CI.
- `munnavnc-relay` must not depend on `munnavnc-protocol`, `munnavnc-host-core`,
  or any codec/capture crate. This is a structural guarantee that the relay
  cannot decode session content.
- The host runs as the logged-in user inside the user session. No setuid or
  system-wide capture service is introduced in Phase 1.
- Async runtime: `tokio`. TLS: `rustls`. D-Bus/portals: `zbus` + `ashpd`.
  X11: `x11rb`. Wayland: `wayland-client`/`smithay-client-toolkit` only where
  a window handle is needed. PipeWire: `pipewire`. Input emulation: portal
  `Notify*` first, `reis`/libei later. UI: `egui`/`eframe` plus `pixels`/
  `winit` for the framebuffer, behind a renderer trait.
- All dependencies must satisfy ADR 0008 (Apache-2.0-compatible licenses).

## Alternatives considered

### C++ with Qt and existing VNC/RDP libraries

Mature ecosystem and existing capture/input code, but the strongest existing
VNC implementations are GPL-2.0 (TigerVNC) or otherwise copyleft, which is
incompatible with linking into an Apache-2.0 product. Qt adds LGPL obligations
and a large C/C++ dependency surface, and memory-safety bugs in a remotely
reachable protocol stack are a high-severity risk. Rejected.

### Go for the relay and a native host agent

Go is excellent for the relay, but Linux capture/input needs cgo or external
helpers, the desktop UI ecosystem is weak, and two languages increase review
and supply-chain cost. Rejected for the MVP; the relay could be revisited if
Rust proves unsuitable.

### TypeScript/Electron for the viewer

Useful later for a browser viewer, but not appropriate for the host or for a
low-latency native viewer. Electron adds a large runtime and attack surface.
Rejected for the MVP.

## Trade-offs

- Rust has slower iteration and longer compile times than Go, and the desktop
  UI ecosystem is less mature than Qt/GTK. This is accepted for memory safety
  and a single language across host, viewer, and relay.
- `egui` is not a native toolkit; accessibility and desktop integration are
  weaker than GTK. The viewer framebuffer renderer and host UI are behind
  traits so GTK can be adopted later without changing the protocol or core.
- FFI to X11, Wayland, PipeWire, and D-Bus remains. The unsafe surface is
  isolated, documented, and tested, but cannot be eliminated.

## Consequences

- One workspace, one lockfile, one toolchain, one license policy.
- Protocol and identity crates can be fuzzed and property-tested without a
  display server.
- The relay can be audited as an oblivious forwarder by dependency shape.
- Platform backends can be replaced without changing the session protocol.
- A future Windows/macOS backend implements the same capture/input traits.
