# ADR 0003: Linux capture and input backends

- Status: Accepted
- Date: 2026-12-04
- Deciders: MunnaVNC maintainers
- Related: ADR 0001, ADR 0004, ADR 0006

## Context

MunnaVNC must capture a Linux desktop and inject input without root and
without bypassing the desktop's own consent mechanisms. Linux has two
materially different display stacks:

- X11, where any client with display access can read the root window and
  synthesize input. There is no per-application or per-window security boundary
  inside an X11 session.
- Wayland, where capture and input are mediated by the compositor through
  `xdg-desktop-portal`. A portal dialog is the user-facing consent surface, and
  the portal returns restricted PipeWire and EIS handles.

The choice affects security claims, supported desktops, and test strategy. It
must be recorded before implementation.

## Decision

### Wayland: portal-mediated only

- Capture: `org.freedesktop.portal.ScreenCast` (version 4+ required; version 6
  preferred) with `PipeWire`. The host connects only to the restricted
  PipeWire remote returned by `OpenPipeWireRemote()`. It must not connect to
  the user's full PipeWire daemon to find other nodes.
- Input: `org.freedesktop.portal.RemoteDesktop` (version 2+). For the first
  milestone, use the portal `Notify*` methods because they avoid an extra
  keymap implementation and are sufficient for a LAN MVP. Add
  `ConnectToEIS()` + `libei`/`reis` behind the same input trait in a later
  milestone.
- Persistence: `restore_token`/`persist_mode` are used only for explicitly
  enrolled unattended access. Tokens are single-use, stored as secrets, rotated
  on every session, and deleted on revocation. Attended sessions use
  `persist_mode = 0` unless the user explicitly opts in.
- `parent_window` must identify the host's real window so the compositor can
  make the dialog modal and attributable. Never pass an empty or forged
  identifier.
- Forbidden, including as fallbacks: `zwlr_screencopy_manager_v1`,
  `wlr-export-dmabuf`, `virtual-keyboard-unstable-v1`,
  `wlr-virtual-pointer-unstable-v1`, `uinput` injection, direct DRM/KMS
  capture, and XWayland capture used to bypass the portal. These bypass the
  compositor's user-facing grant and are reviewer-rejectable.

### X11: best-effort compatibility mode

- Capture: `XShm` + `XGetImage`/`XComposite` with `XDamage` for change
  detection and `RandR` for monitor geometry. Prefer shared-memory images to
  avoid copying the full framebuffer through the X socket.
- Input: `XTEST` via `x11rb`.
- X11 is explicitly an **untrusted local session**. The host must:
  - report `untrusted_local_session = true` in the UI and audit log;
  - refuse unattended access on X11 entirely;
  - warn that any same-session process can read the screen, synthesize input,
    or spoof a consent window;
  - never claim that X11 attended consent is a security boundary.
- X11 is supported for lab/demo/CI and for users who accept the limitation. It
  is not the primary security target.

### Support matrix for Phase 1

| Environment | Capture | Input | Status |
|---|---|---|---|
| GNOME 46+ on Wayland | ScreenCast portal | RemoteDesktop portal | Supported |
| KDE Plasma 6 on Wayland | ScreenCast portal | RemoteDesktop portal | Supported |
| wlroots/Sway | ScreenCast portal (`xdg-desktop-portal-wlr`) | Not available through the portal (view-only) | View-only |
| Other Wayland compositors | Portal-dependent | Portal-dependent | Unverified; fail closed |
| X11 (any desktop) | XShm/XComposite | XTEST | Best-effort; no unattended |

`xdg-desktop-portal-wlr` implements `Screenshot` and `ScreenCast` only; it does
not implement `RemoteDesktop`. A wlroots compositor may expose private
virtual-input protocols, but using them would bypass the portal and is
forbidden by this ADR. View-only is the correct Phase 1 behavior there.

### No privileged capture

Do not use DRM/KMS master, `/dev/uinput`, setuid helpers, or a system-wide root
service. The host runs in the user's session with the user's existing display
and portal permissions. This keeps the threat model honest and avoids turning
a user-level remote-access tool into a root attack surface.

### Multi-monitor

MVP requests a single source (`multiple = false`) and captures it as one
framebuffer. Multi-stream composition, monitor selection, per-monitor consent,
and `ExtendedDesktopSize` semantics are Phase 2. Because input injection is
seat/session-wide while capture is scoped to the selected source, the consent
UI must disclose that input is not restricted to the shared monitor, or the
session must remain view-only.

## Alternatives considered

### Direct DRM/KMS capture

Fast and compositor-independent, but requires privileged access and bypasses
the compositor's consent. Rejected.

### `wlr-screencopy` / compositor-private protocols

Simple on wlroots, but non-standard, compositor-specific, and bypasses the
portal. Rejected as a supported path; view-only is the fallback.

### Reuse GNOME Remote Desktop or TigerVNC `w0vncserver`

Both are GPL-2.0 and cannot be linked into an Apache-2.0 product. They are
useful as behavioral references only; no code is copied. Rejected.

### X11-only MVP

Simpler, but cannot meet the project's consent and least-privilege
requirements for a shipped product. Rejected as the primary path; retained as
a compatibility/test path.

## Trade-offs

- Wayland portal versions and compositor behavior vary. The host must probe
  capabilities, fail closed, and show a clear error rather than silently
  falling back to a private protocol.
- PipeWire frames may be DMA-BUF or packed RGB; conversion to the RFB pixel
  format costs CPU. The MVP accepts this; hardware encode or zero-copy paths
  are future work.
- X11 works almost everywhere but cannot provide a security boundary. The
  limitation is documented and enforced rather than hidden.
- Portal `Notify*` input is simpler than EIS but has higher per-event overhead.
  EIS is the recommended long-term path and is isolated behind the input trait.

## Consequences

- Wayland is the supported secure path; X11 is compatibility mode.
- The host must implement capability probing and fail-closed behavior.
- CI needs both Xvfb (X11) and a headless Wayland compositor plus a portal
  mock. `xdg-desktop-portal-wlr` is sufficient for capture tests, but input
  tests need a mock or a compositor with `RemoteDesktop` support.
- The capture/input traits must model consent state, not just pixels and
  events: a session without a grant cannot call the backend.
