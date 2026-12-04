# MunnaVNC

Independent open-source remote desktop and remote support software.

## Project status
Phase 0 architecture is approved. Phase 1 (Linux LAN MVP) is in progress.
This is a prototype, not production-secure software. Read
[`security/SECURITY_LIMITATIONS.md`](security/SECURITY_LIMITATIONS.md) before
using it on a real desktop.

## Goals
- Linux-first development
- Secure remote access
- Open protocols and auditable dependencies
- Self-hostable relay and coordination services
- Cross-platform roadmap

## Repository layout
- `crates/munnavnc-protocol` — versioned protocol codec and limits
- `crates/munnavnc-session` — session state machine and capability negotiation
- `crates/munnavnc-identity` — device keys, pairing, and pinned TLS
- `crates/munnavnc-host-core` — host orchestration, consent, and audit
- `crates/munnavnc-platform-linux` — X11/Wayland capture and input backends
- `crates/munnavnc-viewer-core` — viewer decode and input mapping
- `crates/munnavnc-testkit` — fakes, test PKI, and portal mock
- `apps/hostd` — per-user host daemon
- `apps/viewer` — viewer application
- `apps/relayd` — self-hosted relay (Phase 3)
- `architecture/adr` — architecture decisions
- `security` — threat model and security policies
- `docs` — requirements, protocol, and roadmap
- `.opencode/agents` — AI agent instructions

## Development
Read `AGENTS.md` before making changes.

The current M1 vertical slice is a loopback-only, view-only test pattern. It
does not capture a real screen and does not inject input.

```bash
cargo build -p hostd -p viewer
./target/debug/hostd --seed munnavnc-m1-demo --width 320 --height 240 --seconds 5
# In another terminal, replace PORT with the printed loopback port:
./target/debug/viewer --connect 127.0.0.1:PORT --seed munnavnc-m1-demo
```

The `--seed` demo identities are a test harness only. They are deterministic
and must never be used for a real device or a real desktop session. See
[`docs/M1_STATUS.md`](docs/M1_STATUS.md) for what is implemented and what is
still missing.
