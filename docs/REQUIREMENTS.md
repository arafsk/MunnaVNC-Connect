# MunnaVNC Product Requirements

## Vision
An independent open-source remote desktop and remote support platform.

## Initial target
Linux desktop host and Linux viewer.

## Product capabilities
- Secure remote screen viewing and control
- Attended support sessions with visible consent
- Authenticated unattended access, opt-in only
- Clipboard synchronization with permissions
- Bidirectional file transfer with user approval
- Multi-monitor support
- Session and security event logging
- Self-hostable coordination and relay services
- Clear connection and permission status

## Platform targets
- Linux: first implementation target
- Windows and macOS: planned desktop targets
- Android: planned viewer and host capabilities subject to OS permissions
- iOS: viewer and user-initiated screen sharing; no remote input injection
- Web: later viewer target

## MVP scope
1. Linux host/viewer proof of concept on a trusted LAN.
2. Explicit user consent and authentication.
3. Encrypted transport before any real remote-control release.
4. Basic screen updates and input events.
5. Automated tests and security review.

## Out of scope for the first MVP
- Public cloud account system
- Production NAT traversal
- Mobile applications
- Browser client
- Session recording
- Enterprise management console

## Quality requirements
- Security by default
- Documented protocol and threat model
- Reproducible builds
- Automated tests and CI
- Dependency license inventory
- No proprietary RealVNC code, assets, or protocols
