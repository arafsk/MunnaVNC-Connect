# MunnaVNC Threat Model

## Assets
- User credentials and device identity
- Session encryption keys
- Screen contents and input events
- Transferred files and clipboard contents
- Device configuration and audit logs

## Threat actors
- Network eavesdroppers
- Malicious or compromised clients
- Unauthorized users
- Malicious files and malformed protocol messages
- Compromised dependencies or build infrastructure

## Required protections
- Strong peer authentication
- Encrypted transport and authenticated key exchange
- Explicit consent for attended sessions
- Least-privilege permissions
- Rate limiting and brute-force protection
- Input validation and safe file handling
- Secure secret storage
- Auditable security events
- Dependency and supply-chain review

## Open questions
- Select the session transport and document the decision.
- Define device identity and key rotation.
- Define unattended-access enrollment and revocation.
- Define relay trust boundaries and end-to-end encryption.
- Define Linux capture and input permission boundaries.

Do not describe the system as production-secure until these questions
are resolved, implemented, and tested.
