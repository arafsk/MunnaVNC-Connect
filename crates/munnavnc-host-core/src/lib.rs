#![forbid(unsafe_code)]
//! Host-local policy and audit primitives.
//!
//! Phase 1 has no unattended access. The policy here is deliberately small:
//! it exposes the view-only capability and records security-relevant events
//! in a tamper-evident chain.

pub mod audit;
pub mod policy;

pub use audit::{AuditEntry, AuditEvent, AuditLogger};
pub use policy::HostPolicy;
