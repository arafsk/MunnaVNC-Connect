#![forbid(unsafe_code)]
//! Deterministic fakes and test identities for M1 and later milestones.

pub mod capture;
pub mod identity;

pub use capture::{TestPatternSource, test_pattern};
pub use identity::{TestPeers, demo_peers, test_peers};
