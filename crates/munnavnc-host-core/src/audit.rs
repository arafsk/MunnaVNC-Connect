//! Tamper-evident audit records.
//!
//! Phase 1 writes an in-memory hash chain. A later phase persists it with an
//! OS-keyring-protected integrity key and forwards only privacy-preserving
//! fields to the relay. Records never contain screen content, input events,
//! clipboard data, file paths, or key material.

use sha2::{Digest, Sha256};

/// Security-relevant event kinds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEvent {
    SessionStarted {
        session_id: [u8; 32],
        viewer_fingerprint: [u8; 32],
        capabilities: u32,
    },
    SessionEnded {
        session_id: [u8; 32],
        reason: EndReason,
    },
    CapabilityDenied {
        session_id: [u8; 32],
        requested: u32,
        allowed: u32,
    },
    ConsentDenied {
        viewer_fingerprint: [u8; 32],
    },
    ProtocolError {
        code: u8,
    },
}

/// Why a session ended. Kept small and non-sensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    ViewerDisconnect,
    HostShutdown,
    ProtocolError,
    ConsentRevoked,
    Locked,
    Timeout,
}

impl EndReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ViewerDisconnect => "viewer_disconnect",
            Self::HostShutdown => "host_shutdown",
            Self::ProtocolError => "protocol_error",
            Self::ConsentRevoked => "consent_revoked",
            Self::Locked => "locked",
            Self::Timeout => "timeout",
        }
    }
}

impl AuditEvent {
    fn canonical(&self) -> String {
        match self {
            Self::SessionStarted {
                session_id,
                viewer_fingerprint,
                capabilities,
            } => format!(
                "session_started|session={}|viewer={}|caps={capabilities}",
                hex(session_id),
                hex(viewer_fingerprint)
            ),
            Self::SessionEnded { session_id, reason } => format!(
                "session_ended|session={}|reason={}",
                hex(session_id),
                reason.as_str()
            ),
            Self::CapabilityDenied {
                session_id,
                requested,
                allowed,
            } => format!(
                "capability_denied|session={}|requested={requested}|allowed={allowed}",
                hex(session_id)
            ),
            Self::ConsentDenied { viewer_fingerprint } => {
                format!("consent_denied|viewer={}", hex(viewer_fingerprint))
            }
            Self::ProtocolError { code } => format!("protocol_error|code={code}"),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// One chained audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub sequence: u64,
    pub timestamp: u64,
    pub event: AuditEvent,
    pub previous_hash: [u8; 32],
    pub hash: [u8; 32],
}

impl AuditEntry {
    fn compute_hash(
        previous_hash: &[u8; 32],
        sequence: u64,
        timestamp: u64,
        canonical: &str,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(previous_hash);
        hasher.update(sequence.to_be_bytes());
        hasher.update(timestamp.to_be_bytes());
        hasher.update(canonical.as_bytes());
        hasher.finalize().into()
    }

    /// Recompute this entry's hash from its contents.
    pub fn recompute_hash(&self) -> [u8; 32] {
        Self::compute_hash(
            &self.previous_hash,
            self.sequence,
            self.timestamp,
            &self.event.canonical(),
        )
    }
}

/// Append-only in-memory audit log.
#[derive(Debug)]
pub struct AuditLogger {
    next_sequence: u64,
    last_hash: [u8; 32],
    entries: Vec<AuditEntry>,
}

impl Default for AuditLogger {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditLogger {
    pub fn new() -> Self {
        Self {
            next_sequence: 0,
            last_hash: [0_u8; 32],
            entries: Vec::new(),
        }
    }

    pub fn record(&mut self, timestamp: u64, event: AuditEvent) {
        let canonical = event.canonical();
        let sequence = self.next_sequence;
        let hash = AuditEntry::compute_hash(&self.last_hash, sequence, timestamp, &canonical);
        let entry = AuditEntry {
            sequence,
            timestamp,
            event,
            previous_hash: self.last_hash,
            hash,
        };
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.last_hash = hash;
        self.entries.push(entry);
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn last_hash(&self) -> [u8; 32] {
        self.last_hash
    }

    /// Verify ordering, links, and per-entry hashes.
    pub fn verify_chain(entries: &[AuditEntry]) -> bool {
        let mut previous = [0_u8; 32];
        for (index, entry) in entries.iter().enumerate() {
            if entry.sequence != index as u64 {
                return false;
            }
            if entry.previous_hash != previous {
                return false;
            }
            if entry.recompute_hash() != entry.hash {
                return false;
            }
            previous = entry.hash;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn started() -> AuditEvent {
        AuditEvent::SessionStarted {
            session_id: [1_u8; 32],
            viewer_fingerprint: [2_u8; 32],
            capabilities: 1,
        }
    }

    #[test]
    fn chain_links_and_verifies() {
        let mut log = AuditLogger::new();
        log.record(10, started());
        log.record(
            20,
            AuditEvent::SessionEnded {
                session_id: [1_u8; 32],
                reason: EndReason::ViewerDisconnect,
            },
        );
        assert_eq!(log.entries().len(), 2);
        assert_eq!(log.entries()[1].previous_hash, log.entries()[0].hash);
        assert!(AuditLogger::verify_chain(log.entries()));
    }

    #[test]
    fn tampering_breaks_verification() {
        let mut log = AuditLogger::new();
        log.record(10, started());
        let mut entries = log.entries().to_vec();
        entries[0].timestamp = 11;
        assert!(!AuditLogger::verify_chain(&entries));
    }

    #[test]
    fn removing_an_entry_breaks_verification() {
        let mut log = AuditLogger::new();
        log.record(10, started());
        log.record(
            20,
            AuditEvent::ConsentDenied {
                viewer_fingerprint: [2_u8; 32],
            },
        );
        let mut entries = log.entries().to_vec();
        entries.remove(0);
        assert!(!AuditLogger::verify_chain(&entries));
    }

    #[test]
    fn canonical_form_contains_no_free_form_peer_text() {
        let event = AuditEvent::ProtocolError { code: 1 };
        assert_eq!(event.canonical(), "protocol_error|code=1");
    }
}
