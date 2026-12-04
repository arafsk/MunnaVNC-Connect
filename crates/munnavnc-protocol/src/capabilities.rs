use std::ops::{BitAnd, BitOr};

/// Session capability bitmask.
///
/// Bit 31 is the critical flag. Bits 0-30 are capability identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capabilities(u32);

impl Capabilities {
    pub const NONE: Self = Self(0);
    pub const VIEW: Self = Self(1 << 0);
    pub const INPUT: Self = Self(1 << 1);
    pub const CLIPBOARD_READ: Self = Self(1 << 2);
    pub const CLIPBOARD_WRITE: Self = Self(1 << 3);
    pub const FILE_SEND: Self = Self(1 << 4);
    pub const FILE_RECEIVE: Self = Self(1 << 5);
    pub const MULTI_MONITOR: Self = Self(1 << 6);
    pub const AUDIO: Self = Self(1 << 7);

    pub const CRITICAL_FLAG: u32 = 1 << 31;
    pub const CAPABILITY_MASK: u32 = Self::CRITICAL_FLAG - 1;

    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Capabilities requested by the peer that are unknown to this
    /// implementation. Unknown non-critical bits are ignored by design.
    pub const fn unknown_critical(self, supported: Self) -> Option<u32> {
        let unknown = self.0 & !supported.0 & Self::CAPABILITY_MASK;
        if unknown == 0 { None } else { Some(unknown) }
    }

    pub const fn has_critical_flag(self) -> bool {
        (self.0 & Self::CRITICAL_FLAG) != 0
    }
}

impl BitOr for Capabilities {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitAnd for Capabilities {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}
