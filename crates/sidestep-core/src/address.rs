//! Address arithmetic: relative displacements, their reach, and address ranges.
//!
//! A relative branch or memory operand stores a signed displacement from the end of its instruction.
//! The CPU adds it to the address of the next instruction modulo 2^64,
//! so every function here works modulo 2^64 in the same way.

/// The width of a signed relative displacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Displacement {
    /// An 8-bit displacement, as in `jmp rel8`.
    Rel8,
    /// A 32-bit displacement, as in `jmp rel32` or a RIP-relative memory operand.
    Rel32,
}

impl Displacement {
    const fn min(self) -> i64 {
        match self {
            Displacement::Rel8 => i8::MIN as i64,
            Displacement::Rel32 => i32::MIN as i64,
        }
    }

    const fn max(self) -> i64 {
        match self {
            Displacement::Rel8 => i8::MAX as i64,
            Displacement::Rel32 => i32::MAX as i64,
        }
    }

    /// Returns the displacement that an instruction ending at `instruction_end` needs to reach `target`,
    /// or `None` if it does not fit in this width.
    pub const fn between(self, instruction_end: u64, target: u64) -> Option<i64> {
        let displacement = target.wrapping_sub(instruction_end) as i64;
        if displacement >= self.min() && displacement <= self.max() {
            Some(displacement)
        } else {
            None
        }
    }

    /// Returns whether an instruction ending at `instruction_end` can reach `target` with this width.
    pub const fn reaches(self, instruction_end: u64, target: u64) -> bool {
        self.between(instruction_end, target).is_some()
    }

    /// Returns the addresses an instruction ending at `instruction_end` can reach with this width,
    /// clipped to the address space instead of wrapping around it.
    ///
    /// Memory searches use this window, so it never includes addresses that are reachable only by wrapping.
    pub const fn window(self, instruction_end: u64) -> AddressRange {
        let start = instruction_end.saturating_sub(self.min().unsigned_abs());
        let end = instruction_end.saturating_add((self.max() as u64).saturating_add(1));
        AddressRange { start, end }
    }
}

/// A half-open range of addresses, `start..end`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressRange {
    /// The first address in the range.
    pub start: u64,
    /// The first address after the range.
    pub end: u64,
}

impl AddressRange {
    /// Returns the range `start..end`, or `None` if `end` is before `start`.
    pub const fn new(start: u64, end: u64) -> Option<Self> {
        if start <= end {
            Some(AddressRange { start, end })
        } else {
            None
        }
    }

    /// Returns the range of `len` addresses starting at `start`, or `None` if it would pass the end of the address space.
    pub const fn with_len(start: u64, len: u64) -> Option<Self> {
        match start.checked_add(len) {
            Some(end) => Some(AddressRange { start, end }),
            None => None,
        }
    }

    /// Returns the number of addresses in the range.
    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Returns whether the range holds no addresses.
    pub const fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Returns whether `address` is in the range.
    pub const fn contains(&self, address: u64) -> bool {
        self.start <= address && address < self.end
    }

    /// Returns whether every address of `other` is in this range.
    /// An empty `other` is contained in any range.
    pub const fn contains_range(&self, other: &AddressRange) -> bool {
        other.is_empty() || (self.start <= other.start && other.end <= self.end)
    }

    /// Returns whether the two ranges share at least one address.
    pub const fn overlaps(&self, other: &AddressRange) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// Returns the addresses both ranges hold, or `None` if they share none.
    pub const fn intersection(&self, other: &AddressRange) -> Option<AddressRange> {
        let start = if self.start > other.start {
            self.start
        } else {
            other.start
        };
        let end = if self.end < other.end { self.end } else { other.end };
        if start < end {
            Some(AddressRange { start, end })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rel32_reaches_both_limits_exactly() {
        let end = 0x1_0000_0000u64;
        assert_eq!(
            Displacement::Rel32.between(end, end + i32::MAX as u64),
            Some(i32::MAX as i64)
        );
        assert_eq!(Displacement::Rel32.between(end, end + i32::MAX as u64 + 1), None);
        assert_eq!(
            Displacement::Rel32.between(end, end - 0x8000_0000),
            Some(i32::MIN as i64)
        );
        assert_eq!(Displacement::Rel32.between(end, end - 0x8000_0001), None);
    }

    #[test]
    fn rel8_reaches_both_limits_exactly() {
        assert_eq!(Displacement::Rel8.between(0x1000, 0x1000 + 127), Some(127));
        assert_eq!(Displacement::Rel8.between(0x1000, 0x1000 + 128), None);
        assert_eq!(Displacement::Rel8.between(0x1000, 0x1000 - 128), Some(-128));
        assert_eq!(Displacement::Rel8.between(0x1000, 0x1000 - 129), None);
    }

    #[test]
    fn displacement_wraps_like_the_cpu() {
        // The CPU computes targets modulo 2^64, so a jump near address 0 can reach the top of the address space.
        assert_eq!(Displacement::Rel8.between(0x10, u64::MAX - 0x0F), Some(-0x20));
    }

    #[test]
    fn window_is_clipped_to_the_address_space() {
        let low = Displacement::Rel32.window(0x1000);
        assert_eq!(low.start, 0);
        assert_eq!(low.end, 0x1000 + 0x8000_0000);

        let high = Displacement::Rel32.window(u64::MAX - 0x10);
        assert_eq!(high.end, u64::MAX);
    }

    #[test]
    fn window_matches_reaches_inside_the_address_space() {
        let end = 0x7FF6_1234_0000u64;
        let window = Displacement::Rel32.window(end);
        assert!(Displacement::Rel32.reaches(end, window.start));
        assert!(Displacement::Rel32.reaches(end, window.end - 1));
        assert!(!Displacement::Rel32.reaches(end, window.end));
        assert!(!Displacement::Rel32.reaches(end, window.start - 1));
    }

    #[test]
    fn ranges() {
        let a = AddressRange::new(0x100, 0x200).unwrap();
        let b = AddressRange::new(0x1FF, 0x300).unwrap();
        let c = AddressRange::new(0x200, 0x300).unwrap();
        assert!(a.overlaps(&b));
        assert!(!a.overlaps(&c));
        assert_eq!(a.intersection(&b), AddressRange::new(0x1FF, 0x200));
        assert_eq!(a.intersection(&c), None);
        assert!(a.contains(0x1FF));
        assert!(!a.contains(0x200));
        assert!(AddressRange::new(0x200, 0x100).is_none());
        assert!(AddressRange::with_len(u64::MAX, 2).is_none());
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A displacement that `between` returns lands exactly on the target.
    #[kani::proof]
    fn between_is_sound() {
        let end: u64 = kani::any();
        let target: u64 = kani::any();
        for width in [Displacement::Rel8, Displacement::Rel32] {
            if let Some(displacement) = width.between(end, target) {
                assert!(end.wrapping_add(displacement as u64) == target);
                assert!(displacement >= width.min() && displacement <= width.max());
            }
        }
    }

    /// Every target that some displacement of the width reaches is found by `between`.
    #[kani::proof]
    fn between_is_complete() {
        let end: u64 = kani::any();
        let displacement: i32 = kani::any();
        let target = end.wrapping_add(displacement as i64 as u64);
        assert!(Displacement::Rel32.between(end, target) == Some(displacement as i64));
        let short: i8 = kani::any();
        let target = end.wrapping_add(short as i64 as u64);
        assert!(Displacement::Rel8.between(end, target) == Some(short as i64));
    }

    /// Every address in the window is reachable.
    #[kani::proof]
    fn window_is_reachable() {
        let end: u64 = kani::any();
        let address: u64 = kani::any();
        for width in [Displacement::Rel8, Displacement::Rel32] {
            if width.window(end).contains(address) {
                assert!(width.reaches(end, address));
            }
        }
    }

    /// Overlap is symmetric and agrees with the intersection.
    #[kani::proof]
    fn overlap_agrees_with_intersection() {
        let a = AddressRange {
            start: kani::any(),
            end: kani::any(),
        };
        let b = AddressRange {
            start: kani::any(),
            end: kani::any(),
        };
        kani::assume(a.start <= a.end && b.start <= b.end);
        assert!(a.overlaps(&b) == b.overlaps(&a));
        assert!(a.overlaps(&b) == a.intersection(&b).is_some());
    }
}
