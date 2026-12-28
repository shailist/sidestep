//! Finding free address space near a target, for memory that relative displacements must reach.

use crate::os::{RegionState, SystemCalls};
use crate::{AddressRange, Error, ErrorKind, Result};

/// Finds the free, granularity-aligned block of `size` bytes inside `window` that is closest to `near`.
///
/// It walks the regions the OS reports, upwards from `near` and downwards from it,
/// and stops each walk once it leaves `window`.
/// Fails with [`ErrorKind::NoMemory`] if no free block fits.
pub fn find_free_block(system: &dyn SystemCalls, window: AddressRange, near: u64, size: u64) -> Result<u64> {
    let granularity = system.allocation_granularity();
    let up = search_up(system, window, near, size, granularity)?;
    let down = search_down(system, window, near, size, granularity)?;
    match (up, down) {
        (Some(up), Some(down)) => Ok(if up.abs_diff(near) <= near.abs_diff(down) { up } else { down }),
        (Some(found), None) | (None, Some(found)) => Ok(found),
        (None, None) => Err(Error::new(ErrorKind::NoMemory).at(near)),
    }
}

/// The lowest fitting block at or above `near`.
fn search_up(
    system: &dyn SystemCalls,
    window: AddressRange,
    near: u64,
    size: u64,
    granularity: u64,
) -> Result<Option<u64>> {
    let mut address = align_up(near.max(window.start), granularity);
    while let Some(start) = address {
        if !window.contains(start) {
            return Ok(None);
        }
        let region = system.query(start)?;
        if region.state == RegionState::Free {
            let above = AddressRange { start, end: window.end };
            let usable = region.range.intersection(&above);
            if let Some(block) = usable.and_then(|usable| first_fit(usable, size, granularity)) {
                return Ok(Some(block));
            }
        }
        address = align_up(region.range.end, granularity);
        if region.range.end <= start {
            return Ok(None);
        }
    }
    Ok(None)
}

/// The highest fitting block below `near`.
///
/// The OS reports a free region from the queried page upwards, not from the start of the free run,
/// so walking down region by region would move one page at a time through free space.
/// Instead, each step tests the highest candidate block directly,
/// and on a miss moves below whatever used memory the candidate overlaps.
fn search_down(
    system: &dyn SystemCalls,
    window: AddressRange,
    near: u64,
    size: u64,
    granularity: u64,
) -> Result<Option<u64>> {
    let mut top = near.min(window.end);
    let mut previous = u64::MAX;
    loop {
        let Some(latest) = top.checked_sub(size) else {
            return Ok(None);
        };
        let Some(candidate) = latest.checked_rem(granularity).map(|remainder| latest.wrapping_sub(remainder)) else {
            return Ok(None);
        };
        // Each step lowers the candidate; the check guards the loop against an OS that reports inconsistent regions.
        if candidate < window.start || candidate >= previous {
            return Ok(None);
        }
        previous = candidate;
        let region = system.query(candidate)?;
        if region.state == RegionState::Free && candidate.checked_add(size).is_some_and(|end| region.range.end >= end) {
            return Ok(Some(candidate));
        }
        top = if region.state == RegionState::Free {
            // The free run is too short: the block must end where the used memory after it starts.
            region.range.end
        } else {
            region.allocation_start
        };
    }
}

fn first_fit(range: AddressRange, size: u64, granularity: u64) -> Option<u64> {
    let start = align_up(range.start, granularity)?;
    let end = start.checked_add(size)?;
    (end <= range.end).then_some(start)
}

fn align_up(value: u64, granularity: u64) -> Option<u64> {
    value.checked_next_multiple_of(granularity)
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use crate::os::{Protection, Region, ThreadHandle, ThreadRegisters};
    use alloc::vec::Vec;

    /// An address space made of the given used ranges; everything else is free.
    struct FakeSpace {
        used: Vec<AddressRange>,
        queries: core::cell::Cell<usize>,
    }

    impl FakeSpace {
        fn new(used: &[(u64, u64)]) -> Self {
            FakeSpace {
                used: used
                    .iter()
                    .map(|&(start, end)| AddressRange::new(start, end).unwrap())
                    .collect(),
                queries: core::cell::Cell::new(0),
            }
        }
    }

    impl SystemCalls for FakeSpace {
        fn page_size(&self) -> u64 {
            0x1000
        }
        fn allocation_granularity(&self) -> u64 {
            0x10000
        }
        /// Reports regions the way Windows does: from the queried page upwards.
        fn query(&self, address: u64) -> Result<Region> {
            let page = address - address % 0x1000;
            self.queries.set(self.queries.get() + 1);
            if let Some(used) = self.used.iter().find(|used| used.contains(address)) {
                return Ok(Region {
                    range: AddressRange::new(page, used.end).unwrap(),
                    allocation_start: used.start,
                    state: RegionState::Committed,
                    protection: Protection::Read,
                });
            }
            let end = self
                .used
                .iter()
                .filter(|used| used.start > address)
                .map(|used| used.start)
                .min()
                .unwrap_or(u64::MAX);
            Ok(Region {
                range: AddressRange::new(page, end).unwrap(),
                allocation_start: page,
                state: RegionState::Free,
                protection: Protection::NoAccess,
            })
        }
        fn allocate(&self, _: u64, _: u64, _: Protection) -> Result<()> {
            unimplemented!()
        }
        fn free(&self, _: u64) -> Result<()> {
            unimplemented!()
        }
        fn protect(&self, _: AddressRange, _: Protection) -> Result<Protection> {
            unimplemented!()
        }
        fn flush_instruction_cache(&self, _: AddressRange) -> Result<()> {
            unimplemented!()
        }
        fn serialize_processors(&self) {
            unimplemented!()
        }
        fn next_thread(&self, _: Option<ThreadHandle>) -> Result<Option<ThreadHandle>> {
            unimplemented!()
        }
        fn thread_id(&self, _: ThreadHandle) -> Result<u32> {
            unimplemented!()
        }
        fn current_thread_id(&self) -> u32 {
            unimplemented!()
        }
        fn suspend(&self, _: ThreadHandle) -> Result<()> {
            unimplemented!()
        }
        fn resume(&self, _: ThreadHandle) -> Result<()> {
            unimplemented!()
        }
        fn registers(&self, _: ThreadHandle) -> Result<ThreadRegisters> {
            unimplemented!()
        }
        fn set_instruction_pointer(&self, _: ThreadHandle, _: u64) -> Result<()> {
            unimplemented!()
        }
        fn close(&self, _: ThreadHandle) {}
        fn now(&self) -> u64 {
            0
        }
        fn yield_now(&self) {}
        fn runs_code_in(&self, _: AddressRange) -> bool {
            false
        }
        fn has_exited(&self, _: ThreadHandle) -> Result<bool> {
            unimplemented!()
        }
    }

    const WINDOW: AddressRange = AddressRange {
        start: 0x1000_0000,
        end: 0x2000_0000,
    };

    #[test]
    fn picks_the_closest_block() {
        // The target is inside a module at 0x1800_0000..0x1810_0000.
        // Free space starts 0x3_0000 above the target's granule and ends 0x5_0000 below it.
        let space = FakeSpace::new(&[
            (0x1000_0000, 0x17FB_0000),
            (0x1800_0000, 0x1810_0000),
            (0x1813_0000, 0x2000_0000),
        ]);
        let found = find_free_block(&space, WINDOW, 0x180F_0000, 0x10000).unwrap();
        assert_eq!(found, 0x1810_0000);
        let found = find_free_block(&space, WINDOW, 0x1801_0000, 0x10000).unwrap();
        assert_eq!(found, 0x17FF_0000);
    }

    #[test]
    fn uses_free_space_at_the_target_itself() {
        let space = FakeSpace::new(&[(0x1000_0000, 0x1800_0000), (0x1803_0000, 0x2000_0000)]);
        let found = find_free_block(&space, WINDOW, 0x1801_0000, 0x10000).unwrap();
        assert_eq!(found, 0x1801_0000);
    }

    #[test]
    fn looks_down_when_nothing_is_free_above() {
        let space = FakeSpace::new(&[(0x1000_0000, 0x1700_0000), (0x1780_0000, 0x2000_0000)]);
        let found = find_free_block(&space, WINDOW, 0x1790_0000, 0x10000).unwrap();
        assert_eq!(found, 0x177F_0000);
    }

    #[test]
    fn respects_the_window_and_the_size() {
        let space = FakeSpace::new(&[(0x1000_0000, 0x1FFF_8000)]);
        // 0x1FFF_8000..0x2000_0000 is free but smaller than one granule after alignment.
        let error = find_free_block(&space, WINDOW, 0x1500_0000, 0x10000).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NoMemory);
    }

    #[test]
    fn crosses_large_free_and_used_regions_in_few_queries() {
        // 64 TB of free space, then a 2 TB reservation, then the target's module.
        let space = FakeSpace::new(&[
            (0x4000_0000_0000, 0x4200_0000_0000),
            (0x4200_0000_0000, 0x4200_1000_0000),
        ]);
        let window = AddressRange {
            start: 0x1_0000,
            end: 0x7FFF_FFFF_0000,
        };
        let found = find_free_block(&space, window, 0x4200_0800_0000, 0x10000).unwrap();
        assert_eq!(
            found, 0x4200_1000_0000,
            "the free block right above the module is closest"
        );
        assert!(space.queries.get() < 20, "{} queries", space.queries.get());

        // With nothing free above, the search goes below the reservation in a few steps.
        let space = FakeSpace::new(&[
            (0x4000_0000_0000, 0x4200_0000_0000),
            (0x4200_0000_0000, 0x7FFF_FFFF_0000),
        ]);
        let found = find_free_block(&space, window, 0x4200_0800_0000, 0x10000).unwrap();
        assert_eq!(found, 0x3FFF_FFFF_0000);
        assert!(space.queries.get() < 20, "{} queries", space.queries.get());
    }

    #[test]
    fn aligns_blocks_to_the_granularity() {
        let space = FakeSpace::new(&[(0x1000_0000, 0x1234_5678)]);
        let found = find_free_block(&space, WINDOW, 0x1234_5000, 0x10000).unwrap();
        assert_eq!(found % 0x10000, 0);
        assert!(found >= 0x1234_5678);
    }
}
