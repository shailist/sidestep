//! Finding the code of the function that holds an address, and checking that no branch in it lands inside a patch.

use crate::arch::{Architecture, FunctionTable, WalkRequest};
use crate::os::{SystemCalls, read_memory};
use crate::{AddressRange, Error, ErrorKind, Result, fallible};
use alloc::vec::Vec;

/// The longest gap between two functions the table describes that is searched for a function it does not describe.
const MAX_GAP: u64 = 0x1_0000;

/// The code of one function, ready for [`Architecture::walk`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionCode {
    /// The ranges that hold the function's code, the one with its entry first.
    pub ranges: Vec<AddressRange>,
    /// Where a walk starts: the function's entry, then the address the code was looked up for, if it differs.
    pub entries: Vec<u64>,
}

/// Finds the code of the function that holds `address`, or `None` if the function table cannot bound it.
///
/// A function the table describes is its ranges, from [`FunctionTable::parts`].
/// Otherwise, when the table describes functions on both sides of `address` and the gap between them is short,
/// the gap is taken to hold a function the table leaves out, such as a leaf function, which needs no unwind data.
/// That function starts after the padding at the start of the gap.
pub fn function_code(
    architecture: &dyn Architecture,
    system: &dyn SystemCalls,
    functions: &dyn FunctionTable,
    address: u64,
) -> Result<Option<FunctionCode>> {
    let around = functions.around(system, address)?;
    let (ranges, entry) = if let Some(containing) = around.containing {
        let ranges = functions.parts(system, containing)?;
        let Some(entry) = ranges.first().map(|first| first.start) else {
            return Ok(None);
        };
        (ranges, entry)
    } else {
        let (Some(previous_end), Some(next_start)) = (around.previous_end, around.next_start) else {
            return Ok(None);
        };
        let gap = match AddressRange::new(previous_end, next_start) {
            Some(gap) if gap.contains(address) && gap.len() <= MAX_GAP => gap,
            _ => return Ok(None),
        };
        let start = skip_padding(architecture, system, previous_end, address)?;
        let Some(range) = AddressRange::new(start, gap.end) else {
            return Ok(None);
        };
        let mut ranges = Vec::new();
        fallible::push(&mut ranges, range)?;
        (ranges, start)
    };
    let mut entries = Vec::new();
    fallible::push(&mut entries, entry)?;
    if address != entry {
        fallible::push(&mut entries, address)?;
    }
    Ok(Some(FunctionCode { ranges, entries }))
}

/// The first address from `start` that is not padding, or `end` if all of `start..end` is.
fn skip_padding(architecture: &dyn Architecture, system: &dyn SystemCalls, start: u64, end: u64) -> Result<u64> {
    let len = end.saturating_sub(start) as usize;
    if len == 0 {
        return Ok(start);
    }
    let bytes = read_memory(system, start, len)?;
    let mut offset = 0usize;
    while let Some(rest) = bytes.get(offset..).filter(|rest| !rest.is_empty()) {
        match architecture.padding_len(rest, start.wrapping_add(offset as u64)) {
            Some(padding) => offset = offset.saturating_add(padding),
            None => break,
        }
    }
    Ok(start.saturating_add(offset as u64).min(end))
}

/// Fails if a branch in the function that holds `target` lands inside the `len` bytes a patch overwrites there,
/// other than on `target` itself.
///
/// A branch found there always fails with [`ErrorKind::BranchIntoPatch`].
/// When the function cannot be bounded or its branches cannot all be followed,
/// it fails with [`ErrorKind::UncheckedBranches`] unless `allow_unchecked` is set.
pub fn check_branches(
    architecture: &dyn Architecture,
    system: &dyn SystemCalls,
    functions: &dyn FunctionTable,
    target: u64,
    len: usize,
    allow_unchecked: bool,
) -> Result<()> {
    let unchecked = |address| {
        if allow_unchecked {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::UncheckedBranches)
                .at(address)
                .in_strategy(functions.name()))
        }
    };
    let Some(code) = function_code(architecture, system, functions, target)? else {
        return unchecked(target);
    };
    let walk = architecture.walk(
        system,
        &WalkRequest {
            ranges: &code.ranges,
            entries: &code.entries,
        },
    )?;
    let end = target.saturating_add(len as u64);
    if let Some(edge) = walk.branches.iter().find(|edge| edge.to > target && edge.to < end) {
        return Err(Error::new(ErrorKind::BranchIntoPatch).at(edge.from));
    }
    match walk.unfollowed.first() {
        Some(unfollowed) => unchecked(unfollowed.address),
        None => Ok(()),
    }
}
