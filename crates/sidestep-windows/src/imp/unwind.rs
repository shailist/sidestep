//! The function table of x64 PE images: their unwind tables, read in memory.

use sidestep_core::arch::{FunctionTable, FunctionsAround};
use sidestep_core::os::{RegionState, SystemCalls, read_memory};
use sidestep_core::{AddressRange, Result};

const DOS_E_LFANEW: u64 = 0x3C;
const NT_SIGNATURE: [u8; 4] = *b"PE\0\0";
/// Offsets from the start of the NT headers.
const OPTIONAL_MAGIC: usize = 0x18;
const OPTIONAL_MAGIC_END: usize = OPTIONAL_MAGIC + 2;
const OPTIONAL_SIZE_OF_IMAGE: usize = 0x18 + 0x38;
const OPTIONAL_NUMBER_OF_DIRECTORIES: usize = 0x18 + 0x6C;
const OPTIONAL_EXCEPTION_DIRECTORY: usize = 0x18 + 0x70 + 3 * 8;
const NT_HEADERS_READ: usize = OPTIONAL_EXCEPTION_DIRECTORY + 8;
const PE32_PLUS_MAGIC: u16 = 0x20B;
const EXCEPTION_DIRECTORY_INDEX: u32 = 3;
/// A `RUNTIME_FUNCTION`: the start, end and unwind-information addresses of a function, relative to the image.
const ENTRY_LEN: u64 = 12;

/// The function table of loaded x64 PE images: their unwind tables (`.pdata`).
///
/// An image's unwind table lists every function that has unwind data, sorted by address.
/// Leaf functions that never touch the stack pointer have none, so they are missing from it.
/// Each entry's end is where the function's last instruction ends.
/// Code outside an image, such as JIT code that registers its tables at run time, gets empty results.
///
/// The image that holds a queried address must stay loaded while it is queried.
#[derive(Clone, Copy, Debug, Default)]
pub struct ImageUnwindTables;

impl FunctionTable for ImageUnwindTables {
    fn name(&self) -> &'static str {
        "ImageUnwindTables"
    }

    fn around(&self, system: &dyn SystemCalls, address: u64) -> Result<FunctionsAround> {
        let Some(table) = UnwindTable::of_image_at(system, address)? else {
            return Ok(FunctionsAround::default());
        };
        Ok(table.around(address))
    }
}

/// The unwind table of one image.
struct UnwindTable {
    base: u64,
    /// The address of the first entry.
    entries: u64,
    count: u64,
}

impl UnwindTable {
    /// Finds the unwind table of the image that holds `address`, if it is in an image that has one.
    fn of_image_at(system: &dyn SystemCalls, address: u64) -> Result<Option<Self>> {
        let region = system.query(address)?;
        if region.state != RegionState::Committed {
            return Ok(None);
        }
        // An image's allocation starts at its headers.
        let base = region.allocation_start;
        if read(system, base, 2)?.as_deref() != Some(b"MZ") {
            return Ok(None);
        }
        let Some(nt_offset) = read(system, base.wrapping_add(DOS_E_LFANEW), 4)?.and_then(|bytes| u32_at(&bytes, 0))
        else {
            return Ok(None);
        };
        let Some(nt) = read(system, base.wrapping_add(u64::from(nt_offset)), NT_HEADERS_READ)? else {
            return Ok(None);
        };
        let field = |offset| u32_at(&nt, offset);
        let magic = nt
            .get(OPTIONAL_MAGIC..OPTIONAL_MAGIC_END)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u16::from_le_bytes);
        let has_table = nt.get(..4) == Some(&NT_SIGNATURE[..])
            && magic == Some(PE32_PLUS_MAGIC)
            && field(OPTIONAL_NUMBER_OF_DIRECTORIES).is_some_and(|count| count > EXCEPTION_DIRECTORY_INDEX);
        let (Some(size_of_image), Some(rva), Some(size)) = (
            field(OPTIONAL_SIZE_OF_IMAGE),
            field(OPTIONAL_EXCEPTION_DIRECTORY),
            field(OPTIONAL_EXCEPTION_DIRECTORY + 4),
        ) else {
            return Ok(None);
        };
        let (rva, size) = (u64::from(rva), u64::from(size));
        let inside_image = rva.checked_add(size).is_some_and(|end| end <= u64::from(size_of_image));
        if !has_table || rva == 0 || size < ENTRY_LEN || !inside_image {
            return Ok(None);
        }
        let entries = base.wrapping_add(rva);
        if !readable(system, AddressRange::with_len(entries, size))? {
            return Ok(None);
        }
        Ok(Some(UnwindTable {
            base,
            entries,
            count: size / ENTRY_LEN,
        }))
    }

    /// The start and end of entry `index`, as addresses; `None` for a malformed entry.
    fn entry(&self, index: u64) -> Option<AddressRange> {
        let entry = self.entries.wrapping_add(index.wrapping_mul(ENTRY_LEN));
        // SAFETY: `of_image_at` checked that all `count` entries are committed and readable,
        // and the image stays loaded while it is queried, as `ImageUnwindTables` requires.
        let (start, end) = unsafe {
            (
                core::ptr::read_unaligned(entry as *const u32),
                core::ptr::read_unaligned(entry.wrapping_add(4) as *const u32),
            )
        };
        let start = self.base.checked_add(u64::from(start))?;
        let end = self.base.checked_add(u64::from(end))?;
        AddressRange::new(start, end)
    }

    fn around(&self, address: u64) -> FunctionsAround {
        // The number of entries that start at or before `address`; entries are sorted by start and do not overlap.
        let (mut low, mut high) = (0u64, self.count);
        while low < high {
            let middle = low.wrapping_add(high.wrapping_sub(low) / 2);
            match self.entry(middle) {
                Some(function) if function.start <= address => low = middle.wrapping_add(1),
                Some(_) => high = middle,
                None => return FunctionsAround::default(),
            }
        }
        let last = low
            .checked_sub(1)
            .and_then(|index| self.entry(index).map(|function| (index, function)));
        match last {
            None => FunctionsAround::default(),
            Some((index, function)) if function.contains(address) => FunctionsAround {
                containing: Some(function),
                previous_end: index
                    .checked_sub(1)
                    .and_then(|index| self.entry(index))
                    .map(|previous| previous.end),
            },
            Some((_, function)) => FunctionsAround {
                containing: None,
                previous_end: Some(function.end),
            },
        }
    }
}

/// Reads exactly `len` bytes at `address`, or returns `None` if any of them is not readable.
fn read(system: &dyn SystemCalls, address: u64, len: usize) -> Result<Option<alloc::vec::Vec<u8>>> {
    match read_memory(system, address, len) {
        Ok(bytes) if bytes.len() == len => Ok(Some(bytes)),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == sidestep_core::ErrorKind::InvalidArgument => Ok(None),
        Err(error) => Err(error),
    }
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Whether every byte of `range` is committed and readable.
fn readable(system: &dyn SystemCalls, range: Option<AddressRange>) -> Result<bool> {
    let Some(range) = range else {
        return Ok(false);
    };
    let mut next = range.start;
    while next < range.end {
        let region = system.query(next)?;
        if region.state != RegionState::Committed || !region.protection.is_readable() || region.range.end <= next {
            return Ok(false);
        }
        next = region.range.end;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imp::ntdll::NtdllExports;
    use crate::imp::{pe::find_export, peb::find_module};

    fn export(module: &str, name: &str) -> u64 {
        // SAFETY: ntdll and kernelbase are loaded in every process and never unloaded.
        let base = unsafe { find_module(module) }.unwrap();
        // SAFETY: as above.
        unsafe { find_export(base, name) }.unwrap()
    }

    #[test]
    fn a_syscall_stub_starts_its_entry_after_the_previous_stub_ends() {
        let system = NtdllExports::resolve().unwrap();
        let close = export("ntdll.dll", "NtClose");
        let around = ImageUnwindTables.around(&system, close).unwrap();
        let function = around.containing.unwrap();
        assert_eq!(function.start, close);
        // Each stub is 32 bytes; its entry covers the first 24, up to the last `ret`,
        // and an 8-byte `nop` fills the rest.
        assert_eq!(function.len(), 24);
        assert_eq!(around.previous_end, Some(close - 8));
    }

    #[test]
    fn an_address_inside_a_function_reports_that_function() {
        let system = NtdllExports::resolve().unwrap();
        let create = export("kernelbase.dll", "CreateFileW");
        let around = ImageUnwindTables.around(&system, create + 4).unwrap();
        assert_eq!(around.containing.unwrap().start, create);
        assert!(around.previous_end.unwrap() <= create);
    }

    #[test]
    fn memory_outside_an_image_has_no_functions() {
        let system = NtdllExports::resolve().unwrap();
        let heap = alloc::boxed::Box::new([0u8; 64]);
        let around = ImageUnwindTables.around(&system, heap.as_ptr() as u64).unwrap();
        assert_eq!(around, FunctionsAround::default());
    }
}
