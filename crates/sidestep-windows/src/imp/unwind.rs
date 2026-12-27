//! The function table of x64 PE images: their unwind tables, read in memory.

use sidestep_core::arch::{FunctionTable, FunctionsAround};
use alloc::vec::Vec;
use sidestep_core::os::{RegionState, SystemCalls, read_memory};
use sidestep_core::{AddressRange, Result, fallible};

const DOS_E_LFANEW: u64 = 0x3C;
const NT_SIGNATURE: [u8; 4] = *b"PE\0\0";
/// Offsets from the start of the NT headers.
const FILE_NUMBER_OF_SECTIONS: usize = 0x6;
const FILE_SIZE_OF_OPTIONAL_HEADER: usize = 0x14;
const OPTIONAL_HEADER: u64 = 0x18;
const OPTIONAL_MAGIC: usize = 0x18;
const OPTIONAL_MAGIC_END: usize = OPTIONAL_MAGIC + 2;
const OPTIONAL_SIZE_OF_IMAGE: usize = 0x18 + 0x38;
const OPTIONAL_NUMBER_OF_DIRECTORIES: usize = 0x18 + 0x6C;
const OPTIONAL_EXCEPTION_DIRECTORY: usize = 0x18 + 0x70 + 3 * 8;
const NT_HEADERS_READ: usize = OPTIONAL_EXCEPTION_DIRECTORY + 8;
const PE32_PLUS_MAGIC: u16 = 0x20B;
const EXCEPTION_DIRECTORY_INDEX: u32 = 3;
/// An `IMAGE_SECTION_HEADER`, and the offsets of its size in memory and its address relative to the image.
const SECTION_LEN: usize = 40;
const SECTION_VIRTUAL_SIZE: usize = 8;
const SECTION_VIRTUAL_ADDRESS: usize = 12;
/// The PE format allows at most 96 sections.
const MAX_SECTIONS: usize = 96;
/// A `RUNTIME_FUNCTION`: the start, end and unwind-information addresses of a function, relative to the image.
const ENTRY_LEN: u64 = 12;
/// Set in an entry's unwind-information address when it points at another entry instead (`RUNTIME_FUNCTION_INDIRECT`).
const INDIRECT_ENTRY: u32 = 1;
/// `UNW_FLAG_CHAININFO`: the unwind information ends with the entry of the function this range is part of.
const CHAIN_INFO: u8 = 4;
/// The longest chain of entries followed to a function's primary entry.
const MAX_CHAIN: usize = 32;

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

    /// The neighbours stop at the bounds of the section that holds the address,
    /// so a function at either end of a section has the section's start or end for a neighbour.
    fn around(&self, system: &dyn SystemCalls, address: u64) -> Result<FunctionsAround> {
        let Some(table) = UnwindTable::of_image_at(system, address)? else {
            return Ok(FunctionsAround::default());
        };
        let mut around = table.around(address);
        if let Some(section) = table.section_at(system, address)? {
            around.previous_end = Some(around.previous_end.map_or(section.start, |end| end.max(section.start)));
            around.next_start = Some(around.next_start.map_or(section.end, |start| start.min(section.end)));
        }
        Ok(around)
    }

    /// Optimised code can move rarely run blocks of a function into separate entries,
    /// whose unwind information chains to the function's entry (`UNW_FLAG_CHAININFO`).
    /// This reads the whole table to find every entry that chains to the same function.
    fn parts(&self, system: &dyn SystemCalls, part: AddressRange) -> Result<Vec<AddressRange>> {
        let parts = match UnwindTable::of_image_at(system, part.start)? {
            Some(table) => table.parts(system, part)?,
            None => Vec::new(),
        };
        if parts.is_empty() {
            let mut only = Vec::new();
            fallible::push(&mut only, part)?;
            return Ok(only);
        }
        Ok(parts)
    }
}

/// The unwind table of one image.
struct UnwindTable {
    base: u64,
    /// The image's size in memory.
    size: u64,
    /// The address of the first entry.
    entries: u64,
    count: u64,
    /// The address of the section table.
    sections: u64,
    section_count: usize,
}

/// A `RUNTIME_FUNCTION`, with addresses relative to the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    start: u32,
    end: u32,
    unwind: u32,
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
        let half = |offset: usize| {
            nt.get(offset..offset.saturating_add(2))
                .and_then(|bytes| bytes.try_into().ok())
                .map(u16::from_le_bytes)
        };
        let (Some(section_count), Some(optional_len)) =
            (half(FILE_NUMBER_OF_SECTIONS), half(FILE_SIZE_OF_OPTIONAL_HEADER))
        else {
            return Ok(None);
        };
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
        let sections = base
            .wrapping_add(u64::from(nt_offset))
            .wrapping_add(OPTIONAL_HEADER)
            .wrapping_add(u64::from(optional_len));
        Ok(Some(UnwindTable {
            base,
            size: u64::from(size_of_image),
            entries,
            count: size / ENTRY_LEN,
            sections,
            section_count: usize::from(section_count).min(MAX_SECTIONS),
        }))
    }

    /// The section that holds `address`, as its size in memory bounds it.
    fn section_at(&self, system: &dyn SystemCalls, address: u64) -> Result<Option<AddressRange>> {
        let Some(table) = read(system, self.sections, self.section_count.saturating_mul(SECTION_LEN))? else {
            return Ok(None);
        };
        let rva = address.wrapping_sub(self.base);
        for header in table.as_chunks::<SECTION_LEN>().0 {
            let (Some(size), Some(start)) =
                (u32_at(header, SECTION_VIRTUAL_SIZE), u32_at(header, SECTION_VIRTUAL_ADDRESS))
            else {
                continue;
            };
            let (start, end) = (u64::from(start), u64::from(start).saturating_add(u64::from(size)));
            if (start..end).contains(&rva) {
                return Ok(AddressRange::new(self.base.wrapping_add(start), self.base.wrapping_add(end)));
            }
        }
        Ok(None)
    }

    /// The start and end of entry `index`, as addresses; `None` for a malformed entry.
    fn entry(&self, index: u64) -> Option<AddressRange> {
        if index >= self.count {
            return None;
        }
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
            None => FunctionsAround {
                next_start: self.entry(0).map(|next| next.start),
                ..FunctionsAround::default()
            },
            Some((index, function)) if function.contains(address) => FunctionsAround {
                containing: Some(function),
                previous_end: index
                    .checked_sub(1)
                    .and_then(|index| self.entry(index))
                    .map(|previous| previous.end),
                next_start: self.entry(low).map(|next| next.start),
            },
            Some((_, function)) => FunctionsAround {
                containing: None,
                previous_end: Some(function.end),
                next_start: self.entry(low).map(|next| next.start),
            },
        }
    }

    /// The raw entry at `index`.
    fn raw_entry(&self, index: u64) -> Option<Entry> {
        if index >= self.count {
            return None;
        }
        let entry = self.entries.wrapping_add(index.wrapping_mul(ENTRY_LEN));
        // SAFETY: `of_image_at` checked that all `count` entries are committed and readable,
        // and the image stays loaded while it is queried, as `ImageUnwindTables` requires.
        unsafe {
            Some(Entry {
                start: core::ptr::read_unaligned(entry as *const u32),
                end: core::ptr::read_unaligned(entry.wrapping_add(4) as *const u32),
                unwind: core::ptr::read_unaligned(entry.wrapping_add(8) as *const u32),
            })
        }
    }

    /// Every range of the function `part` belongs to, its primary entry's range first;
    /// empty if `part` is not an entry of this table.
    fn parts(&self, system: &dyn SystemCalls, part: AddressRange) -> Result<Vec<AddressRange>> {
        let mut reader = ImageReader::new(system, self.base, self.size);
        let Some(index) = (0..self.count).find(|&index| self.entry(index).is_some_and(|entry| entry == part)) else {
            return Ok(Vec::new());
        };
        let Some(entry) = self.raw_entry(index) else {
            return Ok(Vec::new());
        };
        let Some(primary) = self.primary(&mut reader, entry)? else {
            return Ok(Vec::new());
        };
        let mut parts = Vec::new();
        let range = |entry: Entry| {
            AddressRange::new(
                self.base.wrapping_add(u64::from(entry.start)),
                self.base.wrapping_add(u64::from(entry.end)),
            )
        };
        if let Some(primary_range) = range(primary) {
            fallible::push(&mut parts, primary_range)?;
        }
        for index in 0..self.count {
            let Some(entry) = self.raw_entry(index) else {
                continue;
            };
            if entry.start == primary.start {
                continue;
            }
            // An entry that does not chain anywhere is its own primary, and most entries are.
            if self.primary(&mut reader, entry)?.is_some_and(|other| other.start == primary.start)
                && let Some(entry_range) = range(entry)
            {
                fallible::push(&mut parts, entry_range)?;
            }
        }
        Ok(parts)
    }

    /// Follows the chain of unwind information from `entry` to the entry of the function it is part of.
    /// Returns `None` if the chain cannot be read or is too long.
    fn primary(&self, reader: &mut ImageReader<'_>, mut entry: Entry) -> Result<Option<Entry>> {
        for _ in 0..MAX_CHAIN {
            let next = if entry.unwind & INDIRECT_ENTRY != 0 {
                reader.entry(entry.unwind & !INDIRECT_ENTRY)?
            } else {
                let Some(header) = reader.u32(entry.unwind)? else {
                    return Ok(None);
                };
                let [version_and_flags, _, code_count, _] = header.to_le_bytes();
                if version_and_flags >> 3 & CHAIN_INFO == 0 {
                    return Ok(Some(entry));
                }
                // The unwind codes are 2 bytes each, padded to an even count; the chained entry follows them.
                let codes = u32::from(code_count).saturating_add(1) & !1;
                reader.entry(entry.unwind.saturating_add(4).saturating_add(codes.saturating_mul(2)))?
            };
            match next {
                Some(next) => entry = next,
                None => return Ok(None),
            }
        }
        Ok(None)
    }
}

/// Reads small values from an image, given addresses relative to it, querying each region it reads from once.
struct ImageReader<'a> {
    system: &'a dyn SystemCalls,
    base: u64,
    size: u64,
    /// The last committed, readable region found.
    readable: Option<AddressRange>,
}

impl<'a> ImageReader<'a> {
    fn new(system: &'a dyn SystemCalls, base: u64, size: u64) -> Self {
        ImageReader {
            system,
            base,
            size,
            readable: None,
        }
    }

    /// Reads the `u32` at `rva`, or returns `None` if it lies outside the image or is not readable.
    fn u32(&mut self, rva: u32) -> Result<Option<u32>> {
        let rva = u64::from(rva);
        if rva.checked_add(4).is_none_or(|end| end > self.size) {
            return Ok(None);
        }
        let address = self.base.wrapping_add(rva);
        let Some(wanted) = AddressRange::with_len(address, 4) else {
            return Ok(None);
        };
        let inside = |range: &AddressRange| range.start <= wanted.start && wanted.end <= range.end;
        if !self.readable.as_ref().is_some_and(inside) {
            let region = self.system.query(address)?;
            if region.state != RegionState::Committed || !region.protection.is_readable() {
                return Ok(None);
            }
            self.readable = Some(region.range);
            if !inside(&region.range) {
                // A value across two regions; reading it byte by byte is not worth the code for how rarely it happens.
                return Ok(None);
            }
        }
        // SAFETY: the four bytes lie inside a committed, readable region of an image that stays loaded.
        Ok(Some(unsafe { core::ptr::read_unaligned(address as *const u32) }))
    }

    /// Reads the `RUNTIME_FUNCTION` at `rva`.
    fn entry(&mut self, rva: u32) -> Result<Option<Entry>> {
        let (Some(start), Some(end), Some(unwind)) = (
            self.u32(rva)?,
            self.u32(rva.saturating_add(4))?,
            self.u32(rva.saturating_add(8))?,
        ) else {
            return Ok(None);
        };
        Ok(Some(Entry { start, end, unwind }))
    }
}

/// Reads exactly `len` bytes at `address`, or returns `None` if any of them is not readable.
fn read(system: &dyn SystemCalls, address: u64, len: usize) -> Result<Option<Vec<u8>>> {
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
    fn the_functions_at_the_ends_of_the_table_have_their_section_for_a_neighbour() {
        let system = NtdllExports::resolve().unwrap();
        let table = UnwindTable::of_image_at(&system, export("ntdll.dll", "NtClose")).unwrap().unwrap();
        let first = table.entry(0).unwrap();
        let section = table.section_at(&system, first.start).unwrap().unwrap();
        let around = ImageUnwindTables.around(&system, first.start).unwrap();
        assert_eq!(around.previous_end, Some(section.start));

        let last = table.entry(table.count - 1).unwrap();
        let section = table.section_at(&system, last.start).unwrap().unwrap();
        let around = ImageUnwindTables.around(&system, last.start).unwrap();
        assert_eq!(around.next_start, Some(section.end));
        assert_eq!(table.entry(table.count), None);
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
