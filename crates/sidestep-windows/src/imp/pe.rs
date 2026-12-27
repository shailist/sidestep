//! Looking up exports in a loaded PE image, without `GetProcAddress`.

const DOS_E_LFANEW: usize = 0x3C;
const NT_OPTIONAL_HEADER: usize = 0x18;
const OPTIONAL_EXPORT_DIRECTORY: usize = 0x70;
const EXPORT_NUMBER_OF_NAMES: usize = 0x18;
const EXPORT_ADDRESS_OF_FUNCTIONS: usize = 0x1C;
const EXPORT_ADDRESS_OF_NAMES: usize = 0x20;
const EXPORT_ADDRESS_OF_NAME_ORDINALS: usize = 0x24;

/// Returns the address of the export called `name` in the 64-bit image loaded at `base`.
///
/// Returns `None` if there is no such export, or if it is forwarded to another module
/// (its address would then point at the forwarder string inside the export directory).
///
/// # Safety
///
/// `base` must be the base address of a loaded 64-bit PE image that stays loaded while this runs.
pub unsafe fn find_export(base: u64, name: &str) -> Option<u64> {
    let base = base as usize;
    // Offsets inside a loaded image cannot pass the end of the address space, so wrapping never happens.
    let at = |address: usize, offset: usize| address.wrapping_add(offset);
    // SAFETY: the caller guarantees `base` is a loaded image, so its headers and export directory are mapped
    // and the offsets read from them stay inside the image.
    unsafe {
        let read_u32 = |address: usize| *(address as *const u32) as usize;
        let nt = at(base, read_u32(at(base, DOS_E_LFANEW)));
        let directory = at(nt, NT_OPTIONAL_HEADER + OPTIONAL_EXPORT_DIRECTORY);
        let export_rva = read_u32(directory);
        let export_size = read_u32(at(directory, 4));
        if export_rva == 0 {
            return None;
        }
        let exports = at(base, export_rva);
        let count = read_u32(at(exports, EXPORT_NUMBER_OF_NAMES));
        let functions = at(base, read_u32(at(exports, EXPORT_ADDRESS_OF_FUNCTIONS)));
        let names = at(base, read_u32(at(exports, EXPORT_ADDRESS_OF_NAMES)));
        let ordinals = at(base, read_u32(at(exports, EXPORT_ADDRESS_OF_NAME_ORDINALS)));

        // Names are sorted in ASCII order, as the PE format requires, so a binary search finds the name.
        let (mut low, mut high) = (0usize, count);
        while low < high {
            let middle = at(low, high.wrapping_sub(low) / 2);
            let entry_name = at(base, read_u32(at(names, middle.wrapping_mul(4))));
            match compare_c_string(entry_name as *const u8, name.as_bytes()) {
                core::cmp::Ordering::Less => low = at(middle, 1),
                core::cmp::Ordering::Greater => high = middle,
                core::cmp::Ordering::Equal => {
                    let ordinal = *(at(ordinals, middle.wrapping_mul(2)) as *const u16) as usize;
                    let rva = read_u32(at(functions, ordinal.wrapping_mul(4)));
                    let forwarded = rva >= export_rva && rva < at(export_rva, export_size);
                    return (!forwarded).then_some(at(base, rva) as u64);
                }
            }
        }
        None
    }
}

/// Compares the NUL-terminated string at `c_string` with `name`.
///
/// # Safety
///
/// `c_string` must point at a NUL-terminated string.
unsafe fn compare_c_string(c_string: *const u8, name: &[u8]) -> core::cmp::Ordering {
    let mut index = 0;
    loop {
        // SAFETY: the caller guarantees the string is NUL-terminated, and the loop stops at the NUL.
        let byte = unsafe { *c_string.add(index) };
        let wanted = name.get(index).copied();
        match (byte, wanted) {
            (0, None) => return core::cmp::Ordering::Equal,
            (0, Some(_)) => return core::cmp::Ordering::Less,
            (_, None) => return core::cmp::Ordering::Greater,
            (byte, Some(wanted)) if byte != wanted => return byte.cmp(&wanted),
            _ => index = index.wrapping_add(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imp::peb::find_module;

    #[test]
    fn finds_exports_of_ntdll() {
        // SAFETY: no other test loads or unloads modules, and ntdll is never unloaded.
        let ntdll = unsafe { find_module("ntdll.dll") }.unwrap();
        // SAFETY: ntdll is a loaded 64-bit image.
        let protect = unsafe { find_export(ntdll, "NtProtectVirtualMemory") }.expect("exported by every ntdll");
        // SAFETY: as above.
        let allocate = unsafe { find_export(ntdll, "NtAllocateVirtualMemory") }.unwrap();
        assert_ne!(protect, allocate);
        // SAFETY: as above.
        assert_eq!(unsafe { find_export(ntdll, "NtNoSuchFunction") }, None);
    }

    #[test]
    fn skips_forwarded_exports() {
        // SAFETY: as above.
        let kernel32 = unsafe { find_module("kernel32.dll") }.unwrap();
        // kernel32's HeapAlloc forwards to ntdll's RtlAllocateHeap.
        // SAFETY: kernel32 is a loaded 64-bit image.
        assert_eq!(unsafe { find_export(kernel32, "HeapAlloc") }, None);
        // SAFETY: as above.
        assert!(unsafe { find_export(kernel32, "GetCurrentThreadId") }.is_some());
    }
}
