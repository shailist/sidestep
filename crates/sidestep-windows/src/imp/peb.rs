//! Reading the process environment block (PEB) and the loader's module list.
//!
//! Offsets are those of 64-bit Windows; Microsoft documents the structures only partially,
//! but these fields have kept their offsets since Windows XP x64.

use core::arch::asm;

const TEB_CLIENT_ID_THREAD: usize = 0x48;
const TEB_PEB: usize = 0x60;
const PEB_LDR: usize = 0x18;
const LDR_IN_LOAD_ORDER_MODULE_LIST: usize = 0x10;
const ENTRY_DLL_BASE: usize = 0x30;
const ENTRY_BASE_DLL_NAME: usize = 0x58;

/// The ID of the calling thread, read from its thread environment block.
pub fn current_thread_id() -> u32 {
    let id: u64;
    // SAFETY: gs points at the calling thread's TEB on 64-bit Windows, and the TEB holds the thread's client ID
    // at this offset for the thread's whole life.
    unsafe {
        asm!("mov {}, gs:[{}]", out(reg) id, const TEB_CLIENT_ID_THREAD, options(nostack, readonly, preserves_flags))
    };
    id as u32
}

/// Returns the base address of the loaded module whose file name equals `name`, ignoring ASCII case.
///
/// # Safety
///
/// The loader must not be changing its module list while this runs:
/// call it during initialisation, not concurrently with loading or unloading modules.
/// ntdll, the module sidestep looks up, is never unloaded, so its entry stays valid.
pub unsafe fn find_module(name: &str) -> Option<u64> {
    let peb: usize;
    // SAFETY: as in `current_thread_id`; the TEB holds the PEB pointer at this offset.
    unsafe { asm!("mov {}, gs:[{}]", out(reg) peb, const TEB_PEB, options(nostack, readonly, preserves_flags)) };
    // SAFETY: the PEB and the loader data it points to live for the whole process.
    // The caller guarantees the module list is not being changed.
    unsafe {
        // The loader's structures are in mapped memory, so these offsets never wrap.
        let ldr = *(peb.wrapping_add(PEB_LDR) as *const usize);
        let head = ldr.wrapping_add(LDR_IN_LOAD_ORDER_MODULE_LIST);
        let mut link = *(head as *const usize);
        while link != head {
            let name_bytes = *(link.wrapping_add(ENTRY_BASE_DLL_NAME) as *const u16);
            let name_buffer = *(link.wrapping_add(ENTRY_BASE_DLL_NAME + 8) as *const *const u16);
            let entry_name = core::slice::from_raw_parts(name_buffer, usize::from(name_bytes / 2));
            if eq_ignore_ascii_case(entry_name, name) {
                return Some(*(link.wrapping_add(ENTRY_DLL_BASE) as *const u64));
            }
            link = *(link as *const usize);
        }
    }
    None
}

fn eq_ignore_ascii_case(wide: &[u16], name: &str) -> bool {
    wide.len() == name.len()
        && wide
            .iter()
            .zip(name.bytes())
            .all(|(&unit, byte)| u8::try_from(unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(&byte)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ntdll_and_kernel32() {
        // SAFETY: no other test loads or unloads modules.
        let ntdll = unsafe { find_module("ntdll.dll") }.expect("ntdll is always loaded");
        // SAFETY: as above.
        let kernel32 = unsafe { find_module("KERNEL32.DLL") }.expect("kernel32 is loaded in every Rust test process");
        assert_ne!(ntdll, kernel32);
        // SAFETY: a module base points at its DOS header.
        assert_eq!(unsafe { *(ntdll as *const [u8; 2]) }, *b"MZ");
    }

    #[test]
    fn misses_unknown_modules() {
        // SAFETY: as above.
        assert_eq!(unsafe { find_module("no-such-module.dll") }, None);
    }

    #[test]
    fn reads_the_current_thread_id() {
        assert_ne!(current_thread_id(), 0);
    }
}
