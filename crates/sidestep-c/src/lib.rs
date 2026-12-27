//! The static library that C and C++ programs link: sidestep's C interface,
//! with a global allocator over a private heap and a panic handler that ends the process.
//!
//! sidestep never panics, so the panic handler is a last resort.
//! Until sidestep has its own x64 decoder, iced-x86's internal checks can still reach it.

#![no_std]

// The functions of the C interface; nothing here calls them, so the crate must be named to be linked.
use sidestep_ffi as _;

#[global_allocator]
static HEAP: sidestep::PrivateHeap = sidestep::PrivateHeap::new();

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // `__fastfail(FAST_FAIL_FATAL_APP_EXIT)`, which is how Rust's own `abort` ends a process on Windows.
    // It raises a non-continuable exception that no handler in the process sees, so nothing unwinds.
    // SAFETY: `int 0x29` ends the process and does not return.
    unsafe { core::arch::asm!("int 0x29", in("ecx") 7, options(noreturn, nostack)) }
}
