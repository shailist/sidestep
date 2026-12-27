//! A global allocator over a private heap, for programs that link sidestep's static library.

use super::{pe, peb};
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use sidestep_core::once::Once;

type RtlCreateHeap = unsafe extern "system" fn(
    flags: u32,
    base: *mut c_void,
    reserve_size: usize,
    commit_size: usize,
    lock: *mut c_void,
    parameters: *mut c_void,
) -> *mut c_void;
type RtlAllocateHeap = unsafe extern "system" fn(heap: *mut c_void, flags: u32, size: usize) -> *mut c_void;
type RtlFreeHeap = unsafe extern "system" fn(heap: *mut c_void, flags: u32, address: *mut c_void) -> u8;
type RtlReAllocateHeap =
    unsafe extern "system" fn(heap: *mut c_void, flags: u32, address: *mut c_void, size: usize) -> *mut c_void;

const HEAP_GROWABLE: u32 = 0x2;
const HEAP_ZERO_MEMORY: u32 = 0x8;
/// The alignment every heap block has on x64 (`MEMORY_ALLOCATION_ALIGNMENT`).
const HEAP_ALIGNMENT: usize = 16;

struct Heap {
    handle: *mut c_void,
    allocate: RtlAllocateHeap,
    free: RtlFreeHeap,
    reallocate: RtlReAllocateHeap,
}

// SAFETY: a heap created without `HEAP_NO_SERIALIZE` may be used from any thread.
unsafe impl Send for Heap {}
// SAFETY: as above.
unsafe impl Sync for Heap {}

/// A global allocator that takes memory from a heap of its own, created with ntdll's `RtlCreateHeap`.
///
/// Its locks are separate from the process heap's, which a thread that sidestep suspends may hold.
/// It finds ntdll through the PEB, as [`crate::NtdllExports`] does, and creates the heap on the first allocation.
/// That allocation has the same precondition as [`crate::NtdllExports::resolve`]:
/// no other thread may be loading or unloading modules.
/// In sidestep's static library the first allocation happens inside `sidestep_instance_create`.
/// If ntdll or its heap functions cannot be found, every allocation fails, and sidestep returns `NoMemory`.
///
/// ```ignore
/// #[global_allocator]
/// static HEAP: sidestep_windows::PrivateHeap = sidestep_windows::PrivateHeap::new();
/// ```
pub struct PrivateHeap {
    heap: Once<Option<Heap>>,
}

impl PrivateHeap {
    /// An allocator whose heap does not exist yet.
    pub const fn new() -> Self {
        PrivateHeap { heap: Once::new() }
    }

    fn heap(&self) -> Option<&Heap> {
        self.heap.get_or_init(create_heap).as_ref()
    }
}

impl Default for PrivateHeap {
    fn default() -> Self {
        PrivateHeap::new()
    }
}

fn create_heap() -> Option<Heap> {
    // SAFETY: `PrivateHeap` documents the precondition, which matches `find_module`'s; ntdll is never unloaded.
    let ntdll = unsafe { peb::find_module("ntdll.dll") }?;
    // SAFETY: `ntdll` is the base of the loaded ntdll image, and each export has the signature given to it.
    let (create, allocate, free, reallocate) = unsafe {
        (
            core::mem::transmute::<u64, RtlCreateHeap>(pe::find_export(ntdll, "RtlCreateHeap")?),
            core::mem::transmute::<u64, RtlAllocateHeap>(pe::find_export(ntdll, "RtlAllocateHeap")?),
            core::mem::transmute::<u64, RtlFreeHeap>(pe::find_export(ntdll, "RtlFreeHeap")?),
            core::mem::transmute::<u64, RtlReAllocateHeap>(pe::find_export(ntdll, "RtlReAllocateHeap")?),
        )
    };
    let null = core::ptr::null_mut();
    // SAFETY: a growable heap with default sizes, no caller-supplied memory, lock or parameters.
    let handle = unsafe { create(HEAP_GROWABLE, null, 0, 0, null, null) };
    if handle.is_null() {
        return None;
    }
    Some(Heap {
        handle,
        allocate,
        free,
        reallocate,
    })
}

impl Heap {
    fn allocate(&self, layout: Layout, flags: u32) -> *mut u8 {
        if layout.align() <= HEAP_ALIGNMENT {
            // SAFETY: `handle` is a live heap.
            return unsafe { (self.allocate)(self.handle, flags, layout.size()) }.cast();
        }
        // Over-allocate by the alignment, and keep the block's own address just before the aligned address.
        // The alignment is at least 32, so the gap before the aligned address always holds that pointer.
        let Some(size) = layout.size().checked_add(layout.align()) else {
            return core::ptr::null_mut();
        };
        // SAFETY: `handle` is a live heap.
        let block = unsafe { (self.allocate)(self.handle, flags, size) }.cast::<u8>();
        if block.is_null() {
            return block;
        }
        let padding = layout.align().wrapping_sub(block as usize & layout.align().wrapping_sub(1));
        // SAFETY: `padding` is between 16 and the alignment,
        // so the aligned address and the pointer before it stay inside the block,
        // and the block's size leaves `layout.size()` bytes after the aligned address.
        unsafe {
            let aligned = block.add(padding);
            aligned.cast::<*mut u8>().sub(1).write(block);
            aligned
        }
    }

    /// # Safety
    ///
    /// `address` must have come from `allocate` with the same layout's alignment.
    unsafe fn free(&self, address: *mut u8, layout: Layout) {
        let block = if layout.align() <= HEAP_ALIGNMENT {
            address
        } else {
            // SAFETY: `allocate` stored the block's address just before the aligned address.
            unsafe { address.cast::<*mut u8>().sub(1).read() }
        };
        // SAFETY: `block` is a live block of this heap.
        unsafe { (self.free)(self.handle, 0, block.cast()) };
    }
}

// SAFETY: blocks come from a serialized Windows heap and are aligned as `Layout` asks;
// a failure returns null, as `GlobalAlloc` requires.
unsafe impl GlobalAlloc for PrivateHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.heap()
            .map_or(core::ptr::null_mut(), |heap| heap.allocate(layout, 0))
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.heap()
            .map_or(core::ptr::null_mut(), |heap| heap.allocate(layout, HEAP_ZERO_MEMORY))
    }

    unsafe fn dealloc(&self, address: *mut u8, layout: Layout) {
        if let Some(heap) = self.heap() {
            // SAFETY: `GlobalAlloc` callers pass a block this allocator returned, with its layout.
            unsafe { heap.free(address, layout) };
        }
    }

    unsafe fn realloc(&self, address: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let Some(heap) = self.heap() else {
            return core::ptr::null_mut();
        };
        if layout.align() <= HEAP_ALIGNMENT {
            // SAFETY: `address` is a live block of this heap, allocated without extra alignment.
            return unsafe { (heap.reallocate)(heap.handle, 0, address.cast(), new_size) }.cast();
        }
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return core::ptr::null_mut();
        };
        let new_address = heap.allocate(new_layout, 0);
        if !new_address.is_null() {
            // SAFETY: both blocks are live, distinct, and at least as long as the shorter size.
            unsafe {
                core::ptr::copy_nonoverlapping(address, new_address, layout.size().min(new_size));
                heap.free(address, layout);
            }
        }
        new_address
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_frees_and_reallocates_at_every_alignment() {
        let heap = PrivateHeap::new();
        for align in [1, 8, 16, 32, 64, 4096] {
            let layout = Layout::from_size_align(100, align).unwrap();
            // SAFETY: the layout has a non-zero size; each block is freed once, with its layout.
            unsafe {
                let block = heap.alloc_zeroed(layout);
                assert!(!block.is_null());
                assert_eq!(block as usize % align, 0);
                assert!(core::slice::from_raw_parts(block, 100).iter().all(|&byte| byte == 0));
                block.write_bytes(0xAB, 100);
                let grown = heap.realloc(block, layout, 5000);
                assert!(!grown.is_null());
                assert_eq!(grown as usize % align, 0);
                assert!(core::slice::from_raw_parts(grown, 100).iter().all(|&byte| byte == 0xAB));
                heap.dealloc(grown, Layout::from_size_align(5000, align).unwrap());
            }
        }
    }

    #[test]
    fn reports_an_impossible_allocation_as_null() {
        let heap = PrivateHeap::new();
        let layout = Layout::from_size_align(isize::MAX as usize - 4096, 4096).unwrap();
        // SAFETY: the layout has a non-zero size.
        assert!(unsafe { heap.alloc(layout) }.is_null());
    }
}
