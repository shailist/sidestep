//! The typed handle of a detour hook.

use crate::arch::PatchBytes;
use crate::function::Function;
use crate::{Error, ErrorKind, Result};
use core::marker::PhantomData;
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU64, Ordering};

/// A detour hook on a function of type `F`, usually kept in a `static`.
///
/// Install it through a [`crate::Transaction`].
/// Once it is installed, [`Detour::original`] gives the hooked function's original code,
/// and [`Detour::pause`] and [`Detour::resume`] switch the hook off and on without patching anything.
///
/// ```ignore
/// static CREATE_FILE: Detour<CreateFileWFn> = Detour::new();
/// ```
pub struct Detour<F: Function> {
    slot: HookSlot,
    function: PhantomData<F>,
}

impl<F: Function> Detour<F> {
    /// A detour that is not installed.
    pub const fn new() -> Self {
        Detour {
            slot: HookSlot::new(),
            function: PhantomData,
        }
    }

    /// The original code of the hooked function, or `None` if the detour has never been installed.
    ///
    /// It stays callable after the hook is removed, because the trampoline stays allocated.
    /// A detour function only runs once its hook is installed, so inside one this is always `Some`.
    pub fn original(&self) -> Option<F> {
        match self.slot.original.load(Ordering::Acquire) {
            0 => None,
            // SAFETY: a non-zero value is a trampoline built for a target of type `F`.
            address => Some(unsafe { F::from_address(address) }),
        }
    }

    /// Makes calls to the target run the original code, with one atomic write to the stub's switch.
    ///
    /// Fails with [`ErrorKind::HookState`] if the detour is not installed.
    pub fn pause(&self) -> Result<()> {
        self.slot.pause()
    }

    /// Makes calls to the target run the detour again after [`Detour::pause`].
    ///
    /// Fails with [`ErrorKind::HookState`] if the detour is not installed.
    pub fn resume(&self) -> Result<()> {
        self.slot.resume()
    }

    /// Returns whether the detour is installed.
    pub fn is_installed(&self) -> bool {
        self.slot.is_installed()
    }

    /// Returns whether the detour is installed and paused.
    pub fn is_paused(&self) -> bool {
        self.slot.is_paused()
    }
}

impl<F: Function> crate::transaction::sealed::Hook for Detour<F> {
    fn slot(&'static self) -> &'static HookSlot {
        &self.slot
    }
}

impl<F: Function> crate::transaction::Hook for Detour<F> {}

impl<F: Function> Default for Detour<F> {
    fn default() -> Self {
        Detour::new()
    }
}

/// What removing an installed hook needs to know.
pub(crate) struct HookRecord {
    pub target: u64,
    pub stub: u64,
    pub trampoline: u64,
    pub original_bytes: PatchBytes,
    pub patch_bytes: PatchBytes,
    pub patch_first_instruction_len: usize,
    /// The patch shape's extra area, such as a padding jump, which removal restores.
    pub extra: Option<ExtraRecord>,
    /// Whatever the hook's code points at, such as a context hook's closure.
    /// Records are never freed, so it outlives every thread that may still run that code.
    #[allow(dead_code, reason = "owned only to keep it alive")]
    pub keep_alive: Option<alloc::boxed::Box<dyn Send + Sync>>,
}

/// The bytes a hook wrote to its patch shape's extra area.
pub(crate) struct ExtraRecord {
    pub address: u64,
    pub original: PatchBytes,
    pub written: PatchBytes,
}

/// The untyped state of a hook, shared with transactions.
///
/// It is public only because the trait that seals [`crate::Hook`] names it; it has no public methods or fields.
#[doc(hidden)]
pub struct HookSlot {
    pub(crate) state: AtomicU8,
    /// The trampoline's address, or 0 before the first install.
    pub(crate) original: AtomicU64,
    /// Where the stub goes while the hook is active: the detour function, or a context hook's entry code.
    pub(crate) detour: AtomicU64,
    /// The address of the stub's switch, or 0 before the first install.
    pub(crate) switch: AtomicU64,
    /// The installed hook's record, owned by the slot; leaked when replaced, like the memory it describes.
    pub(crate) record: AtomicPtr<HookRecord>,
}

impl HookSlot {
    pub(crate) const EMPTY: u8 = 0;
    pub(crate) const COMMITTING: u8 = 1;
    pub(crate) const INSTALLED: u8 = 2;
    pub(crate) const REMOVING: u8 = 3;

    /// Every field starts at zero, so zero-initialised memory holds an empty slot.
    /// The C interface relies on this: its hook handles are zeroed storage that the caller owns.
    pub(crate) const fn new() -> Self {
        HookSlot {
            state: AtomicU8::new(Self::EMPTY),
            original: AtomicU64::new(0),
            detour: AtomicU64::new(0),
            switch: AtomicU64::new(0),
            record: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    /// Moves the state from `from` to `to`, or fails with [`ErrorKind::HookState`].
    pub(crate) fn transition(&self, from: u8, to: u8) -> Result<()> {
        self.state
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| Error::new(ErrorKind::HookState))
    }

    fn switch_cell(&self) -> Option<&AtomicU64> {
        match self.switch.load(Ordering::Acquire) {
            0 => None,
            // SAFETY: a non-zero value is the address of an 8-byte-aligned switch in memory that is never freed.
            address => Some(unsafe { AtomicU64::from_ptr(address as *mut u64) }),
        }
    }

    pub(crate) fn is_installed(&self) -> bool {
        self.state.load(Ordering::Acquire) == Self::INSTALLED
    }

    pub(crate) fn is_paused(&self) -> bool {
        self.is_installed() && self.switch_value() == self.original.load(Ordering::Acquire)
    }

    pub(crate) fn pause(&self) -> Result<()> {
        self.set_switch(&self.original)
    }

    pub(crate) fn resume(&self) -> Result<()> {
        self.set_switch(&self.detour)
    }

    fn switch_value(&self) -> u64 {
        self.switch_cell().map_or(0, |cell| cell.load(Ordering::Acquire))
    }

    fn set_switch(&self, value: &AtomicU64) -> Result<()> {
        if self.state.load(Ordering::Acquire) != Self::INSTALLED {
            return Err(Error::new(ErrorKind::HookState));
        }
        let cell = self.switch_cell().ok_or(Error::new(ErrorKind::HookState))?;
        cell.store(value.load(Ordering::Acquire), Ordering::Release);
        Ok(())
    }
}
