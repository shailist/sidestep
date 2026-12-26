//! The typed handle of a detour hook.

use crate::arch::PatchBytes;
use crate::function::Function;
use crate::{Error, ErrorKind, Result};
use core::marker::PhantomData;
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU64, Ordering};

/// A detour hook on a function of type `F`, usually kept in a `static`.
///
/// Install it through a [`crate::Transaction`].
/// Once it is installed, [`Detour::original`] calls the hooked function's original code,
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

    /// The original code of the hooked function.
    ///
    /// It stays callable after the hook is removed, because the trampoline stays allocated.
    ///
    /// # Panics
    ///
    /// Panics if the detour has never been installed.
    /// A detour function only runs once its hook is installed, so calling this from one never panics.
    pub fn original(&self) -> F {
        self.try_original()
            .expect("Detour::original called on a detour that was never installed")
    }

    /// The original code of the hooked function, or `None` if the detour has never been installed.
    pub fn try_original(&self) -> Option<F> {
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
        self.slot.set_switch(&self.slot.original)
    }

    /// Makes calls to the target run the detour again after [`Detour::pause`].
    ///
    /// Fails with [`ErrorKind::HookState`] if the detour is not installed.
    pub fn resume(&self) -> Result<()> {
        self.slot.set_switch(&self.slot.detour)
    }

    /// Returns whether the detour is installed.
    pub fn is_installed(&self) -> bool {
        self.slot.state.load(Ordering::Acquire) == HookSlot::INSTALLED
    }

    /// Returns whether the detour is installed and paused.
    pub fn is_paused(&self) -> bool {
        self.is_installed() && self.slot.switch_value() == self.slot.original.load(Ordering::Acquire)
    }

    pub(crate) fn slot(&'static self) -> &'static HookSlot {
        &self.slot
    }
}

impl<F: Function> Default for Detour<F> {
    fn default() -> Self {
        Detour::new()
    }
}

/// What removing an installed hook needs to know.
#[derive(Debug)]
pub(crate) struct HookRecord {
    pub target: u64,
    pub trampoline: u64,
    pub original_bytes: PatchBytes,
    pub patch_bytes: PatchBytes,
    pub patch_first_instruction_len: usize,
}

/// The untyped state of a detour, shared with transactions.
pub(crate) struct HookSlot {
    pub state: AtomicU8,
    /// The trampoline's address, or 0 before the first install.
    pub original: AtomicU64,
    /// The detour function's address.
    pub detour: AtomicU64,
    /// The address of the stub's switch, or 0 before the first install.
    pub switch: AtomicU64,
    /// The installed hook's record, owned by the slot; leaked when replaced, like the memory it describes.
    pub record: AtomicPtr<HookRecord>,
}

impl HookSlot {
    pub const EMPTY: u8 = 0;
    pub const COMMITTING: u8 = 1;
    pub const INSTALLED: u8 = 2;
    pub const REMOVING: u8 = 3;

    const fn new() -> Self {
        HookSlot {
            state: AtomicU8::new(Self::EMPTY),
            original: AtomicU64::new(0),
            detour: AtomicU64::new(0),
            switch: AtomicU64::new(0),
            record: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    /// Moves the state from `from` to `to`, or fails with [`ErrorKind::HookState`].
    pub fn transition(&self, from: u8, to: u8) -> Result<()> {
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
