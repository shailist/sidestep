//! The shared instance, transactions, plans and commits.

use crate::arch::{Architecture, JumpTarget, PatchBytes, PatchShape};
use crate::detour::{Detour, HookRecord, HookSlot};
use crate::function::Function;
use crate::memory::{Memory, MemoryRequest};
use crate::os::{RegionState, SystemCalls};
use crate::patch::{PatchWrite, ThreadMove, ThreadSafety};
use crate::{AddressRange, Displacement, Error, ErrorKind, Result};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

/// The state that every transaction shares: the architecture, the system-call strategy and the memory strategy.
///
/// Create one and keep it for as long as hooks are installed, normally in a `static`.
/// Dropping it while hooks are installed leaves their memory allocated.
pub struct Sidestep {
    architecture: &'static dyn Architecture,
    system: Box<dyn SystemCalls + Send + Sync>,
    memory: Box<dyn Memory>,
}

impl Sidestep {
    /// Creates an instance from its strategies.
    pub fn new(
        architecture: &'static dyn Architecture,
        system: impl SystemCalls + Send + Sync + 'static,
        memory: impl Memory + 'static,
    ) -> Self {
        Sidestep {
            architecture,
            system: Box::new(system),
            memory: Box::new(memory),
        }
    }

    /// Starts an empty transaction.
    pub fn transaction(&self) -> Transaction<'_> {
        Transaction {
            sidestep: self,
            operations: Vec::new(),
        }
    }

    /// The system-call strategy.
    pub fn system(&self) -> &dyn SystemCalls {
        &*self.system
    }
}

/// A set of operations that are planned together and committed together.
pub struct Transaction<'s> {
    sidestep: &'s Sidestep,
    operations: Vec<Operation>,
}

enum Operation {
    Install(Install),
    Remove(&'static HookSlot),
}

struct Install {
    slot: &'static HookSlot,
    target: u64,
    detour: u64,
    options: InstallOptions,
}

/// Options for one install, set through the builder that [`Transaction::install`] returns.
pub struct InstallOptions {
    patch_shape: Option<Box<dyn PatchShape>>,
    max_jumps_followed: usize,
    allow_inner_calls: bool,
}

impl InstallOptions {
    /// Uses `shape` for this hook's patch instead of the architecture's default.
    pub fn patch_shape(&mut self, shape: impl PatchShape + 'static) -> &mut Self {
        self.patch_shape = Some(Box::new(shape));
        self
    }

    /// Follows at most `count` jumps from the given target before hooking; 0 hooks the given address itself.
    /// The default is 16.
    pub fn max_jumps_followed(&mut self, count: usize) -> &mut Self {
        self.max_jumps_followed = count;
        self
    }

    /// Accepts a target whose overwritten bytes contain a call that is not their last instruction.
    ///
    /// Planning refuses such targets by default with [`ErrorKind::InnerCall`]:
    /// a thread inside the callee when the patch is written returns into the middle of the patch.
    /// Use this only when no thread can be inside the callee during the commit.
    pub fn allow_inner_calls(&mut self) -> &mut Self {
        self.allow_inner_calls = true;
        self
    }
}

impl<'s> Transaction<'s> {
    /// Adds the install of `detour` on `target`, calling `function` in its place.
    ///
    /// Returns the hook's options, which default to the architecture's patch shape and following up to 16 jumps.
    ///
    /// # Safety
    ///
    /// `target` must be the entry of a function that the patch can overwrite while the hook is installed,
    /// and `function` must be safe to call wherever `target` is called.
    pub unsafe fn install<F: Function>(
        &mut self,
        detour: &'static Detour<F>,
        target: F,
        function: F,
    ) -> Result<&mut InstallOptions> {
        // SAFETY: forwarded from the caller.
        unsafe { self.install_at(detour, target.to_address(), function) }
    }

    /// Like [`Transaction::install`], with the target given as an address.
    ///
    /// # Safety
    ///
    /// As for [`Transaction::install`]; the code at `target` must also follow `F`'s signature.
    pub unsafe fn install_at<F: Function>(
        &mut self,
        detour: &'static Detour<F>,
        target: u64,
        function: F,
    ) -> Result<&mut InstallOptions> {
        if target == 0 {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        let options = InstallOptions {
            patch_shape: None,
            max_jumps_followed: 16,
            allow_inner_calls: false,
        };
        let install = Install {
            slot: detour.slot(),
            target,
            detour: function.to_address(),
            options,
        };
        self.operations.push(Operation::Install(install));
        match self.operations.last_mut() {
            Some(Operation::Install(install)) => Ok(&mut install.options),
            _ => unreachable!("an install was just pushed"),
        }
    }

    /// Adds the removal of an installed detour.
    pub fn remove<F: Function>(&mut self, detour: &'static Detour<F>) {
        self.operations.push(Operation::Remove(detour.slot()));
    }

    /// Plans every operation and allocates everything the commit needs.
    ///
    /// Nothing that other threads can observe changes until the plan is committed.
    pub fn prepare(self) -> Result<Plan<'s>> {
        let sidestep = self.sidestep;
        let mut planned = Vec::with_capacity(self.operations.len());
        let mut writes = Vec::with_capacity(self.operations.len());
        let mut moves = Vec::new();
        for operation in self.operations {
            match operation {
                Operation::Install(install) => {
                    let (step, write) = plan_install(sidestep, install, &mut moves)?;
                    planned.push(step);
                    writes.push(write);
                }
                Operation::Remove(slot) => {
                    let (step, write) = plan_remove(slot)?;
                    planned.push(step);
                    writes.push(write);
                }
            }
        }
        reject_overlapping_writes(&writes)?;
        Ok(Plan {
            sidestep,
            steps: planned,
            writes,
            moves,
        })
    }
}

/// A prepared transaction: every decision made and every resource allocated, with nothing yet written.
pub struct Plan<'s> {
    sidestep: &'s Sidestep,
    steps: Vec<Step>,
    writes: Vec<PatchWrite>,
    moves: Vec<ThreadMove>,
}

enum Step {
    Install {
        slot: &'static HookSlot,
        trampoline: u64,
        detour: u64,
        switch: u64,
        record: Box<HookRecord>,
    },
    Remove {
        slot: &'static HookSlot,
    },
}

/// Serializes commits across every instance in this copy of the library.
///
/// A write makes its page writable, writes, and restores the protection it found.
/// Two commits patching targets in one page at the same time could otherwise interleave:
/// the second would record the first's temporary protection as the one to restore,
/// or the first would restore its page to read-only while the second is still writing to it.
/// The lock is taken before a protocol stops or gates any thread, so no stopped thread can hold it.
static COMMIT_LOCK: spin::Mutex<()> = spin::Mutex::new(());

/// A failed commit.
pub struct CommitError<'s> {
    /// What went wrong.
    pub error: Error,
    /// The plan, if it is still valid, so the caller can commit it again, for example under another protocol.
    /// `None` when the targets changed since planning or the process was left partly patched.
    pub plan: Option<Plan<'s>>,
}

impl core::fmt::Debug for CommitError<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommitError")
            .field("error", &self.error)
            .field("plan_returned", &self.plan.is_some())
            .finish()
    }
}

impl<'s> Plan<'s> {
    /// The writes the commit will make, in order.
    pub fn writes(&self) -> &[PatchWrite] {
        &self.writes
    }

    /// Writes every patch under `protocol`, all or nothing.
    // The error is large because it can carry the plan back, and it is returned at most once per commit.
    #[allow(clippy::result_large_err)]
    pub fn commit(self, protocol: &dyn ThreadSafety) -> core::result::Result<(), CommitError<'s>> {
        if let Err(error) = self.claim_slots() {
            return Err(CommitError {
                error,
                plan: Some(self),
            });
        }
        let result = {
            let _serialized = COMMIT_LOCK.lock();
            // SAFETY: every write replaces whole instructions with a jump planned for them (or restores them),
            // and `moves` maps each overwritten instruction to its relocated copy.
            unsafe { protocol.apply(self.sidestep.system(), &self.writes, &self.moves) }
        };
        match result {
            Ok(()) => {
                self.publish();
                Ok(())
            }
            Err(error) => {
                self.release_slots();
                let still_valid = !matches!(error.kind(), ErrorKind::TargetChanged | ErrorKind::PartiallyApplied);
                Err(CommitError {
                    error,
                    plan: still_valid.then_some(self),
                })
            }
        }
    }

    /// Moves every slot into its committing state, and makes installs callable through `original` before any patch exists.
    fn claim_slots(&self) -> Result<()> {
        for (index, step) in self.steps.iter().enumerate() {
            let claimed = match step {
                Step::Install {
                    slot,
                    trampoline,
                    detour,
                    switch,
                    ..
                } => slot.transition(HookSlot::EMPTY, HookSlot::COMMITTING).inspect(|()| {
                    slot.original.store(*trampoline, Ordering::Release);
                    slot.detour.store(*detour, Ordering::Release);
                    slot.switch.store(*switch, Ordering::Release);
                }),
                Step::Remove { slot } => slot.transition(HookSlot::INSTALLED, HookSlot::REMOVING),
            };
            if let Err(error) = claimed {
                Self::release(&self.steps[..index]);
                return Err(error);
            }
        }
        Ok(())
    }

    fn release_slots(&self) {
        Self::release(&self.steps);
    }

    fn release(steps: &[Step]) {
        for step in steps {
            match step {
                Step::Install { slot, .. } => slot.state.store(HookSlot::EMPTY, Ordering::Release),
                Step::Remove { slot } => slot.state.store(HookSlot::INSTALLED, Ordering::Release),
            }
        }
    }

    fn publish(self) {
        for step in self.steps {
            match step {
                Step::Install { slot, record, .. } => {
                    slot.record.store(Box::into_raw(record), Ordering::Release);
                    slot.state.store(HookSlot::INSTALLED, Ordering::Release);
                }
                Step::Remove { slot } => slot.state.store(HookSlot::EMPTY, Ordering::Release),
            }
        }
    }
}

/// Fails if two writes touch the same byte, for example two installs on one target in the same transaction.
fn reject_overlapping_writes(writes: &[PatchWrite]) -> Result<()> {
    let range = |write: &PatchWrite| AddressRange {
        start: write.address,
        end: write.address + write.new.len() as u64,
    };
    for (index, write) in writes.iter().enumerate() {
        if writes[index + 1..]
            .iter()
            .any(|other| range(write).overlaps(&range(other)))
        {
            return Err(Error::new(ErrorKind::InvalidArgument).at(write.address));
        }
    }
    Ok(())
}

/// How many bytes of a target are read for planning.
const CODE_READ_LEN: usize = 64;

/// Reads up to `len` bytes at `address`, stopping at the first byte that is not committed and readable.
fn read_code(system: &dyn SystemCalls, address: u64, len: usize) -> Result<Vec<u8>> {
    let mut code = Vec::with_capacity(len);
    let mut next = address;
    while code.len() < len {
        let region = system.query(next)?;
        if region.state != RegionState::Committed || !region.protection.is_readable() {
            break;
        }
        let available = (region.range.end - next).min((len - code.len()) as u64) as usize;
        for offset in 0..available {
            // SAFETY: the byte is in a committed, readable region.
            code.push(unsafe { core::ptr::read_volatile((next as *const u8).add(offset)) });
        }
        next += available as u64;
    }
    if code.is_empty() {
        return Err(Error::new(ErrorKind::InvalidArgument).at(address));
    }
    Ok(code)
}

fn read_u64(system: &dyn SystemCalls, address: u64) -> Result<u64> {
    let bytes = read_code(system, address, 8)?;
    let bytes: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::new(ErrorKind::InvalidArgument).at(address))?;
    Ok(u64::from_le_bytes(bytes))
}

/// Follows unconditional jumps from `target`, at most `max_jumps` of them.
fn resolve_target(sidestep: &Sidestep, target: u64, max_jumps: usize) -> Result<u64> {
    let mut address = target;
    for _ in 0..max_jumps {
        let code = read_code(sidestep.system(), address, sidestep.architecture.max_instruction_len())?;
        address = match sidestep.architecture.follow_jump(&code, address) {
            None => return Ok(address),
            Some(JumpTarget::Direct(next)) => next,
            Some(JumpTarget::Indirect { slot }) => read_u64(sidestep.system(), slot)?,
        };
    }
    Ok(address)
}

/// Shrinks `window` to the addresses from which every reference can be reached with a 32-bit displacement.
fn restrict_to_references(window: AddressRange, references: &[u64]) -> Option<AddressRange> {
    // The margin covers the distance between the start of the memory and the end of any relocated instruction in it.
    const MARGIN: u64 = 0x1_0000;
    references.iter().try_fold(window, |window, &reference| {
        let reach = Displacement::Rel32.window(reference);
        let reach = AddressRange::new(reach.start.saturating_add(MARGIN), reach.end.saturating_sub(MARGIN))?;
        window.intersection(&reach)
    })
}

fn plan_install(sidestep: &Sidestep, install: Install, moves: &mut Vec<ThreadMove>) -> Result<(Step, PatchWrite)> {
    let Install {
        slot,
        target,
        detour,
        options,
    } = install;
    if slot.state.load(Ordering::Acquire) != HookSlot::EMPTY {
        return Err(Error::new(ErrorKind::HookState).at(target));
    }
    let architecture = sidestep.architecture;
    let system = sidestep.system();
    let shape: &dyn PatchShape = options
        .patch_shape
        .as_deref()
        .unwrap_or(architecture.default_patch_shape());

    let target = resolve_target(sidestep, target, options.max_jumps_followed)?;
    let code = read_code(system, target, CODE_READ_LEN)?;
    let analysis = architecture.analyze(&code, target, shape.patch_len())?;
    if let Some(&call) = analysis.inner_calls.first()
        && !options.allow_inner_calls
    {
        return Err(Error::new(ErrorKind::InnerCall).at(call));
    }

    let window = restrict_to_references(shape.destination_window(target), &analysis.references)
        .ok_or(Error::new(ErrorKind::OutOfRange).at(target).in_strategy(shape.name()))?;
    let stub_len = architecture.stub_len();
    let request = MemoryRequest {
        window,
        near: target,
        code_len: stub_len.next_multiple_of(16) + architecture.relocated_len_bound(analysis.instruction_count),
        data_len: 8,
    };
    let allocation = sidestep.memory.allocate(system, &request)?;
    let stub = allocation.code;
    let trampoline = stub + stub_len.next_multiple_of(16) as u64;
    let switch = allocation.data;

    let relocated = architecture.relocate(&code, target, analysis.len, trampoline)?;
    if relocated.code.len() > architecture.relocated_len_bound(analysis.instruction_count) {
        return Err(Error::new(ErrorKind::Unrelocatable).at(target));
    }
    let mut stub_bytes = PatchBytes::new();
    architecture.encode_stub(stub, switch, &mut stub_bytes)?;
    // SAFETY: the stub and trampoline are fresh memory from the strategy; no thread can reach them before the commit.
    unsafe {
        sidestep.memory.write_code(system, stub, stub_bytes.as_slice())?;
        sidestep.memory.write_code(system, trampoline, &relocated.code)?;
        // The switch is in this hook's own data memory, which nothing reads before the commit.
        core::ptr::write_volatile(switch as *mut u64, detour);
    }

    let original_bytes = PatchBytes::from_slice(&code[..analysis.len])?;
    let mut patch_bytes = PatchBytes::new();
    shape.encode(target, stub, &mut patch_bytes)?;
    // Fill the rest of the last overwritten instruction with int3, so that nothing runs a fragment of it.
    while patch_bytes.len() < analysis.len {
        patch_bytes.extend(&[0xCC])?;
    }

    moves.extend(relocated.map.iter().map(|&(from, to)| ThreadMove {
        from: target + from as u64,
        to: trampoline + to as u64,
    }));
    let patch_first_instruction_len = architecture
        .analyze(patch_bytes.as_slice(), target, 1)?
        .first_instruction_len;
    let record = Box::new(HookRecord {
        target,
        trampoline,
        original_bytes,
        patch_bytes,
        patch_first_instruction_len,
    });
    let write = PatchWrite {
        address: target,
        expected: original_bytes,
        new: patch_bytes,
        first_instruction_len: analysis.first_instruction_len,
        equivalent_code: trampoline,
    };
    Ok((
        Step::Install {
            slot,
            trampoline,
            detour,
            switch,
            record,
        },
        write,
    ))
}

fn plan_remove(slot: &'static HookSlot) -> Result<(Step, PatchWrite)> {
    if slot.state.load(Ordering::Acquire) != HookSlot::INSTALLED {
        return Err(Error::new(ErrorKind::HookState));
    }
    let record = slot.record.load(Ordering::Acquire);
    // SAFETY: an installed slot holds a record, and records are never freed.
    let record = unsafe { record.as_ref() }.ok_or(Error::new(ErrorKind::HookState))?;
    let write = PatchWrite {
        address: record.target,
        expected: record.patch_bytes,
        new: record.original_bytes,
        first_instruction_len: record.patch_first_instruction_len,
        equivalent_code: record.trampoline,
    };
    Ok((Step::Remove { slot }, write))
}
