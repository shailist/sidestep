//! The shared instance, transactions, plans and commits.

use crate::arch::{
    Architecture, ContextEntryRequest, FunctionTable, HookCode, JumpTarget, PatchBytes, PatchShape, ShapeRequest,
};
use crate::branches::check_branches;
use crate::context::{ContextFunction, ContextHook};
use crate::detour::{Detour, ExtraRecord, HookRecord, HookSlot};
use crate::fallible;
use crate::function::Function;
use crate::memory::{Memory, MemoryRequest};
use crate::os::{SystemCalls, read_memory};
use crate::patch::{CheckContext, PatchWrite, ThreadMove, ThreadSafety};
use crate::{AddressRange, Displacement, Error, ErrorKind, Result};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::AtomicPtr;
use core::sync::atomic::Ordering;

/// A hook handle that a transaction can install and remove: a [`Detour`] or a [`ContextHook`].
pub trait Hook: sealed::Hook {}

pub(crate) mod sealed {
    use crate::detour::HookSlot;

    /// Gives transactions the untyped state behind a hook handle, without making it part of the public interface.
    pub trait Hook {
        fn slot(&'static self) -> &'static HookSlot;
    }
}

/// The state that every transaction shares: the architecture, the function table,
/// the system-call strategy and the memory strategy.
///
/// Create one and keep it for as long as hooks are installed, normally in a `static`.
/// Dropping it while hooks are installed leaves their memory allocated.
pub struct Sidestep {
    architecture: &'static dyn Architecture,
    functions: &'static dyn FunctionTable,
    system: Box<dyn SystemCalls + Send + Sync>,
    memory: Box<dyn Memory>,
}

impl Sidestep {
    /// Creates an instance from its strategies.
    ///
    /// `functions` tells where functions are:
    /// planning uses it to check the branches of each target's function and to find padding.
    pub fn new(
        architecture: &'static dyn Architecture,
        functions: &'static dyn FunctionTable,
        system: impl SystemCalls + Send + Sync + 'static,
        memory: impl Memory + 'static,
    ) -> Result<Self> {
        Ok(Sidestep {
            architecture,
            functions,
            system: fallible::boxed(system)?,
            memory: fallible::boxed(memory)?,
        })
    }

    /// The architecture.
    pub fn architecture(&self) -> &'static dyn Architecture {
        self.architecture
    }

    /// The function table.
    pub fn functions(&self) -> &'static dyn FunctionTable {
        self.functions
    }

    /// What a protocol's [`ThreadSafety::check`] receives for this instance.
    pub fn check_context(&self) -> CheckContext<'_> {
        CheckContext {
            architecture: self.architecture,
            system: self.system(),
            functions: self.functions,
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
    kind: InstallKind,
}

enum InstallKind {
    Detour { function: u64, options: InstallOptions },
    Context(ContextHookOptions),
}

/// Options for one install, set through the builder that [`Transaction::install`] returns.
pub struct InstallOptions {
    patch_shape: Option<&'static dyn PatchShape>,
    patch_shape_address: Option<u64>,
    max_jumps_followed: usize,
    allow_inner_calls: bool,
    allow_unchecked_branches: bool,
    /// Where the commit also stores the trampoline's address, or 0.
    original_location: usize,
}

impl InstallOptions {
    fn new(max_jumps_followed: usize) -> Self {
        InstallOptions {
            patch_shape: None,
            patch_shape_address: None,
            max_jumps_followed,
            allow_inner_calls: false,
            allow_unchecked_branches: false,
            original_location: 0,
        }
    }

    /// Uses `shape` for this hook's patch instead of the architecture's default.
    pub fn patch_shape(&mut self, shape: &'static dyn PatchShape) -> &mut Self {
        self.patch_shape = Some(shape);
        self
    }

    /// Gives the patch shape an address to use, such as where `ShortJumpToPadding` puts its padding jump
    /// or where `IndirectSlot` puts its pointer slot.
    ///
    /// Planning fails with [`ErrorKind::InvalidArgument`] if the shape takes no address.
    ///
    /// # Safety
    ///
    /// The memory at `address` must stay mapped while the hook is installed,
    /// and only the patch may use it meanwhile: no code may run it, and no other code may read or write it.
    /// For a padding jump, `address` must hold bytes that no code runs, such as the `int3` padding between functions.
    pub unsafe fn patch_shape_address(&mut self, address: u64) -> &mut Self {
        self.patch_shape_address = Some(address);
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

    /// Accepts a target whose function's branches could not all be followed.
    ///
    /// Planning walks the code of the target's function and refuses the target with [`ErrorKind::BranchIntoPatch`]
    /// if a branch lands inside the bytes the patch overwrites.
    /// When the function table cannot bound the function, as for JIT code,
    /// or the walk meets a jump it cannot follow or bytes it cannot decode,
    /// planning refuses the target with [`ErrorKind::UncheckedBranches`] by default.
    /// Use this only when you know that no code jumps into the overwritten bytes.
    pub fn allow_unchecked_branches(&mut self) -> &mut Self {
        self.allow_unchecked_branches = true;
        self
    }

    /// Also stores the address of the original code at `location`, as [`Detour::original`] would return it.
    ///
    /// The commit stores it with release ordering when it claims the hook, before it writes any patch,
    /// so the detour function can call it as soon as the target is patched.
    /// A commit that fails may leave the address there; the code it points at stays allocated and callable.
    /// The C interface uses this for its `original` out-parameter.
    ///
    /// # Safety
    ///
    /// `location` must be null, or valid for pointer-sized atomic writes and aligned for them,
    /// until the plan holding this install is committed or dropped.
    /// No other code may write to it during that time.
    pub unsafe fn also_store_original_at(&mut self, location: *mut *mut c_void) -> &mut Self {
        self.original_location = location as usize;
        self
    }
}

/// Options for one context-hook install, set through the builder that [`Transaction::install_context_function`] returns.
pub struct ContextHookOptions {
    common: InstallOptions,
    function: u64,
    user_data: u64,
    save_vector_registers: bool,
    keep_alive: Option<Box<dyn Send + Sync>>,
}

impl ContextHookOptions {
    /// Uses `shape` for this hook's patch instead of the architecture's default.
    pub fn patch_shape(&mut self, shape: &'static dyn PatchShape) -> &mut Self {
        self.common.patch_shape(shape);
        self
    }

    /// Gives the patch shape an address to use; see [`InstallOptions::patch_shape_address`].
    ///
    /// # Safety
    ///
    /// As for [`InstallOptions::patch_shape_address`].
    pub unsafe fn patch_shape_address(&mut self, address: u64) -> &mut Self {
        // SAFETY: forwarded from the caller.
        unsafe { self.common.patch_shape_address(address) };
        self
    }

    /// Follows at most `count` jumps from the given target before hooking.
    /// The default is 0, because a context hook's target is an instruction, not a function.
    pub fn max_jumps_followed(&mut self, count: usize) -> &mut Self {
        self.common.max_jumps_followed(count);
        self
    }

    /// Accepts a target whose overwritten bytes contain a call that is not their last instruction;
    /// see [`InstallOptions::allow_inner_calls`].
    pub fn allow_inner_calls(&mut self) -> &mut Self {
        self.common.allow_inner_calls();
        self
    }

    /// Accepts a target whose function's branches could not all be followed;
    /// see [`InstallOptions::allow_unchecked_branches`].
    pub fn allow_unchecked_branches(&mut self) -> &mut Self {
        self.common.allow_unchecked_branches();
        self
    }

    /// Leaves the vector registers out of the saved state, which makes each call to the callback cheaper.
    ///
    /// By default the entry code saves and restores all vector state the OS enables,
    /// because compiled code may change vector registers that the interrupted code still holds values in.
    /// Use this only if the callback, and everything it calls, leaves every vector register unchanged.
    pub fn without_vector_registers(&mut self) -> &mut Self {
        self.save_vector_registers = false;
        self
    }

    /// Keeps `value` alive for as long as the hook's code may run, which is the rest of the process's life
    /// once the hook is committed.
    /// If the hook is never committed, `value` is dropped with the transaction or the plan.
    ///
    /// Use it for whatever the user-data pointer points at, such as a boxed closure.
    pub fn keep_alive(&mut self, value: Box<dyn Send + Sync>) -> &mut Self {
        self.keep_alive = Some(value);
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
        let kind = InstallKind::Detour {
            function: function.to_address(),
            options: InstallOptions::new(16),
        };
        match self.push_install(sealed::Hook::slot(detour), target, kind)? {
            InstallKind::Detour { options, .. } => Ok(options),
            InstallKind::Context(_) => Err(Error::new(ErrorKind::InvalidArgument)),
        }
    }

    /// Adds the install of `hook` on the instruction at `target`, calling `function` with `user_data` there.
    ///
    /// Returns the hook's options, which default to the architecture's patch shape,
    /// following no jumps, and saving the vector registers.
    ///
    /// # Safety
    ///
    /// `target` must be the start of an instruction that the patch can overwrite while the hook is installed,
    /// together with the instructions after it.
    /// No code outside those instructions may jump into them.
    /// `function` must be safe to call with the architecture's context structure and `user_data`,
    /// from any thread that reaches `target`, for as long as the hook may run.
    pub unsafe fn install_context_function(
        &mut self,
        hook: &'static ContextHook,
        target: u64,
        function: ContextFunction,
        user_data: *mut c_void,
    ) -> Result<&mut ContextHookOptions> {
        if target == 0 {
            return Err(Error::new(ErrorKind::InvalidArgument));
        }
        let kind = InstallKind::Context(ContextHookOptions {
            common: InstallOptions::new(0),
            function: function as usize as u64,
            user_data: user_data as u64,
            save_vector_registers: true,
            keep_alive: None,
        });
        match self.push_install(sealed::Hook::slot(hook), target, kind)? {
            InstallKind::Context(options) => Ok(options),
            InstallKind::Detour { .. } => Err(Error::new(ErrorKind::InvalidArgument)),
        }
    }

    /// Appends an install and returns its kind, for the caller to hand out its options.
    /// The callers' arms for a kind other than the one they pushed never run.
    fn push_install(&mut self, slot: &'static HookSlot, target: u64, kind: InstallKind) -> Result<&mut InstallKind> {
        fallible::push(&mut self.operations, Operation::Install(Install { slot, target, kind }))?;
        match self.operations.last_mut() {
            Some(Operation::Install(install)) => Ok(&mut install.kind),
            _ => Err(Error::new(ErrorKind::InvalidArgument)),
        }
    }

    /// Adds the removal of an installed hook.
    pub fn remove(&mut self, hook: &'static impl Hook) -> Result<()> {
        fallible::push(&mut self.operations, Operation::Remove(sealed::Hook::slot(hook)))
    }

    /// Plans every operation and allocates everything the commit needs.
    ///
    /// Nothing that other threads can observe changes until the plan is committed.
    pub fn prepare(self) -> Result<Plan<'s>> {
        let sidestep = self.sidestep;
        let mut planned = fallible::vec_with_capacity(self.operations.len())?;
        let mut writes = fallible::vec_with_capacity(self.operations.len())?;
        let mut moves = Vec::new();
        for operation in self.operations {
            let step = match operation {
                Operation::Install(install) => plan_install(sidestep, install, &mut writes, &mut moves)?,
                Operation::Remove(slot) => plan_remove(slot, &mut writes, &mut moves)?,
            };
            fallible::push(&mut planned, step)?;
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
        /// See [`InstallOptions::also_store_original_at`].
        original_location: usize,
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
        if let Err(error) = protocol.check(&self.sidestep.check_context(), &self.writes) {
            return Err(CommitError {
                error,
                plan: Some(self),
            });
        }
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
                match error.kind() {
                    ErrorKind::TargetChanged => Err(CommitError { error, plan: None }),
                    ErrorKind::PartiallyApplied => {
                        // A patch left in place may jump into this plan's code, which may call into
                        // what the records keep alive, such as a context hook's closure.
                        core::mem::forget(self);
                        Err(CommitError { error, plan: None })
                    }
                    _ => Err(CommitError {
                        error,
                        plan: Some(self),
                    }),
                }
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
                    original_location,
                    ..
                } => slot.transition(HookSlot::EMPTY, HookSlot::COMMITTING).inspect(|()| {
                    slot.original.store(*trampoline, Ordering::Release);
                    if *original_location != 0 {
                        // SAFETY: `also_store_original_at` requires the location to be valid and aligned
                        // for atomic pointer writes until this plan is committed or dropped.
                        let location = unsafe { AtomicPtr::from_ptr(*original_location as *mut *mut c_void) };
                        location.store(*trampoline as *mut c_void, Ordering::Release);
                    }
                    slot.detour.store(*detour, Ordering::Release);
                    slot.switch.store(*switch, Ordering::Release);
                }),
                Step::Remove { slot } => slot.transition(HookSlot::INSTALLED, HookSlot::REMOVING),
            };
            if let Err(error) = claimed {
                Self::release(self.steps.get(..index).unwrap_or_default());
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
    let range = |write: &PatchWrite| {
        AddressRange::with_len(write.address, write.new.len() as u64)
            .ok_or(Error::new(ErrorKind::InvalidArgument).at(write.address))
    };
    for (index, write) in writes.iter().enumerate() {
        let written = range(write)?;
        for other in writes.iter().skip(index.saturating_add(1)) {
            if written.overlaps(&range(other)?) {
                return Err(Error::new(ErrorKind::InvalidArgument).at(write.address));
            }
        }
    }
    Ok(())
}

/// How many bytes of a target are read for planning.
const CODE_READ_LEN: usize = 64;

fn read_u64(system: &dyn SystemCalls, address: u64) -> Result<u64> {
    let bytes = read_memory(system, address, 8)?;
    let bytes: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::new(ErrorKind::InvalidArgument).at(address))?;
    Ok(u64::from_le_bytes(bytes))
}

/// Follows unconditional jumps from `target`, at most `max_jumps` of them, and returns where they lead.
///
/// Planning an install starts here, with the hook's `max_jumps_followed`,
/// so the result is the address the hook's patch overwrites.
/// A jump through a pointer follows the pointer's value as it stands now.
pub fn resolve_target(
    architecture: &dyn Architecture,
    system: &dyn SystemCalls,
    target: u64,
    max_jumps: usize,
) -> Result<u64> {
    let mut address = target;
    for _ in 0..max_jumps {
        let code = read_memory(system, address, architecture.max_instruction_len())?;
        address = match architecture.follow_jump(&code, address) {
            None => return Ok(address),
            Some(JumpTarget::Direct(next)) => next,
            Some(JumpTarget::Indirect { slot }) => read_u64(system, slot)?,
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

/// Plans one install, appending its writes and thread moves.
fn plan_install(
    sidestep: &Sidestep,
    install: Install,
    writes: &mut Vec<PatchWrite>,
    moves: &mut Vec<ThreadMove>,
) -> Result<Step> {
    let Install { slot, target, kind } = install;
    let (options, detour_function, context) = match kind {
        InstallKind::Detour { function, options } => (options, function, None),
        InstallKind::Context(context) => {
            let ContextHookOptions {
                common,
                function,
                user_data,
                save_vector_registers,
                keep_alive,
            } = context;
            let request = ContextEntryRequest {
                target: 0,
                function,
                user_data,
                save_vector_registers,
            };
            (common, 0, Some((request, keep_alive)))
        }
    };
    if slot.state.load(Ordering::Acquire) != HookSlot::EMPTY {
        return Err(Error::new(ErrorKind::HookState).at(target));
    }
    let architecture = sidestep.architecture;
    let system = sidestep.system();
    let shape: &dyn PatchShape = options.patch_shape.unwrap_or(architecture.default_patch_shape());

    let target = resolve_target(architecture, system, target, options.max_jumps_followed)?;
    let shape_plan = shape.plan(&ShapeRequest {
        target,
        address: options.patch_shape_address,
        system,
        functions: sidestep.functions,
    })?;
    let code = read_memory(system, target, CODE_READ_LEN)?;
    let analysis = architecture.analyze(&code, target, shape_plan.patch_len)?;
    if let Some(&call) = analysis.inner_calls.first()
        && !options.allow_inner_calls
    {
        return Err(Error::new(ErrorKind::InnerCall).at(call));
    }
    check_branches(
        architecture,
        system,
        sidestep.functions,
        target,
        analysis.len,
        options.allow_unchecked_branches,
    )?;

    let window = restrict_to_references(shape_plan.memory_window, &analysis.references)
        .ok_or(Error::new(ErrorKind::OutOfRange).at(target).in_strategy(shape.name()))?;
    let (mut entry_request, keep_alive) = context.unzip();
    if let Some(request) = &mut entry_request {
        request.target = target;
    }
    let entry_len = match &entry_request {
        Some(request) => architecture.encode_context_entry(request, target)?.code.len(),
        None => 0,
    };
    let too_large = || Error::new(ErrorKind::InvalidArgument).at(target);
    let relocated_bound = architecture.relocated_len_bound(analysis.instruction_count);
    let stub_area_len = architecture
        .stub_len()
        .checked_next_multiple_of(16)
        .ok_or_else(too_large)?;
    let code_len = stub_area_len
        .checked_add(entry_len)
        .and_then(|len| len.checked_add(relocated_bound))
        .ok_or_else(too_large)?;
    let request = MemoryRequest {
        window,
        near: target,
        code_len,
        data_len: 8,
    };
    let allocation = sidestep.memory.allocate(system, &request)?;
    let stub = allocation.code;
    // The memory strategy provided `code_len` bytes at `stub`, so these offsets stay inside it.
    let entry = stub.wrapping_add(stub_area_len as u64);
    let trampoline = entry.wrapping_add(entry_len as u64);
    let switch = allocation.data;
    let entry_code = entry_request
        .map(|request| architecture.encode_context_entry(&request, entry))
        .transpose()?;
    if entry_code
        .as_ref()
        .is_some_and(|entry_code| entry_code.code.len() != entry_len)
    {
        return Err(Error::new(ErrorKind::InvalidArgument).in_strategy(architecture.name()));
    }
    let detour = match &entry_code {
        Some(entry_code) => entry.wrapping_add(entry_code.entry_offset as u64),
        None => detour_function,
    };

    let relocated = architecture.relocate(&code, target, analysis.len, trampoline)?;
    if relocated.code.len() > relocated_bound {
        return Err(Error::new(ErrorKind::Unrelocatable).at(target));
    }
    let mut stub_bytes = PatchBytes::new();
    architecture.encode_stub(stub, switch, &mut stub_bytes)?;
    // SAFETY: the stub and trampoline are fresh memory from the strategy; no thread can reach them before the commit.
    unsafe {
        sidestep.memory.write_code(system, stub, stub_bytes.as_slice())?;
        if let Some(entry_code) = &entry_code {
            sidestep.memory.write_code(system, entry, &entry_code.code)?;
        }
        sidestep.memory.write_code(system, trampoline, &relocated.code)?;
        // The switch is in this hook's own data memory, which nothing reads before the commit.
        core::ptr::write_volatile(switch as *mut u64, detour);
    }

    let overwritten = code.get(..analysis.len).ok_or(Error::new(ErrorKind::TargetTooShort).at(target))?;
    let original_bytes = PatchBytes::from_slice(overwritten)?;
    let mut patch_bytes = PatchBytes::new();
    let mut extra_bytes = PatchBytes::new();
    shape.encode(target, &shape_plan, HookCode { stub, switch }, &mut patch_bytes, &mut extra_bytes)?;
    let shape_error = || Error::new(ErrorKind::InvalidArgument).at(target).in_strategy(shape.name());
    if patch_bytes.len() != shape_plan.patch_len {
        return Err(shape_error());
    }
    let extra = match shape_plan.extra {
        None => None,
        Some(area) => {
            let original = read_memory(system, area.address, area.len)?;
            if original.len() != area.len || extra_bytes.len() != area.len {
                return Err(shape_error());
            }
            Some(ExtraRecord {
                address: area.address,
                original: PatchBytes::from_slice(&original)?,
                written: extra_bytes,
            })
        }
    };
    // Fill the rest of the last overwritten instruction with int3, so that nothing runs a fragment of it.
    while patch_bytes.len() < analysis.len {
        patch_bytes.extend(&[0xCC])?;
    }

    for &(from, to) in &relocated.map {
        // Both offsets lie within the overwritten bytes and the trampoline, which do not wrap the address space.
        let thread_move = ThreadMove {
            from: target.wrapping_add(u64::from(from)),
            to: trampoline.wrapping_add(u64::from(to)),
        };
        fallible::push(moves, thread_move)?;
    }
    let patch_first_instruction_len = architecture
        .analyze(patch_bytes.as_slice(), target, 1)?
        .first_instruction_len;
    // The extra area goes first, so that it is in place before the patch at the target can lead there.
    if let Some(extra) = &extra {
        let write = PatchWrite {
            address: extra.address,
            expected: extra.original,
            new: extra.written,
            first_instruction_len: 0,
            equivalent_code: stub,
        };
        fallible::push(writes, write)?;
    }
    let write = PatchWrite {
        address: target,
        expected: original_bytes,
        new: patch_bytes,
        first_instruction_len: analysis.first_instruction_len,
        equivalent_code: trampoline,
    };
    fallible::push(writes, write)?;
    let record = fallible::boxed(HookRecord {
        target,
        stub,
        trampoline,
        original_bytes,
        patch_bytes,
        patch_first_instruction_len,
        extra,
        keep_alive: keep_alive.flatten(),
    })?;
    Ok(Step::Install {
        slot,
        trampoline,
        detour,
        switch,
        record,
        original_location: options.original_location,
    })
}

/// Plans one removal, appending its writes and thread moves.
fn plan_remove(slot: &'static HookSlot, writes: &mut Vec<PatchWrite>, moves: &mut Vec<ThreadMove>) -> Result<Step> {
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
    fallible::push(writes, write)?;
    if let Some(extra) = &record.extra {
        let write = PatchWrite {
            address: extra.address,
            expected: extra.written,
            new: extra.original,
            first_instruction_len: 0,
            equivalent_code: record.stub,
        };
        fallible::push(writes, write)?;
        // A thread stopped on a padding jump goes on to the stub, where the jump would have taken it.
        // For a pointer slot, which holds data, no thread is ever there.
        let thread_move = ThreadMove {
            from: extra.address,
            to: record.stub,
        };
        fallible::push(moves, thread_move)?;
    }
    Ok(Step::Remove { slot })
}
