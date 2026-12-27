//! What the core needs from an instruction-set architecture, the patch-shape strategy, and function tables.
//!
//! The core plans hooks in terms of addresses and byte strings.
//! An [`Architecture`] decodes and rewrites machine code for it,
//! and a [`PatchShape`] chooses the bytes written at a target.
//! Both are architecture-specific, so their implementations live in crates such as `sidestep-x64`.
//! A [`FunctionTable`] tells where functions are, from data such as an executable's unwind table,
//! so its implementations live in OS crates such as `sidestep-windows`.

use crate::os::SystemCalls;
use crate::{AddressRange, Error, ErrorKind, Result};
use alloc::vec::Vec;

/// A short byte string stored inline, for patches and the bytes they overwrite.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PatchBytes {
    bytes: [u8; PatchBytes::CAPACITY],
    len: u8,
}

impl PatchBytes {
    /// The most bytes a `PatchBytes` holds.
    /// The longest built-in patch is 14 bytes, and the instructions it overwrites can end up to 14 bytes later.
    pub const CAPACITY: usize = 32;

    /// An empty byte string.
    pub const fn new() -> Self {
        PatchBytes {
            bytes: [0; Self::CAPACITY],
            len: 0,
        }
    }

    /// Copies `bytes`, or fails with [`ErrorKind::InvalidArgument`] if they do not fit.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let mut stored = PatchBytes::new();
        stored.extend(bytes)?;
        Ok(stored)
    }

    /// Appends `bytes`, or fails with [`ErrorKind::InvalidArgument`] if they do not fit.
    pub fn extend(&mut self, bytes: &[u8]) -> Result<()> {
        let start = self.len as usize;
        let end = start.checked_add(bytes.len());
        let destination = end.and_then(|end| self.bytes.get_mut(start..end));
        let (Some(end), Some(destination)) = (end, destination) else {
            return Err(Error::new(ErrorKind::InvalidArgument));
        };
        destination.copy_from_slice(bytes);
        self.len = end as u8;
        Ok(())
    }

    /// The stored bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len as usize).unwrap_or_default()
    }

    /// The number of stored bytes.
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns whether no bytes are stored.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for PatchBytes {
    fn default() -> Self {
        PatchBytes::new()
    }
}

impl core::fmt::Debug for PatchBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (index, byte) in self.as_slice().iter().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

/// Where an unconditional jump at the start of some code goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JumpTarget {
    /// The jump goes to this address.
    Direct(u64),
    /// The jump goes to the address stored in the 8-byte slot at this address.
    Indirect {
        /// The address of the slot.
        slot: u64,
    },
}

/// What decoding the code at a target found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Analysis {
    /// The number of bytes the patch overwrites, rounded up to whole instructions.
    pub len: usize,
    /// The number of instructions in those bytes.
    pub instruction_count: usize,
    /// The length of the first instruction.
    pub first_instruction_len: usize,
    /// Calls among those instructions, other than the last one, given by their addresses.
    /// A thread inside such a call's callee during the commit would return into the middle of the patch.
    pub inner_calls: Vec<u64>,
    /// Addresses that the relocated instructions must reach with a 32-bit displacement,
    /// such as the data a RIP-relative `mov` reads.
    /// The trampoline has to be placed within reach of all of them.
    pub references: Vec<u64>,
}

/// Instructions relocated to a new address and followed by a jump back to the code after them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relocated {
    /// The encoded code, ready to be copied to the new address.
    pub code: Vec<u8>,
    /// For each original instruction, in order:
    /// its offset from the original start, and the offset of its relocated form from the new start.
    pub map: Vec<(u32, u32)>,
}

/// What a context hook's entry code calls, and what it reports as the interrupted instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextEntryRequest {
    /// The hooked instruction's address, reported to the callback as the instruction pointer.
    pub target: u64,
    /// The callback, a [`crate::context::ContextFunction`].
    pub function: u64,
    /// The pointer passed to the callback as its second argument.
    pub user_data: u64,
    /// Whether the entry saves and restores the vector registers around the callback.
    pub save_vector_registers: bool,
}

/// The entry code of a context hook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextEntryCode {
    /// The encoded code.
    /// It ends by falling through to whatever follows it, which is where the core places the trampoline.
    pub code: Vec<u8>,
    /// The offset in `code` where the stub enters.
    pub entry_offset: usize,
}

/// The machine-code operations the core needs.
///
/// None of these methods runs on a critical path, so they may allocate.
pub trait Architecture: Send + Sync {
    /// The name of the architecture, for error messages.
    fn name(&self) -> &'static str;

    /// The patch shape used when the caller does not choose one.
    fn default_patch_shape(&self) -> &'static dyn PatchShape;

    /// The longest instruction, in bytes.
    fn max_instruction_len(&self) -> usize;

    /// Returns where `code`, the memory at `address`, jumps to if it starts with an unconditional jump.
    fn follow_jump(&self, code: &[u8], address: u64) -> Option<JumpTarget>;

    /// Decodes whole instructions from `code`, the memory at `address`, until they cover at least `min_len` bytes.
    fn analyze(&self, code: &[u8], address: u64, min_len: usize) -> Result<Analysis>;

    /// The most bytes [`Architecture::relocate`] produces for `instruction_count` instructions.
    fn relocated_len_bound(&self, instruction_count: usize) -> usize;

    /// Relocates the instructions in the first `len` bytes of `code`, the memory at `address`, to `new_address`,
    /// and appends a jump to `address + len`.
    fn relocate(&self, code: &[u8], address: u64, len: usize, new_address: u64) -> Result<Relocated>;

    /// The size of a stub, in bytes.
    fn stub_len(&self) -> usize;

    /// Encodes, into `out`, a stub at `stub` that jumps to the address stored in the 8-byte switch at `switch`.
    fn encode_stub(&self, stub: u64, switch: u64, out: &mut PatchBytes) -> Result<()>;

    /// Encodes the entry code of a context hook, to be placed at `address`.
    ///
    /// The entry saves the interrupted code's registers into the architecture's context structure,
    /// calls the callback with it, restores the registers from it, and falls through to the code that follows it.
    /// The length of the code must not depend on `address`.
    fn encode_context_entry(&self, request: &ContextEntryRequest, address: u64) -> Result<ContextEntryCode>;

    /// The length of the padding instruction at the start of `code`, the memory at `address`,
    /// such as an `int3` or a `nop` that compilers put between functions; `None` if it starts with no such instruction.
    fn padding_len(&self, code: &[u8], address: u64) -> Option<usize>;

    /// Follows the code of one function from its entries and reports every branch, call and place it could not follow.
    ///
    /// It decodes along each path, never byte by byte, so data placed among the code is never decoded,
    /// and code that no path from the entries reaches is left out.
    fn walk(&self, system: &dyn SystemCalls, request: &WalkRequest<'_>) -> Result<CodeWalk>;
}

/// The code of one function, for [`Architecture::walk`].
#[derive(Clone, Copy, Debug)]
pub struct WalkRequest<'a> {
    /// The ranges that hold the function's code.
    /// The walk follows branches that stay inside them; a jump that leaves them is a tail call.
    pub ranges: &'a [AddressRange],
    /// Where the walk starts: the function's entry, and any other address known to start an instruction.
    pub entries: &'a [u64],
}

/// A branch from one address to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchEdge {
    /// The address of the branch instruction.
    pub from: u64,
    /// Where it can go.
    pub to: u64,
}

/// What [`Architecture::walk`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodeWalk {
    /// Every jump, conditional branch and jump-table entry the walk found, including tail calls but not calls.
    pub branches: Vec<BranchEdge>,
    /// The targets of direct calls, and of direct jumps that leave the function.
    pub callees: Vec<u64>,
    /// The addresses of the pointers that calls and jumps through memory read their targets from,
    /// when the architecture can tell them, such as `[rip+x]` on x64.
    pub callee_pointers: Vec<u64>,
    /// The places the walk could not follow.
    pub unfollowed: Vec<Unfollowed>,
}

/// A place [`Architecture::walk`] could not follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unfollowed {
    /// The address of the instruction, or of the bytes that do not decode.
    pub address: u64,
    /// Why the walk stopped there.
    pub reason: UnfollowedReason,
}

/// Why [`Architecture::walk`] could not follow a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnfollowedReason {
    /// A jump through a register or memory whose targets the walk could not work out.
    IndirectJump,
    /// Bytes that do not decode as an instruction, or an instruction that runs past the function's ranges.
    InvalidInstruction,
    /// Memory on the path that could not be read.
    Unreadable,
    /// The function has more instructions than the walk follows.
    TooLarge,
}

/// What a patch shape plans for: one target.
#[derive(Clone, Copy)]
pub struct ShapeRequest<'a> {
    /// The address the patch is written at.
    pub target: u64,
    /// The address the caller gave for this hook with `patch_shape_address`, if any,
    /// such as where to put a shape's padding jump or pointer slot.
    pub address: Option<u64>,
    /// The system-call strategy, for reading the memory around the target.
    pub system: &'a dyn SystemCalls,
    /// The instance's function table, for finding the functions around the target.
    pub functions: &'a dyn FunctionTable,
}

/// A second piece of memory a patch uses besides the target, such as padding for a jump or a pointer slot.
///
/// The commit writes it before the target's patch can lead there, and checks its bytes as it checks the target's.
/// Removal restores it. No thread may reach it except through the patch at the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtraArea {
    /// Where the area starts.
    pub address: u64,
    /// Its length in bytes, at most [`PatchBytes::CAPACITY`].
    pub len: usize,
}

/// A patch shape's plan for one target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShapePlan {
    /// The number of bytes the patch writes at the target.
    pub patch_len: usize,
    /// The hook's memory, its stub, trampoline and switch, must lie inside this range.
    pub memory_window: AddressRange,
    /// The second piece of memory the patch uses, if any.
    pub extra: Option<ExtraArea>,
}

/// The addresses a patch can lead to, once the hook's memory is allocated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HookCode {
    /// The stub, which jumps to the address in the switch.
    pub stub: u64,
    /// The switch: 8 bytes holding the detour's address, or the trampoline's while the hook is paused.
    pub switch: u64,
}

/// The patch-shape strategy: which jump is written at a target.
pub trait PatchShape: Send + Sync {
    /// The name of the shape, for error messages.
    fn name(&self) -> &'static str;

    /// Plans the patch at `request.target`.
    ///
    /// A shape that takes no address fails with [`ErrorKind::InvalidArgument`] when `request.address` is set.
    fn plan(&self, request: &ShapeRequest<'_>) -> Result<ShapePlan>;

    /// Encodes the patch that `plan` describes into `patch`, and the new bytes of its extra area, if any, into `extra`.
    /// The patch leads to `hook`'s stub or switch.
    fn encode(
        &self,
        target: u64,
        plan: &ShapePlan,
        hook: HookCode,
        patch: &mut PatchBytes,
        extra: &mut PatchBytes,
    ) -> Result<()>;
}

/// The functions around an address, as a [`FunctionTable`] describes them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FunctionsAround {
    /// The function that contains the address, if the table describes one.
    pub containing: Option<AddressRange>,
    /// The end of the nearest function that ends at or before the address, if the table describes one.
    /// It is where that function's last instruction ends.
    pub previous_end: Option<u64>,
    /// The start of the nearest function that starts after the address, if the table describes one.
    pub next_start: Option<u64>,
}

/// Where functions are, from data that describes the code, such as an executable's unwind table.
///
/// The table may describe only some functions: functions without unwind data, for example, are missing from it.
pub trait FunctionTable: Send + Sync {
    /// The name of the table, for error messages.
    fn name(&self) -> &'static str;

    /// Describes the functions around `address`.
    /// Returns empty results, not an error, for code the table does not describe.
    fn around(&self, system: &dyn SystemCalls, address: u64) -> Result<FunctionsAround>;

    /// Every range of the function that `part`, a range [`FunctionTable::around`] reported, belongs to,
    /// the range that holds the function's entry first.
    ///
    /// Optimised code can split a function into several ranges, for example to move rarely run blocks away from it.
    fn parts(&self, system: &dyn SystemCalls, part: AddressRange) -> Result<Vec<AddressRange>>;
}

/// A function table that describes no functions.
///
/// With it, planning cannot check any target's branches,
/// so every install needs [`crate::InstallOptions::allow_unchecked_branches`], and padding must be given by address.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmptyFunctionTable;

impl FunctionTable for EmptyFunctionTable {
    fn name(&self) -> &'static str {
        "EmptyFunctionTable"
    }

    fn around(&self, _: &dyn SystemCalls, _: u64) -> Result<FunctionsAround> {
        Ok(FunctionsAround::default())
    }

    fn parts(&self, _: &dyn SystemCalls, part: AddressRange) -> Result<Vec<AddressRange>> {
        let mut parts = Vec::new();
        crate::fallible::push(&mut parts, part)?;
        Ok(parts)
    }
}
