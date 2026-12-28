//! Walking the code of a function: following its branches, and the jump tables that compiled `switch` statements read.

use crate::decode::{self, BranchKind, Flow, Instruction, LegacyOperands};
use alloc::vec::Vec;
use sidestep_core::arch::{BranchEdge, CodeWalk, Unfollowed, UnfollowedReason, WalkRequest};
use sidestep_core::os::{SystemCalls, read_memory};
use sidestep_core::{AddressRange, ErrorKind, Result, fallible, sort};

/// The most instructions one walk decodes.
const MAX_INSTRUCTIONS: usize = 0x1_0000;
/// The longest range one walk reads.
const MAX_RANGE_LEN: u64 = 0x10_0000;
/// The most entries a jump table may have.
const MAX_TABLE_ENTRIES: u64 = 4096;
/// How many instructions before an indirect jump are searched for the bound check of a jump table.
const MAX_TABLE_WINDOW: usize = 16;

/// Walks the function that `request` describes.
pub fn walk(system: &dyn SystemCalls, request: &WalkRequest<'_>) -> Result<CodeWalk> {
    let mut walker = Walker::new(system, request.ranges)?;
    for &entry in request.entries {
        fallible::push(&mut walker.worklist, entry)?;
    }
    walker.run()?;
    Ok(walker.walk)
}

/// One range of the function, with the bytes read from it and the instruction starts found in it.
struct Range {
    range: AddressRange,
    /// The readable bytes from the start of the range; shorter than the range if the rest is unreadable.
    bytes: Vec<u8>,
    /// One bit per byte, set where a decoded instruction starts.
    visited: Vec<u64>,
}

/// A jump table the walk read, kept until the walk is complete so that its bound check can be verified.
struct Table {
    /// The indirect jump.
    jump: u64,
    /// The conditional branch of the bound check.
    bound_branch: u64,
    /// The first address of the code from the bound check to the jump that no other branch may enter.
    guarded_start: u64,
}

/// A jump table's targets and how its bound check is laid out.
struct ReadTable {
    bound_branch: u64,
    guarded_start: u64,
    targets: Vec<u64>,
}

struct Walker<'a> {
    system: &'a dyn SystemCalls,
    ranges: Vec<Range>,
    /// Every decoded instruction, in the order decoded until [`Walker::resolve_jumps`] sorts them by address.
    instructions: Vec<Instruction>,
    worklist: Vec<u64>,
    /// Indirect jumps whose targets are not known yet.
    pending: Vec<u64>,
    tables: Vec<Table>,
    walk: CodeWalk,
}

impl<'a> Walker<'a> {
    fn new(system: &'a dyn SystemCalls, ranges: &[AddressRange]) -> Result<Self> {
        let mut read = fallible::vec_with_capacity(ranges.len())?;
        for &range in ranges {
            let len = range.len().min(MAX_RANGE_LEN);
            let bytes = match read_memory(system, range.start, len as usize) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == ErrorKind::InvalidArgument => Vec::new(),
                Err(error) => return Err(error),
            };
            let words = (len as usize).div_ceil(64);
            let mut visited = fallible::vec_with_capacity(words)?;
            for _ in 0..words {
                fallible::push(&mut visited, 0u64)?;
            }
            fallible::push(
                &mut read,
                Range {
                    range: AddressRange::with_len(range.start, len).unwrap_or(range),
                    bytes,
                    visited,
                },
            )?;
        }
        Ok(Walker {
            system,
            ranges: read,
            instructions: Vec::new(),
            worklist: Vec::new(),
            pending: Vec::new(),
            tables: Vec::new(),
            walk: CodeWalk::default(),
        })
    }

    fn inside(&self, address: u64) -> bool {
        self.ranges.iter().any(|range| range.range.contains(address))
    }

    fn unfollowed(&mut self, address: u64, reason: UnfollowedReason) -> Result<()> {
        fallible::push(&mut self.walk.unfollowed, Unfollowed { address, reason })
    }

    fn run(&mut self) -> Result<()> {
        loop {
            while let Some(address) = self.worklist.pop() {
                if self.inside(address) {
                    self.follow(address)?;
                }
            }
            if self.pending.is_empty() || !self.resolve_jumps()? {
                break;
            }
        }
        for jump in core::mem::take(&mut self.pending) {
            self.unfollowed(jump, UnfollowedReason::IndirectJump)?;
        }
        self.verify_tables()
    }

    /// Decodes one path from `start` until it ends, leaves the ranges, or meets code already decoded.
    fn follow(&mut self, start: u64) -> Result<()> {
        let mut address = start;
        loop {
            let Some(index) = self.ranges.iter().position(|range| range.range.contains(address)) else {
                // Falling off the end of the ranges: the code after a call that does not return, for example.
                return Ok(());
            };
            let Some(range) = self.ranges.get_mut(index) else {
                return Ok(());
            };
            let offset = address.wrapping_sub(range.range.start) as usize;
            let (word, bit) = (offset / 64, offset % 64);
            if range.visited.get(word).is_some_and(|&bits| bits >> bit & 1 != 0) {
                return Ok(());
            }
            if self.instructions.len() >= MAX_INSTRUCTIONS {
                return self.unfollowed(address, UnfollowedReason::TooLarge);
            }
            let Some(bytes) = range.bytes.get(offset..).filter(|bytes| !bytes.is_empty()) else {
                return self.unfollowed(address, UnfollowedReason::Unreadable);
            };
            let Some(instruction) = decode::decode(bytes, address) else {
                return self.unfollowed(address, UnfollowedReason::InvalidInstruction);
            };
            if let Some(bits) = range.visited.get_mut(word) {
                *bits |= 1 << bit;
            }
            fallible::push(&mut self.instructions, instruction)?;
            self.note(&instruction)?;
            if !instruction.falls_through() {
                return Ok(());
            }
            address = instruction.next_address();
        }
    }

    /// Records where `instruction` can lead.
    fn note(&mut self, instruction: &Instruction) -> Result<()> {
        if let Some(branch) = instruction.branch() {
            if branch.kind == BranchKind::Call {
                return fallible::push(&mut self.walk.callees, branch.target);
            }
            self.edge(instruction.address(), branch.target)?;
            return if self.inside(branch.target) {
                fallible::push(&mut self.worklist, branch.target)
            } else {
                fallible::push(&mut self.walk.callees, branch.target)
            };
        }
        match (instruction.flow(), instruction.rip_relative()) {
            (Flow::IndirectCall | Flow::IndirectBranch, Some(operand)) => {
                fallible::push(&mut self.walk.callee_pointers, operand.target)
            }
            (Flow::IndirectBranch, None) => fallible::push(&mut self.pending, instruction.address()),
            _ => Ok(()),
        }
    }

    fn edge(&mut self, from: u64, to: u64) -> Result<()> {
        fallible::push(&mut self.walk.branches, BranchEdge { from, to })
    }

    /// Tries to read the jump table of every pending indirect jump.
    /// Returns whether it read any, which gives the walk new code to follow.
    fn resolve_jumps(&mut self) -> Result<bool> {
        sort::sort_by_key(&mut self.instructions, Instruction::address);
        let mut progress = false;
        for jump in core::mem::take(&mut self.pending) {
            match self.jump_table(jump)? {
                Some(read) => {
                    progress = true;
                    let table = Table {
                        jump,
                        bound_branch: read.bound_branch,
                        guarded_start: read.guarded_start,
                    };
                    fallible::push(&mut self.tables, table)?;
                    for target in read.targets {
                        self.edge(jump, target)?;
                        if self.inside(target) {
                            fallible::push(&mut self.worklist, target)?;
                        }
                    }
                }
                None => fallible::push(&mut self.pending, jump)?,
            }
        }
        Ok(progress)
    }

    /// Recognises the code that reads a jump table before the indirect jump at `jump`, and reads the table.
    ///
    /// The code starts with a bound check, `cmp reg, imm` and a conditional branch, which gives the number of entries.
    /// Either `ja` or `jae` skips the table and the table code follows it,
    /// or `jbe` or `jb` branches to the table code, which then starts a run of its own.
    /// The table code is a run of consecutive instructions:
    /// `lea base, [rip+x]`, a load of a 32-bit entry (`mov r32, [base + index*4 + disp]`, or `movsxd`),
    /// optionally through a table of byte indexes (`movzx r32, byte [base + index + disp]`),
    /// then `add r64, base` and `jmp r64`.
    /// Register copies (`mov`, `movsxd`, `movzx`, `cdqe`), 64-bit loads, stores,
    /// comparisons and conditional branches may come between them.
    /// Anything else ends the match, because the walk cannot tell what it does to the registers.
    fn jump_table(&self, jump: u64) -> Result<Option<ReadTable>> {
        let Ok(index) = self.instructions.binary_search_by_key(&jump, Instruction::address) else {
            return Ok(None);
        };
        let mut first = index;
        while first > 0 && index.wrapping_sub(first) < MAX_TABLE_WINDOW {
            let (Some(before), Some(here)) = (
                self.instructions.get(first.wrapping_sub(1)),
                self.instructions.get(first),
            ) else {
                break;
            };
            if before.next_address() != here.address() {
                break;
            }
            first = first.wrapping_sub(1);
        }
        let window = self.instructions.get(first..=index).unwrap_or_default();
        // The bound check right before the table code, with the branch skipping the table.
        let skipping = (0..window.len().saturating_sub(2)).rev().find_map(|at| {
            let branch = window.get(at.wrapping_add(1))?;
            let (register, count) = bound_check(window.get(at), Some(branch), false)?;
            Some((register, count, branch.address(), branch.address(), at.wrapping_add(2)))
        });
        let check = match skipping {
            Some(check) => Some(check),
            None => self.bound_check_branching_to(window),
        };
        let Some((register, count, bound_branch, guarded_start, body_start)) = check else {
            return Ok(None);
        };
        let mut values = [Value::Unknown; 16];
        if let Some(value) = values.get_mut(usize::from(register)) {
            *value = Value::Bounded(count);
        }
        let body = window
            .get(body_start..window.len().saturating_sub(1))
            .unwrap_or_default();
        for instruction in body {
            if !self.step(instruction, &mut values)? {
                return Ok(None);
            }
        }
        let Some(target_register) = window
            .last()
            .and_then(Instruction::legacy)
            .filter(|operands| operands.map == 0 && operands.opcode == 0xFF && operands.reg() == Some(4))
            .and_then(|operands| operands.rm_register())
        else {
            return Ok(None);
        };
        let Some(Value::Target { base, table }) = values.get(usize::from(target_register)).copied() else {
            return Ok(None);
        };
        let Some(entries) = self.read_entries(table.address, table.count.saturating_mul(4))? else {
            return Ok(None);
        };
        let mut targets = fallible::vec_with_capacity(entries.len() / 4)?;
        for &bytes in entries.as_chunks::<4>().0 {
            let offset = if table.signed {
                i64::from(i32::from_le_bytes(bytes))
            } else {
                i64::from(u32::from_le_bytes(bytes))
            };
            fallible::push(&mut targets, base.wrapping_add_signed(offset))?;
        }
        Ok(Some(ReadTable {
            bound_branch,
            guarded_start,
            targets,
        }))
    }

    /// Finds a bound check whose `jbe` or `jb` branches to the start of a run of table code in `window`.
    /// Returns the compared register, the entry count, the branch's address, the run's start,
    /// and the run's position in `window`.
    fn bound_check_branching_to(&self, window: &[Instruction]) -> Option<(u8, u64, u64, u64, usize)> {
        (0..window.len().saturating_sub(1)).rev().find_map(|at| {
            let start = window.get(at)?;
            // Code that falls into the run from just before it would skip the bound check.
            let entered_by_falling = at
                .checked_sub(1)
                .and_then(|before| window.get(before))
                .is_some_and(Instruction::falls_through);
            if entered_by_falling {
                return None;
            }
            self.walk
                .branches
                .iter()
                .filter(|edge| edge.to == start.address())
                .find_map(|edge| {
                    let branch_index = self
                        .instructions
                        .binary_search_by_key(&edge.from, Instruction::address)
                        .ok()?;
                    let branch = self.instructions.get(branch_index)?;
                    let compare = self
                        .instructions
                        .get(branch_index.checked_sub(1)?)
                        .filter(|compare| compare.next_address() == branch.address());
                    let (register, count) = bound_check(compare, Some(branch), true)?;
                    Some((register, count, branch.address(), start.address(), at))
                })
        })
    }

    /// Reads exactly `len` bytes at `address`, or returns `None` if any of them is unreadable.
    fn read_entries(&self, address: u64, len: u64) -> Result<Option<Vec<u8>>> {
        match read_memory(self.system, address, len as usize) {
            Ok(bytes) if bytes.len() as u64 == len => Ok(Some(bytes)),
            Ok(_) => Ok(None),
            Err(error) if error.kind() == ErrorKind::InvalidArgument => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Applies one instruction between a bound check and an indirect jump to what is known of the registers.
    /// Returns false if the instruction is not one the recogniser understands.
    fn step(&self, instruction: &Instruction, values: &mut [Value; 16]) -> Result<bool> {
        if matches!(instruction.branch(), Some(branch) if matches!(branch.kind, BranchKind::Conditional { .. })) {
            return Ok(true);
        }
        let Some(operands) = instruction.legacy().filter(|operands| !operands.operand_size_prefix) else {
            return Ok(false);
        };
        let get = |values: &[Value; 16], register: u8| values.get(usize::from(register)).copied().unwrap_or_default();
        let set = |values: &mut [Value; 16], register: u8, value: Value| {
            if let Some(slot) = values.get_mut(usize::from(register)) {
                *slot = value;
            }
        };
        let wide = operands.is_64_bit();
        match (operands.map, operands.opcode) {
            // cmp and test write only the flags.
            (0, 0x38..=0x3D | 0x84 | 0x85 | 0xA8 | 0xA9) => {}
            (0, 0x80 | 0x81 | 0x83) if operands.reg() == Some(7) => {}
            (0, 0xF6 | 0xF7) if operands.reg() == Some(0) => {}
            (0, 0x8B | 0x89) if operands.rm_register().is_some() => {
                let (Some(reg), Some(rm)) = (operands.reg(), operands.rm_register()) else {
                    return Ok(false);
                };
                let (destination, source) = if operands.opcode == 0x8B { (reg, rm) } else { (rm, reg) };
                let value = match get(values, source) {
                    value @ Value::Bounded(_) => value,
                    value if wide => value,
                    _ => Value::Unknown,
                };
                set(values, destination, value);
            }
            // Stores to memory write no register.
            (0, 0x88 | 0x89) => {}
            // A 64-bit load, such as a spilled value restored from the stack.
            (0, 0x8B) if wide => {
                let Some(destination) = operands.reg() else {
                    return Ok(false);
                };
                set(values, destination, Value::Unknown);
            }
            (0, 0x63) if wide => {
                let Some(destination) = operands.reg() else {
                    return Ok(false);
                };
                let value = match operands.rm_register() {
                    Some(source) => match get(values, source) {
                        value @ Value::Bounded(_) => value,
                        _ => Value::Unknown,
                    },
                    None => self.entry_load(&operands, values, true),
                };
                set(values, destination, value);
            }
            (0, 0x8B) if !wide => {
                let Some(destination) = operands.reg() else {
                    return Ok(false);
                };
                let value = self.entry_load(&operands, values, false);
                set(values, destination, value);
            }
            (0, 0x98) if wide => {
                let value = match get(values, 0) {
                    value @ Value::Bounded(_) => value,
                    _ => Value::Unknown,
                };
                set(values, 0, value);
            }
            (1, 0xB6 | 0xB7) => {
                let Some(destination) = operands.reg() else {
                    return Ok(false);
                };
                let value = match operands.rm_register() {
                    Some(source) => {
                        let limit = if operands.opcode == 0xB6 { 0x100 } else { 0x1_0000 };
                        // Without REX, byte registers 4 to 7 are ah, ch, dh and bh, not the low byte of rsp to rdi.
                        let low_byte = operands.opcode == 0xB7 || operands.rex != 0 || source < 4;
                        match get(values, source) {
                            Value::Bounded(count) if low_byte => Value::Bounded(count.min(limit)),
                            _ => Value::Bounded(limit),
                        }
                    }
                    None if operands.opcode == 0xB6 => self.index_load(&operands, values)?,
                    None => Value::Unknown,
                };
                set(values, destination, value);
            }
            (0, 0x8D) => {
                let Some(destination) = operands.reg() else {
                    return Ok(false);
                };
                let value = match instruction.rip_relative() {
                    Some(operand) if wide => Value::Address(operand.target),
                    _ => Value::Unknown,
                };
                set(values, destination, value);
            }
            (0, 0x01 | 0x03) if wide => {
                let (Some(reg), Some(rm)) = (operands.reg(), operands.rm_register()) else {
                    return Ok(false);
                };
                let (destination, other) = if operands.opcode == 0x03 { (reg, rm) } else { (rm, reg) };
                let value = match (get(values, destination), get(values, other)) {
                    (Value::Entry(table), Value::Address(base)) | (Value::Address(base), Value::Entry(table)) => {
                        Value::Target { base, table }
                    }
                    _ => Value::Unknown,
                };
                set(values, destination, value);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The value a load of a 32-bit table entry, `[base + index*4 + disp]`, gives.
    fn entry_load(&self, operands: &LegacyOperands, values: &[Value; 16], signed: bool) -> Value {
        match table_operand(operands, values, 4) {
            Some((address, count)) => Value::Entry(TableRead { address, count, signed }),
            None => Value::Unknown,
        }
    }

    /// The value a load from a table of byte indexes, `[base + index + disp]`, gives:
    /// bounded by the largest index in the table.
    fn index_load(&self, operands: &LegacyOperands, values: &[Value; 16]) -> Result<Value> {
        let Some((address, count)) = table_operand(operands, values, 1) else {
            return Ok(Value::Unknown);
        };
        let Some(indexes) = self.read_entries(address, count)? else {
            return Ok(Value::Unknown);
        };
        let largest = indexes.iter().copied().max().unwrap_or(0);
        Ok(Value::Bounded(u64::from(largest).saturating_add(1)))
    }

    /// Reports every jump table whose bound check another branch could skip, now that every branch is known.
    fn verify_tables(&mut self) -> Result<()> {
        let mut skipped = Vec::new();
        for table in &self.tables {
            let bypassed =
                self.walk.branches.iter().any(|edge| {
                    edge.from != table.bound_branch && edge.to >= table.guarded_start && edge.to <= table.jump
                });
            if bypassed {
                fallible::push(&mut skipped, table.jump)?;
            }
        }
        for jump in skipped {
            self.unfollowed(jump, UnfollowedReason::IndirectJump)?;
        }
        Ok(())
    }
}

/// What the jump-table recogniser knows about a register.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Value {
    #[default]
    Unknown,
    /// Less than this count, as an unsigned number.
    Bounded(u64),
    /// This address.
    Address(u64),
    /// An entry loaded from a jump table.
    Entry(TableRead),
    /// A table entry added to a base address: a jump target.
    Target { base: u64, table: TableRead },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TableRead {
    address: u64,
    count: u64,
    /// Whether the entries are sign-extended (`movsxd`) rather than zero-extended (`mov r32`).
    signed: bool,
}

/// The address and entry count of a table that a memory operand `[base + index*scale + disp]` reads,
/// when `base` holds a known address and `index` a bounded value.
fn table_operand(operands: &LegacyOperands, values: &[Value; 16], scale: u8) -> Option<(u64, u64)> {
    let memory = operands.sib_memory().filter(|memory| memory.scale == scale)?;
    let base = values.get(usize::from(memory.base?)).copied()?;
    let index = values.get(usize::from(memory.index?)).copied()?;
    match (base, index) {
        (Value::Address(base), Value::Bounded(count)) => {
            Some((base.wrapping_add_signed(i64::from(operands.displacement)), count))
        }
        _ => None,
    }
}

/// The register a bound check compares and the number of values that pass it,
/// if `compare` is `cmp reg, imm` and `branch` is the conditional branch right after it:
/// `ja` or `jae` past the table if `taken` is false, or `jbe` or `jb` to the table code if it is true.
fn bound_check(compare: Option<&Instruction>, branch: Option<&Instruction>, taken: bool) -> Option<(u8, u64)> {
    let condition = match branch?.branch()?.kind {
        BranchKind::Conditional { condition } => condition,
        _ => return None,
    };
    let operands = compare?
        .legacy()
        .filter(|operands| operands.map == 0 && !operands.operand_size_prefix)?;
    let register = match operands.opcode {
        0x83 | 0x81 if operands.reg() == Some(7) => operands.rm_register()?,
        0x3D => 0,
        _ => return None,
    };
    let immediate = operands.immediate?;
    let limit = if operands.is_64_bit() {
        immediate as u64
    } else {
        u64::from(immediate as u32)
    };
    let count = match (condition, taken) {
        // ja skips the table for values above the limit; jbe goes to it for values up to the limit.
        (0x7, false) | (0x6, true) => limit.checked_add(1)?,
        // jae skips the table for values at or above the limit; jb goes to it for values below the limit.
        (0x3, false) | (0x2, true) => limit,
        _ => return None,
    };
    (count > 0 && count <= MAX_TABLE_ENTRIES).then_some((register, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use sidestep_core::os::{Protection, Region, RegionState, ThreadHandle, ThreadRegisters};

    /// Answers queries as if all memory were readable; nothing else is called.
    struct Readable;

    impl SystemCalls for Readable {
        fn page_size(&self) -> u64 {
            0x1000
        }
        fn allocation_granularity(&self) -> u64 {
            0x1_0000
        }
        fn query(&self, address: u64) -> Result<Region> {
            let start = address & !0xFFF;
            Ok(Region {
                range: AddressRange::new(start, start + 0x1000).unwrap(),
                allocation_start: start,
                state: RegionState::Committed,
                protection: Protection::ReadExecute,
            })
        }
        fn allocate(&self, _: u64, _: u64, _: Protection) -> Result<()> {
            unimplemented!()
        }
        fn free(&self, _: u64) -> Result<()> {
            unimplemented!()
        }
        fn protect(&self, _: AddressRange, _: Protection) -> Result<Protection> {
            unimplemented!()
        }
        fn flush_instruction_cache(&self, _: AddressRange) -> Result<()> {
            unimplemented!()
        }
        fn serialize_processors(&self) {
            unimplemented!()
        }
        fn next_thread(&self, _: Option<ThreadHandle>) -> Result<Option<ThreadHandle>> {
            unimplemented!()
        }
        fn thread_id(&self, _: ThreadHandle) -> Result<u32> {
            unimplemented!()
        }
        fn has_exited(&self, _: ThreadHandle) -> Result<bool> {
            unimplemented!()
        }
        fn current_thread_id(&self) -> u32 {
            unimplemented!()
        }
        fn suspend(&self, _: ThreadHandle) -> Result<()> {
            unimplemented!()
        }
        fn resume(&self, _: ThreadHandle) -> Result<()> {
            unimplemented!()
        }
        fn registers(&self, _: ThreadHandle) -> Result<ThreadRegisters> {
            unimplemented!()
        }
        fn set_instruction_pointer(&self, _: ThreadHandle, _: u64) -> Result<()> {
            unimplemented!()
        }
        fn close(&self, _: ThreadHandle) {}
        fn now(&self) -> u64 {
            0
        }
        fn yield_now(&self) {}
        fn runs_code_in(&self, _: AddressRange) -> bool {
            false
        }
    }

    fn walk_code(code: &[u8]) -> (u64, CodeWalk) {
        let start = code.as_ptr() as u64;
        let ranges = [AddressRange::with_len(start, code.len() as u64).unwrap()];
        let walk = walk(
            &Readable,
            &WalkRequest {
                ranges: &ranges,
                entries: &[start],
            },
        )
        .unwrap();
        (start, walk)
    }

    #[test]
    fn follows_both_sides_of_a_conditional_branch_and_reports_loops_and_tail_calls() {
        let code: &[u8] = &[
            0x55, // push rbp
            0x74, 0x03, // je +3
            0x90, // nop
            0xEB, 0xFB, // jmp -5: back to the je
            0xE8, 0x00, 0x00, 0x00, 0x00, // call +0
            0xE9, 0x00, 0x01, 0x00, 0x00, // jmp +0x100: leaves the function
        ];
        let (start, walk) = walk_code(code);
        let targets: Vec<u64> = walk.branches.iter().map(|edge| edge.to - start).collect();
        assert_eq!(targets, [6, 1, 16 + 0x100]);
        assert_eq!(walk.callees, [start + 11, start + 16 + 0x100]);
        assert!(walk.unfollowed.is_empty());
    }

    #[test]
    fn reports_indirect_jumps_and_bytes_that_do_not_decode() {
        // jmp rax
        let (start, walk) = walk_code(&[0xFF, 0xE0]);
        assert_eq!(
            walk.unfollowed,
            [Unfollowed {
                address: start,
                reason: UnfollowedReason::IndirectJump
            }]
        );
        // je +1; ret; then 0x06, which is not an x64 instruction.
        let (start, walk) = walk_code(&[0x74, 0x01, 0xC3, 0x06]);
        assert_eq!(
            walk.unfollowed,
            [Unfollowed {
                address: start + 3,
                reason: UnfollowedReason::InvalidInstruction
            }]
        );
    }

    #[test]
    fn a_jump_through_rip_relative_memory_is_a_tail_call_through_a_pointer() {
        // jmp [rip+0x10]
        let (start, walk) = walk_code(&[0xFF, 0x25, 0x10, 0x00, 0x00, 0x00]);
        assert_eq!(walk.callee_pointers, [start + 6 + 0x10]);
        assert!(walk.unfollowed.is_empty());
    }

    /// The MSVC form: `cmp ecx, 2; ja default; movsxd rax, ecx; lea rdx, [table_base]; mov ecx, [rdx+rax*4+disp];
    /// add rcx, rdx; jmp rcx`, with the table placed after the code.
    fn msvc_switch(bound: u8) -> Vec<u8> {
        let mut code = vec![
            0x83, 0xF9, bound, // cmp ecx, bound
            0x77, 0x1A, // ja +0x1A: to the ret at 0x1F
            0x48, 0x63, 0xC1, // movsxd rax, ecx
            0x48, 0x8D, 0x15, 0xF1, 0xFF, 0xFF, 0xFF, // lea rdx, [rip-15]: the start of the code
            0x8B, 0x8C, 0x82, 0x24, 0x00, 0x00, 0x00, // mov ecx, [rdx+rax*4+0x24]
            0x48, 0x03, 0xCA, // add rcx, rdx
            0xFF, 0xE1, // jmp rcx
            0x90, 0x90, 0x90, 0x90, // case bodies at 0x1B to 0x1E
            0xC3, // ret, at 0x1F
            0xCC, 0xCC, 0xCC, 0xCC, // padding up to the table at 0x24
        ];
        // Entries are offsets from the code's start: cases at 0x1B, 0x1C and 0x1D.
        for entry in [0x1Bu32, 0x1C, 0x1D] {
            code.extend_from_slice(&entry.to_le_bytes());
        }
        code
    }

    #[test]
    fn reads_an_msvc_jump_table_with_the_bound_check_before_it() {
        let code = msvc_switch(2);
        let code: &'static [u8] = alloc::boxed::Box::leak(code.into_boxed_slice());
        // Walk only the code, not the table.
        let start = code.as_ptr() as u64;
        let ranges = [AddressRange::with_len(start, 0x20).unwrap()];
        let walk = walk(
            &Readable,
            &WalkRequest {
                ranges: &ranges,
                entries: &[start],
            },
        )
        .unwrap();
        assert!(walk.unfollowed.is_empty(), "{:?}", walk.unfollowed);
        let table: Vec<u64> = walk
            .branches
            .iter()
            .filter(|edge| edge.from == start + 0x19)
            .map(|edge| edge.to - start)
            .collect();
        assert_eq!(table, [0x1B, 0x1C, 0x1D]);
    }

    #[test]
    fn reads_a_jump_table_whose_bound_check_branches_to_it() {
        let mut code = vec![
            0x83, 0xF9, 0x02, // cmp ecx, 2
            0x76, 0x01, // jbe +1: to the table code at 0x06
            0xC3, // ret
            0x48, 0x63, 0xC1, // movsxd rax, ecx
            0x48, 0x89, 0x5C, 0x24, 0x08, // mov [rsp+8], rbx: a store, which leaves the registers alone
            0x48, 0x8D, 0x15, 0xEB, 0xFF, 0xFF, 0xFF, // lea rdx, [rip-21]: the start of the code
            0x8B, 0x8C, 0x82, 0x28, 0x00, 0x00, 0x00, // mov ecx, [rdx+rax*4+0x28]
            0x48, 0x03, 0xCA, // add rcx, rdx
            0xFF, 0xE1, // jmp rcx, at 0x1F
            0x90, 0x90, 0x90, // case bodies at 0x21 to 0x23
            0xC3, // ret, at 0x24
            0xCC, 0xCC, 0xCC, // padding up to the table at 0x28
        ];
        for entry in [0x21u32, 0x22, 0x23] {
            code.extend_from_slice(&entry.to_le_bytes());
        }
        let code: &'static [u8] = alloc::boxed::Box::leak(code.into_boxed_slice());
        let start = code.as_ptr() as u64;
        let ranges = [AddressRange::with_len(start, 0x25).unwrap()];
        let walk = walk(
            &Readable,
            &WalkRequest {
                ranges: &ranges,
                entries: &[start],
            },
        )
        .unwrap();
        assert!(walk.unfollowed.is_empty(), "{:?}", walk.unfollowed);
        let table: Vec<u64> = walk
            .branches
            .iter()
            .filter(|edge| edge.from == start + 0x1F)
            .map(|edge| edge.to - start)
            .collect();
        assert_eq!(table, [0x21, 0x22, 0x23]);
    }

    #[test]
    fn a_jump_table_whose_bound_check_another_branch_skips_is_unfollowed() {
        let mut code = msvc_switch(2);
        // Turn the case body at 0x1B into `jmp -0x18`, to the movsxd at 0x05, after the bound check.
        code[0x1B] = 0xEB;
        code[0x1C] = 0xE8;
        let code: &'static [u8] = alloc::boxed::Box::leak(code.into_boxed_slice());
        let start = code.as_ptr() as u64;
        let ranges = [AddressRange::with_len(start, 0x20).unwrap()];
        let walk = walk(
            &Readable,
            &WalkRequest {
                ranges: &ranges,
                entries: &[start],
            },
        )
        .unwrap();
        assert!(walk.unfollowed.iter().any(
            |unfollowed| unfollowed.address == start + 0x19 && unfollowed.reason == UnfollowedReason::IndirectJump
        ));
    }
}
