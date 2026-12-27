//! Decoding the instructions a patch will overwrite.
//!
//! The decoder finds an instruction's length, its flow control, its branch target and its RIP-relative address.
//! Its tables come from iced's instruction definitions (see `sidestep-x64-generator`),
//! and it accepts an instruction only if iced decodes it the same way:
//! the differential tests compare the two on random bytes and on the code of system libraries.
//! It rejects some encodings iced accepts,
//! such as those whose length differs between Intel and AMD processors and some unusual EVEX field combinations:
//! hooks rarely meet them, and each would need rules of its own to match iced.

mod form;
#[rustfmt::skip]
mod tables;

use alloc::vec::Vec;
use form::{
    Address, BROADCAST, DEFAULT_64, FORCE_64, Form, FormBranch, IGNORE_MOD, LOCK, Length, MEMORY_ONLY, MODRM, MOFFS,
    NO_66, OPMASK, OPMASK_REQUIRED, Prefix, REGISTER_ONLY, ROUNDING, Registers, SAE, Size, VSIB, W, ZEROING,
    ZEROING_NEEDS_REGISTER,
};
use sidestep_core::{Error, ErrorKind, Result, fallible};

pub use form::Flow;

/// The longest x64 instruction, in bytes.
const MAX_INSTRUCTION_LEN: usize = 15;

/// A decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instruction {
    address: u64,
    len: u8,
    flow: Flow,
    branch: Option<Branch>,
    rip_relative: Option<RipRelative>,
    lea: Option<Lea>,
    jumps_through_memory: bool,
    legacy: Option<LegacyOperands>,
}

/// The fields of a legacy instruction (one without a VEX, EVEX or XOP prefix) that name its operands,
/// for recognising short instruction sequences such as the code that reads a jump table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyOperands {
    /// The opcode map: 0 for one-byte opcodes, 1 for opcodes after `0F`, 2 after `0F 38`, 3 after `0F 3A`.
    pub map: u8,
    /// The opcode byte.
    pub opcode: u8,
    /// The REX prefix, or 0 if there is none.
    pub rex: u8,
    /// Whether a `66` prefix is present.
    pub operand_size_prefix: bool,
    /// The ModRM byte, if the instruction has one.
    pub modrm: Option<u8>,
    /// The SIB byte, if the instruction has one.
    pub sib: Option<u8>,
    /// The memory operand's displacement, sign-extended, or 0 if there is none.
    pub displacement: i32,
    /// The immediate operand, sign-extended, if it is 1, 2 or 4 bytes long.
    pub immediate: Option<i64>,
}

impl LegacyOperands {
    /// The ModRM `reg` field extended by REX.R: a register number from 0 (`rax`) to 15 (`r15`), or an opcode extension.
    pub fn reg(&self) -> Option<u8> {
        let modrm = self.modrm?;
        Some((modrm >> 3 & 7) | (self.rex & 4) << 1)
    }

    /// The register the ModRM `rm` field names, extended by REX.B, if the operand is a register.
    pub fn rm_register(&self) -> Option<u8> {
        let modrm = self.modrm?;
        (modrm >> 6 == 3).then_some((modrm & 7) | (self.rex & 1) << 3)
    }

    /// The base and index registers and the scale of a memory operand that has a SIB byte.
    /// The base is `None` when the SIB byte names none, and so is the index.
    pub fn sib_memory(&self) -> Option<SibMemory> {
        let modrm = self.modrm?;
        let sib = self.sib?;
        let mode = modrm >> 6;
        let base = sib & 7;
        let index = (sib >> 3 & 7) | (self.rex & 2) << 2;
        Some(SibMemory {
            base: (!(mode == 0 && base == 5)).then_some(base | (self.rex & 1) << 3),
            index: (index != 4).then_some(index),
            scale: 1 << (sib >> 6),
        })
    }

    /// Whether REX.W is set, which makes most instructions operate on 64 bits.
    pub fn is_64_bit(&self) -> bool {
        self.rex & 8 != 0
    }
}

/// A memory operand of the form `[base + index * scale + displacement]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SibMemory {
    /// The base register, 0 to 15.
    pub base: Option<u8>,
    /// The index register, 0 to 15.
    pub index: Option<u8>,
    /// 1, 2, 4 or 8.
    pub scale: u8,
}

/// A branch with a target relative to the next instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Branch {
    /// What kind of branch it is.
    pub kind: BranchKind,
    /// The address the branch goes to.
    pub target: u64,
}

/// The kinds of relative branches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchKind {
    /// `jmp rel8` or `jmp rel32`.
    Jump,
    /// `call rel32`.
    Call,
    /// `jcc rel8` or `jcc rel32`, with the condition in the low four bits of the opcode.
    Conditional {
        /// The condition, as in the opcodes `70` to `7F`.
        condition: u8,
    },
    /// `loop`, `loope`, `loopne`, `jecxz` or `jrcxz`, which exist only with an 8-bit displacement,
    /// in the last byte of the instruction.
    CounterLoop,
    /// `xbegin`, whose target is the abort handler.
    Xbegin,
}

/// A memory operand relative to the next instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RipRelative {
    /// The offset of the 32-bit displacement in the instruction.
    pub displacement_offset: u8,
    /// The address the operand refers to.
    pub target: u64,
}

/// `lea reg, [...]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lea {
    /// The number of the destination register, 0 (`rax`) to 15 (`r15`).
    pub register: u8,
    /// The operand size in bits: 16, 32 or 64.
    pub size: u8,
}

impl Instruction {
    /// The address the instruction was decoded at.
    pub fn address(&self) -> u64 {
        self.address
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// Always false: an instruction is at least one byte long.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The address of the next instruction.
    pub fn next_address(&self) -> u64 {
        self.address.wrapping_add(u64::from(self.len))
    }

    /// How the instruction affects the flow of execution.
    pub fn flow(&self) -> Flow {
        self.flow
    }

    /// Whether execution can continue with the next instruction.
    pub fn falls_through(&self) -> bool {
        !matches!(
            self.flow,
            Flow::Return | Flow::UnconditionalBranch | Flow::IndirectBranch | Flow::Interrupt | Flow::Exception
        )
    }

    /// The relative branch, if the instruction is one.
    pub fn branch(&self) -> Option<Branch> {
        self.branch
    }

    /// The RIP-relative memory operand, if the instruction has one.
    pub fn rip_relative(&self) -> Option<RipRelative> {
        self.rip_relative
    }

    /// The destination of `lea`, if the instruction is one.
    pub fn lea(&self) -> Option<Lea> {
        self.lea
    }

    /// Whether the instruction is a near `jmp` through memory or a register, such as `jmp [rip+x]`.
    pub fn jumps_through_memory(&self) -> bool {
        self.jumps_through_memory
    }

    /// The operand fields, if the instruction is a legacy one.
    pub fn legacy(&self) -> Option<LegacyOperands> {
        self.legacy
    }
}

/// Decodes the instruction at the start of `code`, which is the memory at `address`.
///
/// Returns `None` if the bytes are not an instruction the decoder accepts, or if `code` ends inside the instruction.
pub fn decode(code: &[u8], address: u64) -> Option<Instruction> {
    let code = code.get(..MAX_INSTRUCTION_LEN).unwrap_or(code);
    Decoder {
        code,
        address,
        position: 0,
    }
    .decode()
}

/// Decodes whole instructions from `code`, which is the memory at `address`,
/// until they cover at least `min_len` bytes.
///
/// Fails with [`ErrorKind::TargetTooShort`] if an instruction that never falls through
/// (a return, an unconditional jump, an interrupt such as `int3`, or `ud2`)
/// ends before `min_len` bytes are covered: the patch would then overwrite whatever follows the code.
/// Fails with [`ErrorKind::InvalidArgument`] if `code` ends first, so pass at least `min_len + 15` bytes when you can.
pub fn decode_covering(code: &[u8], address: u64, min_len: usize) -> Result<Vec<Instruction>> {
    let mut instructions = Vec::new();
    let mut covered = 0usize;
    while covered < min_len {
        let here = address.wrapping_add(covered as u64);
        let rest = code.get(covered..).unwrap_or_default();
        if rest.is_empty() {
            return Err(Error::new(ErrorKind::InvalidArgument).at(here));
        }
        let Some(instruction) = decode(rest, here) else {
            let shown = rest.get(..MAX_INSTRUCTION_LEN).unwrap_or(rest);
            return Err(Error::new(ErrorKind::InvalidInstruction)
                .at(here)
                .with_instruction(shown));
        };
        covered = covered.saturating_add(instruction.len());
        if !instruction.falls_through() && covered < min_len {
            let bytes = rest.get(..instruction.len()).unwrap_or(rest);
            return Err(Error::new(ErrorKind::TargetTooShort).at(here).with_instruction(bytes));
        }
        fallible::push(&mut instructions, instruction)?;
    }
    Ok(instructions)
}

/// The encoding spaces of the tables, each indexed by one opcode byte.
mod space {
    pub(super) const LEGACY: usize = 0;
    pub(super) const LEGACY_0F: usize = 1;
    pub(super) const LEGACY_0F38: usize = 2;
    pub(super) const LEGACY_0F3A: usize = 3;
    pub(super) const LEGACY_3DNOW: usize = 4;
    pub(super) const VEX_0F: usize = 5;
    pub(super) const EVEX_0F: usize = 8;
    pub(super) const EVEX_MAP5: usize = 11;
    pub(super) const XOP_8: usize = 13;
}

/// The forms of an opcode in a space.
fn forms(space: usize, opcode: u8) -> &'static [Form] {
    let index = space.wrapping_mul(256).wrapping_add(usize::from(opcode));
    let first = tables::FIRST_FORM.get(index).copied();
    let end = tables::FIRST_FORM.get(index.wrapping_add(1)).copied();
    match (first, end) {
        (Some(first), Some(end)) => tables::FORMS
            .get(usize::from(first)..usize::from(end))
            .unwrap_or_default(),
        _ => &[],
    }
}

/// The fields of a VEX, EVEX or XOP prefix.
/// Each register extension bit is true when it adds to the register number, though the prefix stores it inverted.
#[derive(Clone, Copy, Debug, Default)]
struct Vector {
    evex: bool,
    r: bool,
    x: bool,
    b: bool,
    /// EVEX `R'`.
    r_high: bool,
    /// EVEX `V'`.
    v_high: bool,
    vvvv: u8,
    w: bool,
    /// `L`, or EVEX `L'L`.
    length: u8,
    /// EVEX `aaa`.
    opmask: u8,
    /// EVEX `z`.
    zeroing: bool,
    /// EVEX `b`.
    broadcast: bool,
}

/// What the prefixes before the opcode set.
#[derive(Clone, Copy, Debug, Default)]
struct Prefixes {
    operand_size: bool,
    address_size: bool,
    lock: bool,
    /// The last of `F2` and `F3`.
    repeat: Option<u8>,
    rex: Option<u8>,
}

impl Prefixes {
    fn mandatory(&self) -> Prefix {
        match (self.repeat, self.operand_size) {
            (Some(0xF3), _) => Prefix::PF3,
            (Some(_), _) => Prefix::PF2,
            (None, true) => Prefix::P66,
            (None, false) => Prefix::NoPrefix,
        }
    }

    fn rex_bit(&self, bit: u8) -> bool {
        self.rex.is_some_and(|rex| rex & bit != 0)
    }
}

/// The ModRM byte and what follows it.
#[derive(Clone, Copy, Debug)]
struct ModRm {
    byte: u8,
    /// The operand is a register: `mod` is 3, or the form ignores `mod`.
    register: bool,
    sib: Option<u8>,
    rip_relative_offset: Option<u8>,
    displacement: i32,
}

struct Decoder<'a> {
    code: &'a [u8],
    address: u64,
    position: usize,
}

fn is_legacy_prefix(byte: u8) -> bool {
    matches!(
        byte,
        0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3
    )
}

impl Decoder<'_> {
    fn peek(&self) -> Option<u8> {
        self.code.get(self.position).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.position = self.position.wrapping_add(1);
        Some(byte)
    }

    fn skip(&mut self, count: usize) -> Option<()> {
        let end = self.position.checked_add(count)?;
        (end <= self.code.len()).then(|| self.position = end)
    }

    fn read_signed(&mut self, size: u8) -> Option<i64> {
        let start = self.position;
        self.skip(usize::from(size))?;
        let bytes = self.code.get(start..self.position)?;
        Some(match *bytes {
            [a] => i64::from(a as i8),
            [a, b] => i64::from(i16::from_le_bytes([a, b])),
            [a, b, c, d] => i64::from(i32::from_le_bytes([a, b, c, d])),
            _ => return None,
        })
    }

    fn decode(mut self) -> Option<Instruction> {
        let mut prefixes = Prefixes::default();
        while let Some(byte) = self.peek().filter(|&byte| is_legacy_prefix(byte)) {
            match byte {
                0x66 => prefixes.operand_size = true,
                0x67 => prefixes.address_size = true,
                0xF0 => prefixes.lock = true,
                0xF2 | 0xF3 => prefixes.repeat = Some(byte),
                _ => {}
            }
            self.next()?;
        }
        if let Some(rex) = self.peek().filter(|byte| byte & 0xF0 == 0x40) {
            self.next()?;
            // A REX prefix counts only right before the opcode; sidestep refuses one anywhere else.
            let next = self.peek()?;
            if is_legacy_prefix(next) || next & 0xF0 == 0x40 {
                return None;
            }
            prefixes.rex = Some(rex);
        }

        match self.next()? {
            escape @ (0xC4 | 0xC5 | 0x62) => self.decode_vector(escape, prefixes),
            0x8F if self.peek()? & 0x1F >= 8 => self.decode_vector(0x8F, prefixes),
            0x0F => match self.next()? {
                0x38 => {
                    let opcode = self.next()?;
                    self.finish(space::LEGACY_0F38, opcode, prefixes, None, None)
                }
                0x3A => {
                    let opcode = self.next()?;
                    self.finish(space::LEGACY_0F3A, opcode, prefixes, None, None)
                }
                0x0F => {
                    // 3DNow! puts its opcode after ModRM and the displacement.
                    let modrm = self.read_modrm(false)?;
                    let opcode = self.next()?;
                    self.finish(space::LEGACY_3DNOW, opcode, prefixes, None, Some(modrm))
                }
                opcode => self.finish(space::LEGACY_0F, opcode, prefixes, None, None),
            },
            opcode => self.finish(space::LEGACY, opcode, prefixes, None, None),
        }
    }

    fn decode_vector(mut self, escape: u8, prefixes: Prefixes) -> Option<Instruction> {
        if prefixes.rex.is_some() || prefixes.operand_size || prefixes.repeat.is_some() || prefixes.lock {
            return None;
        }
        let mut vector = Vector::default();
        let pp;
        let space;
        match escape {
            0xC5 => {
                let byte = self.next()?;
                vector.r = byte & 0x80 == 0;
                vector.vvvv = !byte >> 3 & 0x0F;
                vector.length = byte >> 2 & 1;
                pp = byte & 3;
                space = space::VEX_0F;
            }
            0xC4 | 0x8F => {
                let first = self.next()?;
                let second = self.next()?;
                vector.r = first & 0x80 == 0;
                vector.x = first & 0x40 == 0;
                vector.b = first & 0x20 == 0;
                let map = usize::from(first & 0x1F);
                space = match (escape, map) {
                    (0xC4, 1..=3) => space::VEX_0F.wrapping_add(map).wrapping_sub(1),
                    (0x8F, 8..=10) => space::XOP_8.wrapping_add(map).wrapping_sub(8),
                    _ => return None,
                };
                vector.w = second & 0x80 != 0;
                vector.vvvv = !second >> 3 & 0x0F;
                vector.length = second >> 2 & 1;
                pp = second & 3;
            }
            _ => {
                let p0 = self.next()?;
                let p1 = self.next()?;
                let p2 = self.next()?;
                if p0 & 0x08 != 0 || p1 & 0x04 == 0 {
                    return None;
                }
                vector.evex = true;
                vector.r = p0 & 0x80 == 0;
                vector.x = p0 & 0x40 == 0;
                vector.b = p0 & 0x20 == 0;
                vector.r_high = p0 & 0x10 == 0;
                space = match p0 & 7 {
                    map @ 1..=3 => space::EVEX_0F.wrapping_add(usize::from(map)).wrapping_sub(1),
                    map @ 5..=6 => space::EVEX_MAP5.wrapping_add(usize::from(map)).wrapping_sub(5),
                    _ => return None,
                };
                vector.w = p1 & 0x80 != 0;
                vector.vvvv = !p1 >> 3 & 0x0F;
                pp = p1 & 3;
                vector.zeroing = p2 & 0x80 != 0;
                vector.length = p2 >> 5 & 3;
                vector.broadcast = p2 & 0x10 != 0;
                vector.v_high = p2 & 0x08 == 0;
                vector.opmask = p2 & 7;
            }
        }
        let mandatory = match pp {
            0 => Prefix::NoPrefix,
            1 => Prefix::P66,
            2 => Prefix::PF3,
            _ => Prefix::PF2,
        };
        let prefixes = Prefixes {
            repeat: None,
            operand_size: false,
            ..prefixes
        };
        let opcode = self.next()?;
        self.finish(space, opcode, prefixes, Some((vector, mandatory)), None)
    }

    /// Reads ModRM, the SIB byte and the displacement.
    fn read_modrm(&mut self, ignore_mod: bool) -> Option<ModRm> {
        let byte = self.next()?;
        let mode = byte >> 6;
        let rm = byte & 7;
        let mut modrm = ModRm {
            byte,
            register: ignore_mod || mode == 3,
            sib: None,
            rip_relative_offset: None,
            displacement: 0,
        };
        if modrm.register {
            return Some(modrm);
        }
        let mut displacement = match mode {
            1 => 1,
            2 => 4,
            _ => 0,
        };
        if rm == 4 {
            let sib = self.next()?;
            modrm.sib = Some(sib);
            if mode == 0 && sib & 7 == 5 {
                displacement = 4;
            }
        } else if mode == 0 && rm == 5 {
            modrm.rip_relative_offset = Some(self.position as u8);
            displacement = 4;
        }
        if displacement != 0 {
            // A 1- or 4-byte displacement always fits in an i32.
            modrm.displacement = self.read_signed(displacement)? as i32;
        }
        Some(modrm)
    }

    /// Picks the forms of `opcode` that match, reads the rest of the instruction, and checks that the forms agree on it.
    /// `modrm` is the ModRM already read, for 3DNow!.
    fn finish(
        mut self,
        space: usize,
        opcode: u8,
        prefixes: Prefixes,
        vector: Option<(Vector, Prefix)>,
        modrm: Option<ModRm>,
    ) -> Option<Instruction> {
        let address = self.address;
        let candidates = forms(space, opcode);
        let dispatched = candidates.iter().any(|form| form.prefix != Prefix::Unspecified);
        let mandatory = vector.map_or_else(|| prefixes.mandatory(), |(_, mandatory)| mandatory);
        let matching = candidates
            .iter()
            .filter(|form| before_modrm(form, &prefixes, vector.map(|(vector, _)| vector), mandatory, dispatched));

        // Every remaining form must agree on whether there is a ModRM byte and how to read it.
        let first = *matching.clone().next()?;
        let has_modrm = first.flags & MODRM != 0;
        let ignore_mod = first.flags & IGNORE_MOD != 0;
        if matching
            .clone()
            .any(|form| (form.flags & MODRM != 0) != has_modrm || (form.flags & IGNORE_MOD != 0) != ignore_mod)
        {
            return None;
        }
        let modrm = match (modrm, has_modrm) {
            (Some(modrm), _) => Some(modrm),
            (None, true) => Some(self.read_modrm(ignore_mod)?),
            (None, false) => None,
        };
        if let Some(modrm) = modrm {
            if prefixes.address_size && modrm.rip_relative_offset.is_some() {
                // With 67, the operand is relative to the 32-bit instruction pointer.
                return None;
            }
            if prefixes.lock && modrm.register {
                return None;
            }
        }
        let mut matching = matching.filter(|form| after_modrm(form, modrm, vector.map(|(vector, _)| vector)));
        let first = *matching.next()?;
        if matching.any(|form| !same_outcome(form, &first)) {
            return None;
        }

        let effective_size = operand_size(&first, &prefixes)?;
        let immediate = if first.flags & MOFFS != 0 {
            if prefixes.address_size { 4 } else { 8 }
        } else {
            usize::from(first.immediate)
        };
        let immediate_start = self.position;
        self.skip(immediate)?;
        let immediate = match self.code.get(immediate_start..self.position) {
            Some(&[a]) => Some(i64::from(a as i8)),
            Some(&[a, b]) => Some(i64::from(i16::from_le_bytes([a, b]))),
            Some(&[a, b, c, d]) => Some(i64::from(i32::from_le_bytes([a, b, c, d]))),
            _ => None,
        };
        let displacement = match first.relative_size {
            0 => None,
            1 | 4 => Some(self.read_signed(first.relative_size)?),
            _ => return None,
        };

        let len = self.position as u8;
        let next = address.wrapping_add(u64::from(len));
        let branch_kind = match first.branch {
            FormBranch::JmpShort | FormBranch::JmpNear => Some(BranchKind::Jump),
            FormBranch::CallNear => Some(BranchKind::Call),
            FormBranch::JccShort | FormBranch::JccNear => Some(BranchKind::Conditional {
                condition: opcode & 0x0F,
            }),
            FormBranch::CounterLoop => Some(BranchKind::CounterLoop),
            FormBranch::Xbegin => Some(BranchKind::Xbegin),
            FormBranch::NoBranch | FormBranch::JmpNearIndirect => None,
        };
        let branch = match (branch_kind, displacement) {
            (Some(kind), Some(displacement)) => Some(Branch {
                kind,
                target: next.wrapping_add_signed(displacement),
            }),
            (None, None) => None,
            _ => return None,
        };
        let rip_relative = match modrm.and_then(|modrm| modrm.rip_relative_offset) {
            Some(offset) => {
                let start = usize::from(offset);
                let bytes = self.code.get(start..start.checked_add(4)?)?;
                let displacement = i32::from_le_bytes(bytes.try_into().ok()?);
                Some(RipRelative {
                    displacement_offset: offset,
                    target: next.wrapping_add_signed(i64::from(displacement)),
                })
            }
            None => None,
        };
        let lea = match (space, opcode, modrm) {
            (space::LEGACY, 0x8D, Some(modrm)) => Some(Lea {
                register: (modrm.byte >> 3 & 7) | if prefixes.rex_bit(4) { 8 } else { 0 },
                size: match effective_size {
                    Size::O16 => 16,
                    Size::O64 => 64,
                    _ => 32,
                },
            }),
            _ => None,
        };
        Some(Instruction {
            address,
            len,
            flow: first.flow,
            branch,
            rip_relative,
            lea,
            jumps_through_memory: first.branch == FormBranch::JmpNearIndirect,
            legacy: match (vector, space) {
                (None, space::LEGACY..=space::LEGACY_0F3A) => Some(LegacyOperands {
                    map: space as u8,
                    opcode,
                    rex: prefixes.rex.unwrap_or(0) & 0x0F,
                    operand_size_prefix: prefixes.operand_size,
                    modrm: modrm.map(|modrm| modrm.byte),
                    sib: modrm.and_then(|modrm| modrm.sib),
                    displacement: modrm.map_or(0, |modrm| modrm.displacement),
                    immediate,
                }),
                _ => None,
            },
        })
    }
}

/// The operand size of a legacy form, or `None` if `66` would make it differ between processors.
fn operand_size(form: &Form, prefixes: &Prefixes) -> Option<Size> {
    let w = prefixes.rex_bit(8);
    // An explicit 66 prefix selects the instruction and does not change the operand size.
    let size_prefix = prefixes.operand_size && form.prefix != Prefix::P66;
    Some(if form.flags & FORCE_64 != 0 {
        if size_prefix {
            return None;
        }
        Size::O64
    } else if w {
        Size::O64
    } else if size_prefix {
        Size::O16
    } else if form.flags & DEFAULT_64 != 0 {
        Size::O64
    } else {
        Size::O32
    })
}

/// Whether `form` matches what precedes the ModRM byte.
fn before_modrm(form: &Form, prefixes: &Prefixes, vector: Option<Vector>, mandatory: Prefix, dispatched: bool) -> bool {
    let prefix_matches = match form.prefix {
        Prefix::Unspecified if dispatched => matches!(mandatory, Prefix::NoPrefix | Prefix::P66),
        Prefix::Unspecified => true,
        prefix => prefix == mandatory,
    };
    let address_matches = match form.address {
        Address::AnyAddress => true,
        Address::A32 => prefixes.address_size,
        Address::A64 => !prefixes.address_size,
    };
    if !prefix_matches
        || !address_matches
        || (prefixes.lock && form.flags & LOCK == 0)
        || (prefixes.operand_size && form.flags & NO_66 != 0)
    {
        return false;
    }
    let Some(vector) = vector else {
        return match (form.size, operand_size(form, prefixes)) {
            (_, None) => false,
            (Size::AnySize, Some(_)) => true,
            (size, Some(effective)) => size == effective,
        };
    };
    let w_matches = match form.w {
        W::AnyW => true,
        W::W0 => !vector.w,
        W::W1 => vector.w,
    };
    // EVEX lengths depend on ModRM too; `after_modrm` checks them.
    let length_matches = vector.evex
        || match form.length {
            Length::AnyLength => true,
            Length::L128 => vector.length == 0,
            Length::L256 => vector.length == 1,
            Length::L512 => false,
        };
    w_matches && length_matches
}

/// Whether `form` matches ModRM and, for EVEX, the fields whose meaning depends on it.
fn after_modrm(form: &Form, modrm: Option<ModRm>, vector: Option<Vector>) -> bool {
    if let Some(modrm) = modrm {
        if modrm.byte & form.modrm_mask != form.modrm_value {
            return false;
        }
        if (form.flags & MEMORY_ONLY != 0 && modrm.register)
            || (form.flags & REGISTER_ONLY != 0 && !modrm.register)
            || (form.flags & VSIB != 0 && modrm.sib.is_none())
        {
            return false;
        }
    }
    let Some(vector) = vector else {
        return true;
    };
    let register = modrm.is_some_and(|modrm| modrm.register);
    if vector.evex && !evex_fields_match(form, &vector, register) {
        return false;
    }
    // The fifth register bits exist only in EVEX. In VEX and XOP they stay false.
    let reg_matches = match form.reg {
        Registers::Vector => true,
        Registers::General => !vector.r_high,
        Registers::Restricted | Registers::Unconstrained => !vector.r && !vector.r_high,
    };
    let rm_matches = !register
        || match form.rm {
            Registers::Vector => true,
            Registers::General => !(vector.evex && vector.x),
            Registers::Restricted | Registers::Unconstrained => !vector.b && !(vector.evex && vector.x),
        };
    let vvvv_matches = match form.vvvv {
        Registers::Vector => true,
        Registers::General => !vector.v_high,
        Registers::Restricted => vector.vvvv < 8 && !vector.v_high,
        Registers::Unconstrained => vector.vvvv == 0 && !vector.v_high,
    };
    reg_matches && rm_matches && vvvv_matches
}

/// The EVEX length, broadcast, opmask and zeroing fields.
fn evex_fields_match(form: &Form, vector: &Vector, register: bool) -> bool {
    let has = |flag: u32| form.flags & flag != 0;
    let length_matches = if vector.broadcast && register {
        // `b` on a register form gives a rounding mode or suppresses exceptions, and `L'L` is then not a length.
        // For a form with a fixed length, iced takes the 512-bit form; sidestep also wants `L'L` to say 512.
        (has(ROUNDING) || has(SAE))
            && matches!(form.length, Length::AnyLength | Length::L512)
            && (form.length == Length::AnyLength || vector.length == 2)
    } else {
        (!vector.broadcast || has(BROADCAST))
            && match form.length {
                Length::AnyLength => vector.length != 3,
                Length::L128 => vector.length == 0,
                Length::L256 => vector.length == 1,
                Length::L512 => vector.length == 2,
            }
    };
    let opmask_matches = if vector.opmask == 0 {
        !has(OPMASK_REQUIRED)
    } else {
        has(OPMASK)
    };
    let zeroing_matches =
        !vector.zeroing || (has(ZEROING) && vector.opmask != 0 && (register || !has(ZEROING_NEEDS_REGISTER)));
    length_matches && opmask_matches && zeroing_matches
}

/// Whether two forms give the same length and flow control.
fn same_outcome(a: &Form, b: &Form) -> bool {
    a.immediate == b.immediate
        && a.relative_size == b.relative_size
        && (a.flags & MOFFS) == (b.flags & MOFFS)
        && a.flow == b.flow
        && a.branch == b.branch
        && (a.flags & (FORCE_64 | DEFAULT_64)) == (b.flags & (FORCE_64 | DEFAULT_64))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x7FF6_0000_1000;

    #[test]
    fn stops_once_covered() {
        // mov [rsp+8], rbx; push rdi; sub rsp, 0x20; mov rdi, rcx
        let code = [
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xF9,
        ];
        let instructions = decode_covering(&code, BASE, 5).unwrap();
        assert_eq!(instructions.len(), 1);
        let instructions = decode_covering(&code, BASE, 6).unwrap();
        assert_eq!(instructions.len(), 2);
    }

    #[test]
    fn refuses_code_that_ends_early() {
        // xor eax, eax; ret; int3 ...
        let code = [0x31, 0xC0, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC];
        let error = decode_covering(&code, BASE, 5).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TargetTooShort);
        assert_eq!(error.address(), Some(BASE + 2));
    }

    #[test]
    fn accepts_a_final_instruction_that_ends_the_code() {
        // mov eax, 1; ret
        let code = [0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];
        assert_eq!(decode_covering(&code, BASE, 6).unwrap().len(), 2);
    }

    #[test]
    fn reports_invalid_bytes() {
        let code = [0x0F, 0x0B, 0x90, 0x90, 0x90, 0x90, 0x90]; // ud2 is valid but never falls through
        assert_eq!(
            decode_covering(&code, BASE, 5).unwrap_err().kind(),
            ErrorKind::TargetTooShort
        );
        let code = [0x06, 0x90, 0x90, 0x90, 0x90, 0x90]; // push es does not exist in 64-bit mode
        assert_eq!(
            decode_covering(&code, BASE, 5).unwrap_err().kind(),
            ErrorKind::InvalidInstruction
        );
    }

    #[test]
    fn reports_running_out_of_bytes() {
        let code = [0x90, 0x90];
        assert_eq!(
            decode_covering(&code, BASE, 5).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn decodes_branches_and_rip_relative_operands() {
        let jump = decode(&[0xE9, 0x00, 0x01, 0x00, 0x00], BASE).unwrap();
        assert_eq!(jump.len(), 5);
        assert_eq!(jump.flow(), Flow::UnconditionalBranch);
        assert_eq!(jump.branch().unwrap().target, BASE + 5 + 0x100);

        let je = decode(&[0x0F, 0x84, 0xFA, 0xFF, 0xFF, 0xFF], BASE).unwrap();
        assert_eq!(je.branch().unwrap().kind, BranchKind::Conditional { condition: 4 });
        assert_eq!(je.branch().unwrap().target, BASE);

        // cmp dword [rip+0x10], 1: the immediate after the displacement counts toward the next address.
        let cmp = decode(&[0x83, 0x3D, 0x10, 0x00, 0x00, 0x00, 0x01], BASE).unwrap();
        let operand = cmp.rip_relative().unwrap();
        assert_eq!(operand.displacement_offset, 2);
        assert_eq!(operand.target, BASE + 7 + 0x10);

        // lea r10, [rip+0x100]
        let lea = decode(&[0x4C, 0x8D, 0x15, 0x00, 0x01, 0x00, 0x00], BASE).unwrap();
        assert_eq!(lea.lea(), Some(Lea { register: 10, size: 64 }));
    }
}
