//! Relocating the instructions a patch overwrites, so they run correctly from a trampoline.
//!
//! Every instruction gets one of up to three forms:
//! the short form it may already have, a near form with a 32-bit displacement,
//! or an absolute form that reaches any address.
//! Planning starts with the smallest form and upgrades an instruction only when its form cannot reach its target
//! from the address the current layout gives it,
//! then lays the code out again.
//! Forms only ever grow, so the layout settles after a few passes.
//!
//! Sizes of the forms, in bytes:
//!
//! | Instruction | Short | Near | Absolute |
//! |---|---|---|---|
//! | `jmp` | 2 | 5 | 14: `jmp [rip+0]`, then the 8-byte target |
//! | `call` | none | 5 | 16: `call [rip+2]`, `jmp +8`, then the 8-byte target |
//! | `jcc` | 2 | 6 | 16: the inverted `jcc` over a 14-byte absolute `jmp` |
//! | `loop`, `loope`, `loopne`, `jecxz`, `jrcxz` | 2 or 3 | 9 or 10 | 18 or 19 |
//! | RIP-relative memory operand | none | original size | `lea` only: `mov reg, imm` |

use alloc::vec::Vec;
use iced_x86::{Code, Encoder, Instruction, OpKind};
use sidestep_core::arch::Relocated;
use sidestep_core::{Displacement, Error, ErrorKind, Result, fallible};

/// Relocates `instructions`, which were decoded from `code` (the memory at their original address),
/// to run from `new_address`, and appends a jump to `resume_address`.
///
/// A branch to the start of one of `instructions` goes to that instruction's relocated form.
/// Fails with [`ErrorKind::Unrelocatable`] if an instruction cannot run from `new_address`:
/// a branch into the middle of an instruction, a RIP-relative memory operand that `new_address` cannot reach
/// (other than in `lea`), or an instruction such as `xbegin` that sidestep does not relocate.
pub fn relocate(code: &[u8], instructions: &[Instruction], new_address: u64, resume_address: u64) -> Result<Relocated> {
    let Some(first) = instructions.first() else {
        return Ok(Relocated {
            code: encode_jump_alone(new_address, resume_address)?,
            map: Vec::new(),
        });
    };
    let original_start = first.ip();
    let mut items = fallible::vec_with_capacity(instructions.len().saturating_add(1))?;
    for instruction in instructions {
        fallible::push(&mut items, Item::classify(instruction, instructions, code, original_start)?)?;
    }
    let resume = Item {
        original: None,
        bytes: &[],
        kind: Kind::Jump(Target::External(resume_address)),
        form: Form::Short,
    };
    fallible::push(&mut items, resume)?;

    let mut sizes = fallible::vec_with_capacity(items.len())?;
    for item in &items {
        fallible::push(&mut sizes, item.initial_size())?;
    }
    let mut offsets = fallible::vec_with_capacity(items.len())?;
    let mut encoder = Encoder::new(64);
    for _pass in 0..MAX_LAYOUT_PASSES {
        offsets.clear();
        let mut offset = 0usize;
        for size in &sizes {
            fallible::push(&mut offsets, offset)?;
            offset = offset.checked_add(*size).ok_or(Error::new(ErrorKind::Unrelocatable).at(original_start))?;
        }
        let address_of = |offset: usize| {
            new_address
                .checked_add(offset as u64)
                .ok_or(Error::new(ErrorKind::OutOfRange).at(new_address))
        };

        let mut changed = false;
        let mut output = fallible::vec_with_capacity(offset)?;
        for ((item, size), &offset) in items.iter_mut().zip(sizes.iter_mut()).zip(&offsets) {
            let resolve = |target: Target| match target {
                Target::External(address) => Ok(address),
                Target::Internal(index) => offsets
                    .get(index)
                    .ok_or(Error::new(ErrorKind::InvalidArgument).at(original_start))
                    .and_then(|&offset| address_of(offset)),
            };
            match item.encode(address_of(offset)?, resolve, &mut encoder) {
                Ok(bytes) => {
                    if bytes.len() != *size {
                        *size = bytes.len();
                        changed = true;
                    }
                    fallible::extend_from_slice(&mut output, &bytes)?;
                }
                Err(Failure::DoesNotFit) => {
                    item.upgrade()?;
                    changed = true;
                }
                Err(Failure::Error(error)) => return Err(error),
            }
        }

        if !changed {
            let mut map = fallible::vec_with_capacity(instructions.len())?;
            for (item, &offset) in items.iter().zip(&offsets) {
                if let Some(original) = item.original {
                    let from = original.ip().wrapping_sub(original_start) as u32;
                    fallible::push(&mut map, (from, offset as u32))?;
                }
            }
            return Ok(Relocated { code: output, map });
        }
    }
    // Forms only grow and each instruction has at most three, so the layout settles long before this.
    Err(Error::new(ErrorKind::Unrelocatable).at(original_start))
}

const MAX_LAYOUT_PASSES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Form {
    Short,
    Near,
    Absolute,
}

#[derive(Clone, Copy, Debug)]
enum Target {
    External(u64),
    Internal(usize),
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    /// Has no operand that depends on its address, so its bytes are copied unchanged.
    Copy,
    RipRelative,
    Jump(Target),
    Call(Target),
    ConditionalJump(Target),
    /// `loop`, `loope`, `loopne`, `jecxz` and `jrcxz`, which exist only with an 8-bit displacement.
    CounterLoop(Target),
}

struct Item<'a> {
    original: Option<Instruction>,
    bytes: &'a [u8],
    kind: Kind,
    form: Form,
}

impl<'a> Item<'a> {
    fn classify(instruction: &Instruction, all: &[Instruction], code: &'a [u8], original_start: u64) -> Result<Self> {
        let offset = instruction.ip().wrapping_sub(original_start) as usize;
        let bytes = offset
            .checked_add(instruction.len())
            .and_then(|end| code.get(offset..end))
            .ok_or(Error::new(ErrorKind::InvalidArgument).at(instruction.ip()))?;
        let unrelocatable = || {
            Error::new(ErrorKind::Unrelocatable)
                .at(instruction.ip())
                .with_instruction(bytes)
        };

        let has_branch_operand = (0..instruction.op_count()).any(|operand| {
            matches!(
                instruction.op_kind(operand),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        });
        let (kind, form) = if has_branch_operand {
            let target =
                resolve_target(instruction.near_branch_target(), all, original_start).ok_or_else(unrelocatable)?;
            if instruction.is_jmp_short_or_near() {
                (Kind::Jump(target), Form::Short)
            } else if instruction.is_call_near() {
                (Kind::Call(target), Form::Near)
            } else if instruction.is_jcc_short_or_near() {
                (Kind::ConditionalJump(target), Form::Short)
            } else if instruction.is_loop() || instruction.is_loopcc() || instruction.is_jcx_short() {
                (Kind::CounterLoop(target), Form::Short)
            } else {
                return Err(unrelocatable());
            }
        } else if instruction.is_ip_rel_memory_operand() {
            (Kind::RipRelative, Form::Near)
        } else {
            (Kind::Copy, Form::Near)
        };
        Ok(Item {
            original: Some(*instruction),
            bytes,
            kind,
            form,
        })
    }

    fn initial_size(&self) -> usize {
        self.original.map_or(2, |original| original.len())
    }

    fn upgrade(&mut self) -> Result<()> {
        let can_be_absolute = match self.kind {
            Kind::Copy => false,
            Kind::RipRelative => self.original.is_some_and(|original| absolute_lea(&original).is_some()),
            Kind::Jump(_) | Kind::Call(_) | Kind::ConditionalJump(_) | Kind::CounterLoop(_) => true,
        };
        self.form = match self.form {
            Form::Short => Form::Near,
            Form::Near if can_be_absolute => Form::Absolute,
            _ => {
                let error = Error::new(ErrorKind::Unrelocatable).with_instruction(self.bytes);
                return Err(match self.original {
                    Some(original) => error.at(original.ip()),
                    None => error,
                });
            }
        };
        Ok(())
    }

    fn encode(
        &self,
        address: u64,
        resolve: impl Fn(Target) -> Result<u64>,
        encoder: &mut Encoder,
    ) -> core::result::Result<Vec<u8>, Failure> {
        let mut out = Vec::new();
        let after = |len: u64| address.checked_add(len).ok_or(Failure::DoesNotFit);
        match (self.kind, self.form) {
            (Kind::Copy, _) => fallible::extend_from_slice(&mut out, self.bytes)?,

            (Kind::RipRelative, Form::Absolute) => {
                let original = self.original.ok_or(Failure::DoesNotFit)?;
                let replacement = absolute_lea(&original).ok_or(Failure::DoesNotFit)?;
                emit(encoder, &replacement, address, &mut out)?;
            }
            (Kind::RipRelative, _) => emit(encoder, &self.original.ok_or(Failure::DoesNotFit)?, address, &mut out)?,

            (Kind::Jump(target), Form::Short) => {
                emit_branch(encoder, Code::Jmp_rel8_64, resolve(target)?, address, &mut out)?
            }
            (Kind::Jump(target), Form::Near) => {
                emit_branch(encoder, Code::Jmp_rel32_64, resolve(target)?, address, &mut out)?
            }
            (Kind::Jump(target), Form::Absolute) => emit_absolute_jump(resolve(target)?, &mut out)?,

            (Kind::Call(target), Form::Absolute) => {
                // call [rip+2]; jmp +8; dq target
                fallible::extend_from_slice(&mut out, &[0xFF, 0x15, 0x02, 0x00, 0x00, 0x00, 0xEB, 0x08])?;
                fallible::extend_from_slice(&mut out, &resolve(target)?.to_le_bytes())?;
            }
            (Kind::Call(target), _) => {
                emit_branch(encoder, Code::Call_rel32_64, resolve(target)?, address, &mut out)?
            }

            (Kind::ConditionalJump(target), form) => {
                let mut instruction = self.original.ok_or(Failure::DoesNotFit)?;
                match form {
                    Form::Short | Form::Near => {
                        if form == Form::Short {
                            instruction.as_short_branch();
                        } else {
                            instruction.as_near_branch();
                        }
                        instruction.set_near_branch64(resolve(target)?);
                        emit(encoder, &instruction, address, &mut out)?;
                    }
                    Form::Absolute => {
                        instruction.negate_condition_code();
                        instruction.as_short_branch();
                        instruction.set_near_branch64(after(2 + ABSOLUTE_JUMP_LEN)?);
                        emit(encoder, &instruction, address, &mut out)?;
                        emit_absolute_jump(resolve(target)?, &mut out)?;
                    }
                }
            }

            (Kind::CounterLoop(target), Form::Short) => {
                let mut instruction = self.original.ok_or(Failure::DoesNotFit)?;
                instruction.set_near_branch64(resolve(target)?);
                emit(encoder, &instruction, address, &mut out)?;
            }
            (Kind::CounterLoop(target), form) => {
                // loop taken; jmp short not_taken; taken: jmp target; not_taken:
                let mut instruction = self.original.ok_or(Failure::DoesNotFit)?;
                let taken = after((instruction.len() as u64).saturating_add(2))?;
                let jump_len = if form == Form::Near { 5 } else { ABSOLUTE_JUMP_LEN };
                instruction.set_near_branch64(taken);
                emit(encoder, &instruction, address, &mut out)?;
                fallible::extend_from_slice(&mut out, &[0xEB, jump_len as u8])?;
                if form == Form::Near {
                    emit_branch(encoder, Code::Jmp_rel32_64, resolve(target)?, taken, &mut out)?;
                } else {
                    emit_absolute_jump(resolve(target)?, &mut out)?;
                }
            }
        }
        Ok(out)
    }
}

/// Why an instruction could not be encoded in its current form.
enum Failure {
    /// The form cannot reach its target from this address; a larger form may.
    DoesNotFit,
    /// Something no form can fix, such as running out of memory.
    Error(Error),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Failure::Error(error)
    }
}

pub(crate) const ABSOLUTE_JUMP_LEN: u64 = 14;

/// Maps a branch target to an instruction of the block, or to an address outside it.
/// Returns `None` for a target inside an instruction of the block.
fn resolve_target(target: u64, all: &[Instruction], original_start: u64) -> Option<Target> {
    let end = all.last().map_or(original_start, Instruction::next_ip);
    if target < original_start || target >= end {
        return Some(Target::External(target));
    }
    all.iter()
        .position(|instruction| instruction.ip() == target)
        .map(Target::Internal)
}

/// `mov reg, imm` loading the address a RIP-relative `lea` computes, or `None` if `instruction` is not such a `lea`.
fn absolute_lea(instruction: &Instruction) -> Option<Instruction> {
    let address = instruction.ip_rel_memory_address();
    match instruction.code() {
        Code::Lea_r64_m => Instruction::with2(Code::Mov_r64_imm64, instruction.op0_register(), address).ok(),
        // A 32-bit lea keeps the low 32 bits of the address.
        Code::Lea_r32_m => Instruction::with2(Code::Mov_r32_imm32, instruction.op0_register(), address as u32).ok(),
        _ => None,
    }
}

fn emit(
    encoder: &mut Encoder,
    instruction: &Instruction,
    address: u64,
    out: &mut Vec<u8>,
) -> core::result::Result<(), Failure> {
    encoder.encode(instruction, address).map_err(|_| Failure::DoesNotFit)?;
    fallible::extend_from_slice(out, &encoder.take_buffer())?;
    Ok(())
}

fn emit_branch(
    encoder: &mut Encoder,
    code: Code,
    target: u64,
    address: u64,
    out: &mut Vec<u8>,
) -> core::result::Result<(), Failure> {
    let (reach, len) = if matches!(code, Code::Jmp_rel8_64) {
        (Displacement::Rel8, 2)
    } else {
        (Displacement::Rel32, 5)
    };
    let end = address.checked_add(len).ok_or(Failure::DoesNotFit)?;
    if !reach.reaches(end, target) {
        return Err(Failure::DoesNotFit);
    }
    let instruction = Instruction::with_branch(code, target).map_err(|_| Failure::DoesNotFit)?;
    emit(encoder, &instruction, address, out)
}

fn emit_absolute_jump(target: u64, out: &mut Vec<u8>) -> Result<()> {
    fallible::extend_from_slice(out, &[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00])?;
    fallible::extend_from_slice(out, &target.to_le_bytes())
}

fn encode_jump_alone(address: u64, target: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut encoder = Encoder::new(64);
    match emit_branch(&mut encoder, Code::Jmp_rel32_64, target, address, &mut out) {
        Ok(()) => Ok(out),
        Err(Failure::Error(error)) => Err(error),
        Err(Failure::DoesNotFit) => {
            out.clear();
            emit_absolute_jump(target, &mut out)?;
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode_covering;
    use iced_x86::{ConditionCode, Decoder, DecoderOptions, Mnemonic, Register};

    const ORIGINAL: u64 = 0x7FF6_1000_0000;
    const NEAR: u64 = ORIGINAL - 0x1000_0000;
    const FAR: u64 = ORIGINAL + 0x2_0000_0000;

    fn relocate_bytes(code: &[u8], min_len: usize, new_address: u64) -> Result<(Relocated, Vec<Instruction>)> {
        let instructions = decode_covering(code, ORIGINAL, min_len)?;
        let resume = instructions.last().unwrap().next_ip();
        relocate(code, &instructions, new_address, resume).map(|relocated| (relocated, instructions))
    }

    /// Decodes relocated code, skipping the 8-byte targets stored after absolute jumps and calls.
    fn decode_all(code: &[u8], address: u64) -> Vec<Instruction> {
        let mut decoder = Decoder::with_ip(64, code, address, DecoderOptions::NONE);
        let mut out: Vec<Instruction> = Vec::new();
        while decoder.can_decode() {
            let instruction = decoder.decode();
            assert!(
                !instruction.is_invalid(),
                "relocated code does not decode at {:#X}",
                instruction.ip()
            );
            let jumps_over_stored_target = instruction.is_ip_rel_memory_operand()
                && instruction.mnemonic() == Mnemonic::Jmp
                && instruction.ip_rel_memory_address() == instruction.next_ip();
            let skips_stored_target = instruction.is_jmp_short()
                && instruction.near_branch_target() == instruction.next_ip() + 8
                && out.last().is_some_and(|previous| previous.mnemonic() == Mnemonic::Call);
            out.push(instruction);
            if jumps_over_stored_target || skips_stored_target {
                let position = decoder.position() + 8;
                if position >= code.len() {
                    break;
                }
                decoder.set_position(position).unwrap();
                decoder.set_ip(instruction.next_ip() + 8);
            }
        }
        out
    }

    fn qword_at(code: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes(code[offset..offset + 8].try_into().unwrap())
    }

    #[test]
    fn copies_position_independent_code_and_jumps_back() {
        // mov [rsp+8], rbx; push rdi
        let code = [0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0xCC];
        let (relocated, _) = relocate_bytes(&code, 6, NEAR).unwrap();
        assert_eq!(&relocated.code[..6], &code[..6]);
        let decoded = decode_all(&relocated.code, NEAR);
        let back = decoded.last().unwrap();
        assert_eq!(back.code(), Code::Jmp_rel32_64);
        assert_eq!(back.near_branch_target(), ORIGINAL + 6);
        assert_eq!(relocated.map, [(0, 0), (5, 5)]);
    }

    #[test]
    fn jumps_back_absolutely_from_far_away() {
        let code = [0x48, 0x89, 0x5C, 0x24, 0x08, 0xCC];
        let (relocated, _) = relocate_bytes(&code, 5, FAR).unwrap();
        assert_eq!(&relocated.code[5..11], &[0xFF, 0x25, 0, 0, 0, 0]);
        assert_eq!(qword_at(&relocated.code, 11), ORIGINAL + 5);
        assert_eq!(relocated.code.len(), 5 + 14);
    }

    #[test]
    fn retargets_a_near_call() {
        // call +0x1000
        let code = [0xE8, 0x00, 0x10, 0x00, 0x00, 0xCC];
        let target = ORIGINAL + 5 + 0x1000;
        let (relocated, _) = relocate_bytes(&code, 5, NEAR).unwrap();
        let decoded = decode_all(&relocated.code, NEAR);
        assert_eq!(decoded[0].code(), Code::Call_rel32_64);
        assert_eq!(decoded[0].near_branch_target(), target);
    }

    #[test]
    fn makes_a_far_call_absolute() {
        let code = [0xE8, 0x00, 0x10, 0x00, 0x00, 0xCC];
        let target = ORIGINAL + 5 + 0x1000;
        let (relocated, _) = relocate_bytes(&code, 5, FAR).unwrap();
        assert_eq!(&relocated.code[..8], &[0xFF, 0x15, 0x02, 0x00, 0x00, 0x00, 0xEB, 0x08]);
        assert_eq!(qword_at(&relocated.code, 8), target);
        // The return address of the call lands on `jmp +8`, which skips the stored target.
        let after_call = decode_all(&relocated.code[6..8], FAR + 6);
        assert_eq!(after_call[0].near_branch_target(), FAR + 16);
    }

    #[test]
    fn widens_an_external_short_jcc() {
        // je +0x10; mov [rsp+8], rbx
        let code = [0x74, 0x10, 0x48, 0x89, 0x5C, 0x24, 0x08, 0xCC];
        let target = ORIGINAL + 2 + 0x10;
        let (relocated, _) = relocate_bytes(&code, 5, NEAR).unwrap();
        let decoded = decode_all(&relocated.code, NEAR);
        assert_eq!(decoded[0].code(), Code::Je_rel32_64);
        assert_eq!(decoded[0].near_branch_target(), target);
        assert_eq!(relocated.map, [(0, 0), (2, 6)]);
    }

    #[test]
    fn inverts_a_far_jcc_over_an_absolute_jump() {
        let code = [0x74, 0x10, 0x48, 0x89, 0x5C, 0x24, 0x08, 0xCC];
        let target = ORIGINAL + 2 + 0x10;
        let (relocated, _) = relocate_bytes(&code, 5, FAR).unwrap();
        let skip = decode_all(&relocated.code[..2], FAR);
        assert_eq!(skip[0].condition_code(), ConditionCode::ne);
        assert_eq!(skip[0].near_branch_target(), FAR + 16);
        assert_eq!(&relocated.code[2..8], &[0xFF, 0x25, 0, 0, 0, 0]);
        assert_eq!(qword_at(&relocated.code, 8), target);
        assert_eq!(relocated.map, [(0, 0), (2, 16)]);
    }

    #[test]
    fn keeps_a_branch_inside_the_block_inside_the_relocated_block() {
        // test ecx, ecx; je +2 (to mov); xor eax, eax; mov [rsp+8], rbx
        let code = [0x85, 0xC9, 0x74, 0x02, 0x31, 0xC0, 0x48, 0x89, 0x5C, 0x24, 0x08, 0xCC];
        let (relocated, _) = relocate_bytes(&code, 7, FAR).unwrap();
        let decoded = decode_all(&relocated.code, FAR);
        let je = decoded[1];
        assert_eq!(je.mnemonic(), Mnemonic::Je);
        let mov_offset = relocated.map[3].1 as u64;
        assert_eq!(je.near_branch_target(), FAR + mov_offset);
        assert_eq!(je.len(), 2, "an internal target stays within reach of the short form");
    }

    #[test]
    fn re_displaces_a_rip_relative_operand() {
        // mov rax, [rip+0x100]
        let code = [0x48, 0x8B, 0x05, 0x00, 0x01, 0x00, 0x00, 0xCC];
        let data = ORIGINAL + 7 + 0x100;
        let (relocated, _) = relocate_bytes(&code, 5, NEAR).unwrap();
        let decoded = decode_all(&relocated.code, NEAR);
        assert!(decoded[0].is_ip_rel_memory_operand());
        assert_eq!(decoded[0].ip_rel_memory_address(), data);
    }

    #[test]
    fn refuses_a_rip_relative_operand_out_of_reach() {
        let code = [0x48, 0x8B, 0x05, 0x00, 0x01, 0x00, 0x00, 0xCC];
        let error = relocate_bytes(&code, 5, FAR).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unrelocatable);
        assert_eq!(error.address(), Some(ORIGINAL));
    }

    #[test]
    fn turns_a_far_lea_into_mov_imm64() {
        // lea r10, [rip+0x100]
        let code = [0x4C, 0x8D, 0x15, 0x00, 0x01, 0x00, 0x00, 0xCC];
        let data = ORIGINAL + 7 + 0x100;
        let (relocated, _) = relocate_bytes(&code, 5, FAR).unwrap();
        let decoded = decode_all(&relocated.code, FAR);
        assert_eq!(decoded[0].code(), Code::Mov_r64_imm64);
        assert_eq!(decoded[0].op0_register(), Register::R10);
        assert_eq!(decoded[0].immediate64(), data);
    }

    #[test]
    fn expands_a_far_loop() {
        // loop -2 (to itself); nop x4
        let code = [0xE2, 0xFE, 0x90, 0x90, 0x90, 0x90, 0xCC];
        let (relocated, _) = relocate_bytes(&code, 5, FAR).unwrap();
        let decoded = decode_all(&relocated.code, FAR);
        // The target is the loop itself, which is inside the block, so the short form still reaches it.
        assert_eq!(decoded[0].mnemonic(), Mnemonic::Loop);
        assert_eq!(decoded[0].near_branch_target(), FAR);

        // loop +0x40 (outside the block)
        let code = [0xE2, 0x40, 0x90, 0x90, 0x90, 0x90, 0xCC];
        let target = ORIGINAL + 2 + 0x40;
        let (relocated, _) = relocate_bytes(&code, 5, FAR).unwrap();
        let decoded = decode_all(&relocated.code[..4], FAR);
        assert_eq!(decoded[0].mnemonic(), Mnemonic::Loop);
        assert_eq!(decoded[0].near_branch_target(), FAR + 4, "loop goes to the taken path");
        assert_eq!(
            decoded[1].near_branch_target(),
            FAR + 4 + 14,
            "jmp short skips the taken path"
        );
        assert_eq!(&relocated.code[4..10], &[0xFF, 0x25, 0, 0, 0, 0]);
        assert_eq!(qword_at(&relocated.code, 10), target);
        assert_eq!(relocated.map[1], (2, 18));
    }

    #[test]
    fn expands_a_near_jrcxz() {
        // jrcxz +0x40; nop x4
        let code = [0xE3, 0x40, 0x90, 0x90, 0x90, 0x90, 0xCC];
        let target = ORIGINAL + 2 + 0x40;
        let (relocated, _) = relocate_bytes(&code, 5, NEAR).unwrap();
        let decoded = decode_all(&relocated.code, NEAR);
        assert_eq!(decoded[0].mnemonic(), Mnemonic::Jrcxz);
        assert_eq!(decoded[2].code(), Code::Jmp_rel32_64);
        assert_eq!(decoded[2].near_branch_target(), target);
    }

    #[test]
    fn refuses_a_branch_into_the_middle_of_an_instruction() {
        // jmp short +1 would land inside the mov; use je so decoding continues
        let code = [0x74, 0x01, 0x48, 0x89, 0x5C, 0x24, 0x08, 0xCC];
        let error = relocate_bytes(&code, 5, NEAR).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unrelocatable);
        assert_eq!(error.address(), Some(ORIGINAL));
    }
}
