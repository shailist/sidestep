//! x64 support for sidestep: decoding the code at a target, relocating it into a trampoline,
//! and encoding stubs, patches and the entry code of context hooks.
//!
//! Decoding uses iced-x86.
//! Relocation planning is sidestep's own: it chooses an encoding for every instruction
//! and keeps an exact map from original to relocated instruction offsets.

#![no_std]
// sidestep never panics: every failure is handled or returned as an error.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

extern crate alloc;

pub mod context;
pub mod decode;
pub mod relocate;
pub mod shape;

pub use context::Context;
pub use decode::decode_covering;
pub use relocate::relocate;
pub use shape::Rel32;

use alloc::vec::Vec;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};
use sidestep_core::arch::{
    Analysis, Architecture, ContextEntryCode, ContextEntryRequest, JumpTarget, PatchBytes, PatchShape, Relocated,
};
use sidestep_core::{Displacement, Error, ErrorKind, Result, fallible};

/// The x64 architecture.
#[derive(Clone, Copy, Debug, Default)]
pub struct X64;

/// The longest x64 instruction, in bytes.
const MAX_INSTRUCTION_LEN: usize = 15;

/// The largest form the relocator gives one instruction:
/// a `loop` with an address-size prefix expanded around a 14-byte absolute jump.
const MAX_RELOCATED_INSTRUCTION_LEN: usize = 19;

/// `jmp [rip + rel32]`.
const STUB_LEN: usize = 6;

impl Architecture for X64 {
    fn name(&self) -> &'static str {
        "x64"
    }

    fn default_patch_shape(&self) -> &'static dyn PatchShape {
        &Rel32
    }

    fn max_instruction_len(&self) -> usize {
        MAX_INSTRUCTION_LEN
    }

    fn follow_jump(&self, code: &[u8], address: u64) -> Option<JumpTarget> {
        let instruction = Decoder::with_ip(64, code, address, DecoderOptions::NONE).decode();
        if instruction.is_jmp_short_or_near() {
            return Some(JumpTarget::Direct(instruction.near_branch_target()));
        }
        let through_rip_slot = instruction.mnemonic() == Mnemonic::Jmp
            && instruction.op0_kind() == OpKind::Memory
            && instruction.is_ip_rel_memory_operand();
        through_rip_slot.then(|| JumpTarget::Indirect {
            slot: instruction.ip_rel_memory_address(),
        })
    }

    fn analyze(&self, code: &[u8], address: u64, min_len: usize) -> Result<Analysis> {
        let instructions = decode_covering(code, address, min_len)?;
        let len = total_len(&instructions);
        let mut inner_calls = Vec::new();
        for instruction in instructions.iter().take(instructions.len().saturating_sub(1)) {
            if matches!(
                instruction.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) {
                fallible::push(&mut inner_calls, instruction.ip())?;
            }
        }
        let mut references = Vec::new();
        for instruction in &instructions {
            if instruction.is_ip_rel_memory_operand() && !is_lea(instruction) {
                fallible::push(&mut references, instruction.ip_rel_memory_address())?;
            }
        }
        Ok(Analysis {
            len,
            instruction_count: instructions.len(),
            first_instruction_len: instructions.first().map_or(0, Instruction::len),
            inner_calls,
            references,
        })
    }

    fn relocated_len_bound(&self, instruction_count: usize) -> usize {
        instruction_count
            .saturating_mul(MAX_RELOCATED_INSTRUCTION_LEN)
            .saturating_add(relocate::ABSOLUTE_JUMP_LEN as usize)
    }

    fn relocate(&self, code: &[u8], address: u64, len: usize, new_address: u64) -> Result<Relocated> {
        let instructions: Vec<Instruction> = decode_covering(code, address, len)?;
        let resume = address.checked_add(len as u64);
        let (Some(resume), true) = (resume, total_len(&instructions) == len) else {
            return Err(Error::new(ErrorKind::InvalidArgument).at(address));
        };
        relocate(code, &instructions, new_address, resume)
    }

    fn stub_len(&self) -> usize {
        STUB_LEN
    }

    fn encode_stub(&self, stub: u64, switch: u64, out: &mut PatchBytes) -> Result<()> {
        let displacement = stub
            .checked_add(STUB_LEN as u64)
            .and_then(|end| Displacement::Rel32.between(end, switch))
            .ok_or(Error::new(ErrorKind::OutOfRange).at(stub))?;
        out.extend(&[0xFF, 0x25])?;
        out.extend(&(displacement as i32).to_le_bytes())
    }

    fn encode_context_entry(&self, request: &ContextEntryRequest, address: u64) -> Result<ContextEntryCode> {
        context::encode_context_entry(request, address)
    }
}

/// The number of bytes `instructions` cover. Each is at most 15 bytes, so the sum saturates only on absurd input.
fn total_len(instructions: &[Instruction]) -> usize {
    instructions
        .iter()
        .fold(0usize, |total, instruction| total.saturating_add(instruction.len()))
}

fn is_lea(instruction: &Instruction) -> bool {
    matches!(instruction.code(), Code::Lea_r16_m | Code::Lea_r32_m | Code::Lea_r64_m)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x7FF6_0000_1000;

    #[test]
    fn follows_direct_and_indirect_jumps() {
        assert_eq!(
            X64.follow_jump(&[0xE9, 0x00, 0x01, 0x00, 0x00], BASE),
            Some(JumpTarget::Direct(BASE + 5 + 0x100))
        );
        assert_eq!(X64.follow_jump(&[0xEB, 0xFE], BASE), Some(JumpTarget::Direct(BASE)));
        assert_eq!(
            X64.follow_jump(&[0xFF, 0x25, 0x10, 0x00, 0x00, 0x00], BASE),
            Some(JumpTarget::Indirect { slot: BASE + 6 + 0x10 })
        );
        // push rbx; jmp [rax]
        assert_eq!(X64.follow_jump(&[0x53], BASE), None);
        assert_eq!(X64.follow_jump(&[0xFF, 0x20], BASE), None);
    }

    #[test]
    fn analysis_lists_references_but_not_lea() {
        // mov rax, [rip+0x100]; lea rcx, [rip+0x200]
        let code = [
            0x48, 0x8B, 0x05, 0x00, 0x01, 0x00, 0x00, 0x48, 0x8D, 0x0D, 0x00, 0x02, 0x00, 0x00, 0xCC,
        ];
        let analysis = X64.analyze(&code, BASE, 8).unwrap();
        assert_eq!(analysis.len, 14);
        assert_eq!(analysis.instruction_count, 2);
        assert_eq!(analysis.references, [BASE + 7 + 0x100]);
    }

    #[test]
    fn analysis_lists_calls_before_the_last_instruction() {
        // call +0; push rbx
        let code = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x53, 0xCC];
        assert_eq!(X64.analyze(&code, BASE, 6).unwrap().inner_calls, [BASE]);
        // push rbx; call +0: the call is last, so its return address is the end of the overwritten bytes.
        let code = [0x53, 0xE8, 0x00, 0x00, 0x00, 0x00, 0xCC];
        let analysis = X64.analyze(&code, BASE, 5).unwrap();
        assert!(analysis.inner_calls.is_empty());
        assert_eq!(analysis.first_instruction_len, 1);
    }

    #[test]
    fn encodes_the_stub() {
        let mut out = PatchBytes::new();
        X64.encode_stub(BASE, BASE + 0x1000, &mut out).unwrap();
        assert_eq!(out.as_slice(), &[0xFF, 0x25, 0xFA, 0x0F, 0x00, 0x00]);
    }
}
