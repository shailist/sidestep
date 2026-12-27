//! Decoding the instructions a patch will overwrite.

use alloc::vec::Vec;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction};
use sidestep_core::{Error, ErrorKind, Result, fallible};

/// Decodes whole instructions from `code`, which is the memory at `address`,
/// until they cover at least `min_len` bytes.
///
/// Fails with [`ErrorKind::TargetTooShort`] if an instruction that never falls through
/// (a return, an unconditional jump, an interrupt such as `int3`, or `ud2`)
/// ends before `min_len` bytes are covered: the patch would then overwrite whatever follows the code.
/// Fails with [`ErrorKind::InvalidArgument`] if `code` ends first, so pass at least `min_len + 15` bytes when you can.
pub fn decode_covering(code: &[u8], address: u64, min_len: usize) -> Result<Vec<Instruction>> {
    let mut decoder = Decoder::with_ip(64, code, address, DecoderOptions::NONE);
    let mut instructions = Vec::new();
    let mut covered = 0usize;
    while covered < min_len {
        if !decoder.can_decode() {
            return Err(Error::new(ErrorKind::InvalidArgument).at(address.wrapping_add(covered as u64)));
        }
        let instruction = decoder.decode();
        let end = covered.saturating_add(instruction.len()).min(code.len());
        let bytes = code.get(covered..end).unwrap_or_default();
        if instruction.is_invalid() {
            return Err(Error::new(ErrorKind::InvalidInstruction)
                .at(instruction.ip())
                .with_instruction(bytes));
        }
        covered = covered.saturating_add(instruction.len());
        let falls_through = !matches!(
            instruction.flow_control(),
            FlowControl::Return
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Interrupt
                | FlowControl::Exception
        );
        if !falls_through && covered < min_len {
            return Err(Error::new(ErrorKind::TargetTooShort)
                .at(instruction.ip())
                .with_instruction(bytes));
        }
        fallible::push(&mut instructions, instruction)?;
    }
    Ok(instructions)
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
}
