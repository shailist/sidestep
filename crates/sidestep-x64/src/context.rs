//! The context a context hook's callback receives, and the entry code that builds it.
//!
//! The entry code runs on the interrupted thread's stack, below its stack pointer.
//! Windows x64 has no red zone, so nothing the interrupted code needs lives there.
//! The entry:
//!
//! 1. saves the general registers and flags into a [`Context`] on the stack,
//!    with the stack pointer and instruction pointer the interrupted code had;
//! 2. aligns the stack to 64 bytes, saves the vector state below the context unless the hook opted out,
//!    reserves shadow space, clears the direction flag, and calls the callback;
//! 3. checks that the callback left the stack pointer and instruction pointer unchanged,
//!    and ends the process with `__fastfail` otherwise;
//! 4. restores the vector state, flags and general registers, which keeps any change the callback made,
//!    and falls through to the trampoline.
//!
//! The callback may run on a thread whose stack is not committed far below its stack pointer.
//! The vector state can take several kilobytes, so the entry touches its stack at most 2 KB apart,
//! the way compiled code probes large frames, and never skips the guard page.

use core::mem::offset_of;
use iced_x86::BlockEncoderOptions;
use iced_x86::code_asm::*;
use sidestep_core::arch::{ContextEntryCode, ContextEntryRequest};
use sidestep_core::{Error, ErrorKind, Result};

/// The registers of the code a context hook interrupted.
///
/// The callback may change the general registers, the flags and, if they were saved, the vector registers;
/// the changes take effect when the interrupted code continues.
/// It must leave `rsp` and `rip` unchanged: if either differs when the callback returns,
/// the entry code ends the process with `__fastfail(FAST_FAIL_INVALID_ARG)`.
///
/// The layout is part of the C interface, as `sidestep_context`.
/// The general registers are in the order of their encoding numbers, so `rsp` comes fifth.
#[repr(C)]
#[derive(Debug)]
pub struct Context {
    /// `rax`.
    pub rax: u64,
    /// `rcx`.
    pub rcx: u64,
    /// `rdx`.
    pub rdx: u64,
    /// `rbx`.
    pub rbx: u64,
    /// The interrupted code's stack pointer. Read-only.
    pub rsp: u64,
    /// `rbp`.
    pub rbp: u64,
    /// `rsi`.
    pub rsi: u64,
    /// `rdi`.
    pub rdi: u64,
    /// `r8`.
    pub r8: u64,
    /// `r9`.
    pub r9: u64,
    /// `r10`.
    pub r10: u64,
    /// `r11`.
    pub r11: u64,
    /// `r12`.
    pub r12: u64,
    /// `r13`.
    pub r13: u64,
    /// `r14`.
    pub r14: u64,
    /// `r15`.
    pub r15: u64,
    /// The flags register.
    pub rflags: u64,
    /// The address of the hooked instruction, which runs next. Read-only.
    pub rip: u64,
    /// The saved vector state, in the standard (uncompacted) `xsave` format, or in the `fxsave` format
    /// on processors without `xsave`; null if the hook does not save vector registers.
    /// Both formats start with the same 512-byte legacy area, which holds `xmm0` to `xmm15`.
    vector_state: *mut u8,
}

impl Context {
    /// The saved vector state, or null if the hook does not save vector registers.
    /// See the type's documentation of the format.
    pub fn vector_state(&self) -> *mut u8 {
        self.vector_state
    }

    /// The low 128 bits of vector register `index`,
    /// or `None` if the hook does not save vector registers or `index` is 16 or more.
    pub fn xmm(&self, index: usize) -> Option<u128> {
        let address = self.xmm_address(index)?;
        // SAFETY: only the entry code creates a `Context`, and it points `vector_state` at a saved state
        // whose legacy area, 64-byte aligned, holds the register at this offset.
        Some(unsafe { address.read() })
    }

    /// The low 128 bits of vector register `index`, to change,
    /// or `None` if the hook does not save vector registers or `index` is 16 or more.
    pub fn xmm_mut(&mut self, index: usize) -> Option<&mut u128> {
        let address = self.xmm_address(index)?;
        // SAFETY: as in `xmm`; the saved state belongs to this call of the callback, like `self`.
        Some(unsafe { &mut *address })
    }

    fn xmm_address(&self, index: usize) -> Option<*mut u128> {
        // x64 has 16 xmm registers outside AVX-512; the legacy area holds xmm0 at offset 160, then each in 16 bytes.
        if index >= 16 || self.vector_state.is_null() {
            return None;
        }
        let offset = index.wrapping_mul(16).wrapping_add(160);
        // SAFETY: the offset stays inside the 512-byte legacy area.
        Some(unsafe { self.vector_state.add(offset) }.cast())
    }
}

/// The size of [`Context`] on the stack.
const CONTEXT_LEN: i32 = core::mem::size_of::<Context>() as i32;

/// `FAST_FAIL_INVALID_ARG`, the code the entry passes to `__fastfail` when the callback changed `rsp` or `rip`.
const FAST_FAIL_INVALID_ARG: u32 = 5;

/// The farthest apart two stack accesses are while the entry reserves the vector-state area.
const STACK_PROBE_STEP: u32 = 0x800;

/// The general registers in the order of their encoding numbers, as `Context` stores them.
const GENERAL_REGISTERS: [AsmRegister64; 16] = [
    rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15,
];

/// How the entry saves vector state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VectorSave {
    /// `xsave64` with this feature mask, into an area of this many bytes.
    Xsave { mask: u64, len: u32 },
    /// `fxsave64`, into 512 bytes, on processors without `xsave`.
    Fxsave,
}

impl VectorSave {
    fn len(self) -> u32 {
        match self {
            VectorSave::Xsave { len, .. } => len,
            VectorSave::Fxsave => 512,
        }
    }
}

/// Finds how this processor and OS save vector state.
#[cfg(target_arch = "x86_64")]
fn detect_vector_save() -> Result<VectorSave> {
    use core::arch::x86_64::__cpuid_count;

    /// AMX tile configuration and tile data: compiled code does not use them,
    /// and tile data alone would take 8 KB of stack on every call.
    const AMX_TILES: u64 = (1 << 17) | (1 << 18);
    /// x87 and SSE live in the legacy area and the header that follows it.
    const LEGACY_AND_HEADER_LEN: u32 = 576;

    let os_enabled_xsave = __cpuid_count(1, 0).ecx & (1 << 27) != 0;
    if !os_enabled_xsave {
        return Ok(VectorSave::Fxsave);
    }
    let (low, high): (u32, u32);
    // SAFETY: CPUID reported OSXSAVE, so `xgetbv` with ecx = 0 reads XCR0.
    unsafe {
        core::arch::asm!("xgetbv", in("ecx") 0, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
    }
    let mask = (u64::from(high) << 32 | u64::from(low)) & !AMX_TILES;
    let unsupported = || Error::new(ErrorKind::Unsupported).in_strategy("x64 context entry");
    let mut len = LEGACY_AND_HEADER_LEN;
    for feature in 2..64u32 {
        if mask & (1u64 << feature) != 0 {
            // Leaf 0xD, sub-leaf `feature`: eax is the component's size, ebx its offset in the standard format.
            let component = __cpuid_count(0xD, feature);
            len = len.max(component.ebx.checked_add(component.eax).ok_or_else(unsupported)?);
        }
    }
    let len = len.checked_next_multiple_of(64).ok_or_else(unsupported)?;
    Ok(VectorSave::Xsave { mask, len })
}

#[cfg(not(target_arch = "x86_64"))]
fn detect_vector_save() -> Result<VectorSave> {
    Ok(VectorSave::Fxsave)
}

fn assembler_error(_: iced_x86::IcedError) -> Error {
    Error::new(ErrorKind::InvalidArgument).in_strategy("x64 context entry")
}

/// Encodes the entry code described in the module documentation, to be placed at `address`.
pub fn encode_context_entry(request: &ContextEntryRequest, address: u64) -> Result<ContextEntryCode> {
    let vector_save = request.save_vector_registers.then(detect_vector_save).transpose()?;
    let mut a = CodeAssembler::new(64).map_err(assembler_error)?;
    assemble(&mut a, request, vector_save)
        .map_err(assembler_error)
        .and_then(|entry| {
            let result = a
                .assemble_options(address, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
                .map_err(assembler_error)?;
            let entry_offset = result.label_ip(&entry).map_err(assembler_error)?.wrapping_sub(address) as usize;
            Ok(ContextEntryCode {
                code: result.inner.code_buffer,
                entry_offset,
            })
        })
}

// iced's assembler overloads `+` and `-` to build memory operands, and the integer offsets added here are small constants.
#[allow(clippy::arithmetic_side_effects, reason = "operand construction with small constant offsets")]
fn assemble(
    a: &mut CodeAssembler,
    request: &ContextEntryRequest,
    vector_save: Option<VectorSave>,
) -> core::result::Result<CodeLabel, iced_x86::IcedError> {
    let rsp_offset = offset_of!(Context, rsp) as i32;
    let rflags_offset = offset_of!(Context, rflags) as i32;
    let rip_offset = offset_of!(Context, rip) as i32;
    let vector_offset = offset_of!(Context, vector_state) as i32;
    let save_area_len = vector_save.map_or(0, VectorSave::len);
    let register_offset = |index: usize| (index * 8) as i32;

    // The failure path comes first, so that the end of the main path can fall through to the trampoline.
    let mut fail = a.create_label();
    a.set_label(&mut fail)?;
    a.mov(ecx, FAST_FAIL_INVALID_ARG)?;
    a.int(0x29)?;

    let mut entry = a.create_label();
    a.set_label(&mut entry)?;
    // `lea` and `mov` leave the flags alone until they are saved.
    a.lea(rsp, ptr(rsp - CONTEXT_LEN))?;
    for (index, register) in GENERAL_REGISTERS.into_iter().enumerate() {
        if register != rsp {
            a.mov(qword_ptr(rsp + register_offset(index)), register)?;
        }
    }
    a.pushfq()?;
    a.pop(rax)?;
    a.mov(qword_ptr(rsp + rflags_offset), rax)?;
    a.lea(rax, ptr(rsp + CONTEXT_LEN))?;
    a.mov(qword_ptr(rsp + rsp_offset), rax)?;
    a.mov(rax, request.target)?;
    a.mov(qword_ptr(rsp + rip_offset), rax)?;

    // rbx holds the context's address from here on; the callback preserves it, as the ABI requires.
    a.mov(rbx, rsp)?;
    a.cld()?;
    a.and(rsp, -64)?;
    let mut reserved = 0;
    while reserved < save_area_len {
        let step = STACK_PROBE_STEP.min(save_area_len - reserved);
        a.sub(rsp, step as i32)?;
        a.test(qword_ptr(rsp), rsp)?;
        reserved += step;
    }
    match vector_save {
        Some(VectorSave::Xsave { mask, .. }) => {
            // `xrstor` faults unless the header after the legacy area is zero apart from what `xsave` writes,
            // and the stack holds whatever was there before.
            a.xor(eax, eax)?;
            for word in 0..8 {
                a.mov(qword_ptr(rsp + 512 + word * 8), rax)?;
            }
            a.mov(eax, mask as u32)?;
            a.mov(edx, (mask >> 32) as u32)?;
            a.xsave64(ptr(rsp))?;
        }
        Some(VectorSave::Fxsave) => a.fxsave64(ptr(rsp))?,
        None => {}
    }
    if vector_save.is_some() {
        a.mov(qword_ptr(rbx + vector_offset), rsp)?;
    } else {
        a.mov(qword_ptr(rbx + vector_offset), 0)?;
    }

    a.sub(rsp, 32)?;
    a.mov(rcx, rbx)?;
    a.mov(rdx, request.user_data)?;
    a.mov(rax, request.function)?;
    a.call(rax)?;

    a.lea(rax, ptr(rbx + CONTEXT_LEN))?;
    a.cmp(qword_ptr(rbx + rsp_offset), rax)?;
    a.jne(fail)?;
    a.mov(rax, request.target)?;
    a.cmp(qword_ptr(rbx + rip_offset), rax)?;
    a.jne(fail)?;

    match vector_save {
        Some(VectorSave::Xsave { mask, .. }) => {
            a.mov(eax, mask as u32)?;
            a.mov(edx, (mask >> 32) as u32)?;
            a.xrstor64(ptr(rsp + 32))?;
        }
        Some(VectorSave::Fxsave) => a.fxrstor64(ptr(rsp + 32))?,
        None => {}
    }
    a.mov(rsp, rbx)?;
    a.push(qword_ptr(rsp + rflags_offset))?;
    a.popfq()?;
    for (index, register) in GENERAL_REGISTERS.into_iter().enumerate() {
        if register != rsp {
            a.mov(register, qword_ptr(rsp + register_offset(index)))?;
        }
    }
    a.lea(rsp, ptr(rsp + CONTEXT_LEN))?;
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(save_vector_registers: bool) -> ContextEntryRequest {
        ContextEntryRequest {
            target: 0x7FF6_0000_1000,
            function: 0x7FF6_0000_2000,
            user_data: 0x1234,
            save_vector_registers,
        }
    }

    #[test]
    fn the_layout_matches_the_c_interface() {
        assert_eq!(core::mem::size_of::<Context>(), 19 * 8);
        assert_eq!(offset_of!(Context, rsp), 4 * 8);
        assert_eq!(offset_of!(Context, rflags), 16 * 8);
        assert_eq!(offset_of!(Context, rip), 17 * 8);
        assert_eq!(offset_of!(Context, vector_state), 18 * 8);
    }

    #[test]
    fn the_length_does_not_depend_on_the_address() {
        for save in [false, true] {
            let near = encode_context_entry(&request(save), 0x7FF6_0000_8000).unwrap();
            let far = encode_context_entry(&request(save), 0x1000).unwrap();
            assert_eq!(near, far);
        }
    }

    #[test]
    fn saving_vector_registers_costs_code() {
        let without = encode_context_entry(&request(false), 0).unwrap();
        let with = encode_context_entry(&request(true), 0).unwrap();
        assert!(with.code.len() > without.code.len());
        // mov ecx, 5; int 0x29
        assert_eq!(without.entry_offset, 7);
    }
}
