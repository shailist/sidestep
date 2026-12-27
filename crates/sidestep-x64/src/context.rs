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

use alloc::vec::Vec;
use core::mem::offset_of;
use sidestep_core::arch::{ContextEntryCode, ContextEntryRequest};
use sidestep_core::{Error, ErrorKind, Result, fallible};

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

/// The encoding numbers of the general registers the entry names; `Context` stores all sixteen in this order.
const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3;
const RSP: u8 = 4;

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

/// Encodes the entry code described in the module documentation, to be placed at `address`.
///
/// The code does not depend on `address`: it has no RIP-relative operand, and its one branch is backward to its start.
pub fn encode_context_entry(request: &ContextEntryRequest, _address: u64) -> Result<ContextEntryCode> {
    let vector_save = request.save_vector_registers.then(detect_vector_save).transpose()?;
    let mut a = Assembler { code: Vec::new() };
    let entry_offset = assemble(&mut a, request, vector_save)?;
    Ok(ContextEntryCode {
        code: a.code,
        entry_offset,
    })
}

/// Writes the few x64 instruction forms the entry needs.
/// Registers are encoding numbers: 0 for `rax` to 15 for `r15`.
struct Assembler {
    code: Vec<u8>,
}

impl Assembler {
    fn bytes(&mut self, bytes: &[u8]) -> Result<()> {
        fallible::extend_from_slice(&mut self.code, bytes)
    }

    fn offset(&self) -> usize {
        self.code.len()
    }

    /// `REX.W`, with the extension bits of the `reg` and `rm` fields.
    fn rex_w(&mut self, reg: u8, rm: u8) -> Result<()> {
        self.bytes(&[0x48 | (reg >> 3 & 1) << 2 | (rm >> 3 & 1)])
    }

    /// A 64-bit instruction of `opcode` with a register `reg` (or an opcode extension)
    /// and the memory operand `[base + displacement]`, with the shortest displacement.
    fn memory(&mut self, opcode: &[u8], reg: u8, base: u8, displacement: i32) -> Result<()> {
        self.rex_w(reg, base)?;
        self.bytes(opcode)?;
        self.memory_operand(reg, base, displacement)
    }

    /// ModRM, SIB and displacement for `reg` and `[base + displacement]`.
    fn memory_operand(&mut self, reg: u8, base: u8, displacement: i32) -> Result<()> {
        let fields = (reg & 7) << 3 | (base & 7);
        // rbp and r13 have no form without a displacement.
        let mode = match displacement {
            0 if base & 7 != 5 => 0x00,
            -128..=127 => 0x40,
            _ => 0x80,
        };
        self.bytes(&[mode | fields])?;
        // rsp and r12 need a SIB byte with no index.
        if base & 7 == RSP {
            self.bytes(&[0x24])?;
        }
        match mode {
            0x40 => self.bytes(&[displacement as u8]),
            0x80 => self.bytes(&displacement.to_le_bytes()),
            _ => Ok(()),
        }
    }

    /// A 64-bit instruction of `opcode` between the registers `reg` and `rm`.
    fn registers(&mut self, opcode: u8, reg: u8, rm: u8) -> Result<()> {
        self.rex_w(reg, rm)?;
        self.bytes(&[opcode, 0xC0 | (reg & 7) << 3 | (rm & 7)])
    }

    fn store(&mut self, base: u8, displacement: i32, register: u8) -> Result<()> {
        self.memory(&[0x89], register, base, displacement)
    }

    fn load(&mut self, register: u8, base: u8, displacement: i32) -> Result<()> {
        self.memory(&[0x8B], register, base, displacement)
    }

    fn lea(&mut self, register: u8, base: u8, displacement: i32) -> Result<()> {
        self.memory(&[0x8D], register, base, displacement)
    }

    fn mov(&mut self, destination: u8, source: u8) -> Result<()> {
        self.registers(0x89, source, destination)
    }

    fn mov_imm64(&mut self, register: u8, value: u64) -> Result<()> {
        self.rex_w(0, register)?;
        self.bytes(&[0xB8 | (register & 7)])?;
        self.bytes(&value.to_le_bytes())
    }

    /// `mov r32, imm32`, for registers below `r8`.
    fn mov_imm32(&mut self, register: u8, value: u32) -> Result<()> {
        self.bytes(&[0xB8 | (register & 7)])?;
        self.bytes(&value.to_le_bytes())
    }

    /// An arithmetic instruction (`/digit` of 83 or 81) on a 64-bit register and an immediate.
    fn arithmetic(&mut self, digit: u8, register: u8, value: i32) -> Result<()> {
        self.rex_w(0, register)?;
        let modrm = 0xC0 | digit << 3 | (register & 7);
        match i8::try_from(value) {
            Ok(value) => self.bytes(&[0x83, modrm, value as u8]),
            Err(_) => {
                self.bytes(&[0x81, modrm])?;
                self.bytes(&value.to_le_bytes())
            }
        }
    }

    /// `jne` back to `target`, an earlier offset, always with a 32-bit displacement.
    fn jne_back(&mut self, target: usize) -> Result<()> {
        let end = self.offset().saturating_add(6);
        let displacement = i32::try_from(target)
            .ok()
            .zip(i32::try_from(end).ok())
            .map(|(target, end)| target.wrapping_sub(end))
            .ok_or_else(|| Error::new(ErrorKind::InvalidArgument).in_strategy("x64 context entry"))?;
        self.bytes(&[0x0F, 0x85])?;
        self.bytes(&displacement.to_le_bytes())
    }
}

/// Writes the entry code and returns the offset of its entry point.
#[allow(clippy::arithmetic_side_effects, reason = "small constant offsets")]
fn assemble(a: &mut Assembler, request: &ContextEntryRequest, vector_save: Option<VectorSave>) -> Result<usize> {
    let rsp_offset = offset_of!(Context, rsp) as i32;
    let rflags_offset = offset_of!(Context, rflags) as i32;
    let rip_offset = offset_of!(Context, rip) as i32;
    let vector_offset = offset_of!(Context, vector_state) as i32;
    let save_area_len = vector_save.map_or(0, VectorSave::len);
    let register_offset = |register: u8| i32::from(register) * 8;

    // The failure path comes first, so that the end of the main path can fall through to the trampoline.
    let fail = a.offset();
    a.mov_imm32(RCX, FAST_FAIL_INVALID_ARG)?;
    a.bytes(&[0xCD, 0x29])?; // int 0x29

    let entry = a.offset();
    // `lea` and `mov` leave the flags alone until they are saved.
    a.lea(RSP, RSP, -CONTEXT_LEN)?;
    for register in (0..16).filter(|&register| register != RSP) {
        a.store(RSP, register_offset(register), register)?;
    }
    a.bytes(&[0x9C, 0x58])?; // pushfq; pop rax
    a.store(RSP, rflags_offset, RAX)?;
    a.lea(RAX, RSP, CONTEXT_LEN)?;
    a.store(RSP, rsp_offset, RAX)?;
    a.mov_imm64(RAX, request.target)?;
    a.store(RSP, rip_offset, RAX)?;

    // rbx holds the context's address from here on; the callback preserves it, as the ABI requires.
    a.mov(RBX, RSP)?;
    a.bytes(&[0xFC])?; // cld
    a.arithmetic(4, RSP, -64)?; // and rsp, -64
    let mut reserved = 0;
    while reserved < save_area_len {
        let step = STACK_PROBE_STEP.min(save_area_len - reserved);
        a.arithmetic(5, RSP, step as i32)?; // sub rsp, step
        a.memory(&[0x85], RSP, RSP, 0)?; // test [rsp], rsp
        reserved += step;
    }
    match vector_save {
        Some(VectorSave::Xsave { mask, .. }) => {
            // `xrstor` faults unless the header after the legacy area is zero apart from what `xsave` writes,
            // and the stack holds whatever was there before.
            a.bytes(&[0x31, 0xC0])?; // xor eax, eax
            for word in 0..8 {
                a.store(RSP, 512 + word * 8, RAX)?;
            }
            a.mov_imm32(RAX, mask as u32)?;
            a.mov_imm32(RDX, (mask >> 32) as u32)?;
            a.memory(&[0x0F, 0xAE], 4, RSP, 0)?; // xsave64 [rsp]
        }
        Some(VectorSave::Fxsave) => a.memory(&[0x0F, 0xAE], 0, RSP, 0)?, // fxsave64 [rsp]
        None => {}
    }
    if vector_save.is_some() {
        a.store(RBX, vector_offset, RSP)?;
    } else {
        a.memory(&[0xC7], 0, RBX, vector_offset)?; // mov qword [rbx + vector_offset], 0
        a.bytes(&0u32.to_le_bytes())?;
    }

    a.arithmetic(5, RSP, 32)?; // sub rsp, 32
    a.mov(RCX, RBX)?;
    a.mov_imm64(RDX, request.user_data)?;
    a.mov_imm64(RAX, request.function)?;
    a.bytes(&[0xFF, 0xD0])?; // call rax

    a.lea(RAX, RBX, CONTEXT_LEN)?;
    a.memory(&[0x39], RAX, RBX, rsp_offset)?; // cmp [rbx + rsp_offset], rax
    a.jne_back(fail)?;
    a.mov_imm64(RAX, request.target)?;
    a.memory(&[0x39], RAX, RBX, rip_offset)?; // cmp [rbx + rip_offset], rax
    a.jne_back(fail)?;

    match vector_save {
        Some(VectorSave::Xsave { mask, .. }) => {
            a.mov_imm32(RAX, mask as u32)?;
            a.mov_imm32(RDX, (mask >> 32) as u32)?;
            a.memory(&[0x0F, 0xAE], 5, RSP, 32)?; // xrstor64 [rsp + 32]
        }
        Some(VectorSave::Fxsave) => a.memory(&[0x0F, 0xAE], 1, RSP, 32)?, // fxrstor64 [rsp + 32]
        None => {}
    }
    a.mov(RSP, RBX)?;
    // push qword [rsp + rflags_offset]; popfq. `push` needs no REX.W.
    a.bytes(&[0xFF])?;
    a.memory_operand(6, RSP, rflags_offset)?;
    a.bytes(&[0x9D])?;
    for register in (0..16).filter(|&register| register != RSP) {
        a.load(register, RSP, register_offset(register))?;
    }
    a.lea(RSP, RSP, CONTEXT_LEN)?;
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::BlockEncoderOptions;
    use iced_x86::code_asm::*;

    const GENERAL_REGISTERS: [AsmRegister64; 16] = [
        rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15,
    ];

    /// The entry code as iced's assembler writes it, which the hand-written encoder must match byte for byte.
    // iced's assembler overloads `+` and `-` to build memory operands,
    // and the integer offsets added here are small constants.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "operand construction with small constant offsets"
    )]
    fn reference(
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

    fn assemble_with_iced(request: &ContextEntryRequest, vector_save: Option<VectorSave>) -> ContextEntryCode {
        let mut a = CodeAssembler::new(64).unwrap();
        let entry = reference(&mut a, request, vector_save).unwrap();
        let result = a
            .assemble_options(0, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .unwrap();
        ContextEntryCode {
            entry_offset: result.label_ip(&entry).unwrap() as usize,
            code: result.inner.code_buffer,
        }
    }

    #[test]
    fn matches_what_icedx86_assembles() {
        let saves = [
            None,
            Some(VectorSave::Fxsave),
            Some(VectorSave::Xsave {
                mask: 0x2E7,
                len: 0x988,
            }),
            Some(VectorSave::Xsave { mask: 0x7, len: 0x340 }),
        ];
        for vector_save in saves {
            let mut a = Assembler { code: Vec::new() };
            let entry_offset = assemble(&mut a, &request(true), vector_save).unwrap();
            let ours = ContextEntryCode {
                code: a.code,
                entry_offset,
            };
            assert_eq!(ours, assemble_with_iced(&request(true), vector_save), "{vector_save:?}");
        }
    }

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
