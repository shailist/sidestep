//! Compares sidestep's decoder with iced's on random bytes and on the code of system libraries.
//!
//! Every instruction sidestep accepts must decode the same way in iced:
//! valid, with the same length, flow control, branch target, RIP-relative address and `lea` destination,
//! and, for legacy instructions, the same memory displacement, base, index, scale and immediate.
//! sidestep may reject instructions iced accepts; the tests report how many.
//!
//! `SIDESTEP_DIFFERENTIAL_ITERATIONS` sets the number of random instructions per test (default 200,000),
//! and `SIDESTEP_DIFFERENTIAL_SEED` changes the random bytes.
//! Run with `--release` for millions.

use iced_x86::{Code, ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction as Iced, OpKind, Register};
use sidestep_x64::decode::{BranchKind, Flow};
use sidestep_x64::{Instruction, decode};

const ADDRESS: u64 = 0x7FF6_1234_0000;

fn iterations() -> usize {
    std::env::var("SIDESTEP_DIFFERENTIAL_ITERATIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(200_000)
}

/// xorshift64*: deterministic, so a failure repeats.
struct Random(u64);

impl Random {
    fn new(test: u64) -> Self {
        let seed = std::env::var("SIDESTEP_DIFFERENTIAL_SEED")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        Random((0x5EED_0000 | test) ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15))
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

fn flow_of(flow: FlowControl) -> Flow {
    match flow {
        FlowControl::Next => Flow::Next,
        FlowControl::UnconditionalBranch => Flow::UnconditionalBranch,
        FlowControl::IndirectBranch => Flow::IndirectBranch,
        FlowControl::ConditionalBranch => Flow::ConditionalBranch,
        FlowControl::Return => Flow::Return,
        FlowControl::Call => Flow::Call,
        FlowControl::IndirectCall => Flow::IndirectCall,
        FlowControl::Interrupt => Flow::Interrupt,
        FlowControl::XbeginXabortXend => Flow::XbeginXabortXend,
        FlowControl::Exception => Flow::Exception,
    }
}

fn condition_of(condition: ConditionCode) -> u8 {
    match condition {
        ConditionCode::o => 0,
        ConditionCode::no => 1,
        ConditionCode::b => 2,
        ConditionCode::ae => 3,
        ConditionCode::e => 4,
        ConditionCode::ne => 5,
        ConditionCode::be => 6,
        ConditionCode::a => 7,
        ConditionCode::s => 8,
        ConditionCode::ns => 9,
        ConditionCode::p => 10,
        ConditionCode::np => 11,
        ConditionCode::l => 12,
        ConditionCode::ge => 13,
        ConditionCode::le => 14,
        ConditionCode::g => 15,
        ConditionCode::None => 0xFF,
    }
}

/// Describes how sidestep's decoding of `bytes` differs from iced's, or `None` if it does not.
fn difference(ours: &Instruction, iced: &Iced, bytes: &[u8]) -> Option<String> {
    if iced.is_invalid() {
        return Some("iced: invalid".into());
    }
    if ours.len() != iced.len() {
        return Some(format!("length {} vs iced {}", ours.len(), iced.len()));
    }
    if ours.flow() != flow_of(iced.flow_control()) {
        return Some(format!("flow {:?} vs iced {:?}", ours.flow(), iced.flow_control()));
    }
    let iced_branch = (0..iced.op_count())
        .any(|operand| {
            matches!(
                iced.op_kind(operand),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        })
        .then(|| iced.near_branch_target());
    if ours.branch().map(|branch| branch.target) != iced_branch {
        return Some(format!("branch {:?} vs iced {iced_branch:X?}", ours.branch()));
    }
    if let Some(branch) = ours.branch() {
        let kind_matches = match branch.kind {
            BranchKind::Jump => iced.is_jmp_short_or_near(),
            BranchKind::Call => iced.is_call_near(),
            BranchKind::Conditional { condition } => {
                iced.is_jcc_short_or_near() && condition == condition_of(iced.condition_code())
            }
            BranchKind::CounterLoop => iced.is_loop() || iced.is_loopcc() || iced.is_jcx_short(),
            BranchKind::Xbegin => matches!(iced.code(), Code::Xbegin_rel32 | Code::Xbegin_rel16),
        };
        if !kind_matches {
            return Some(format!("branch kind {:?} vs iced {:?}", branch.kind, iced.code()));
        }
    }
    let iced_rip = iced.is_ip_rel_memory_operand().then(|| iced.ip_rel_memory_address());
    if ours.rip_relative().map(|operand| operand.target) != iced_rip {
        return Some(format!("RIP-relative {:?} vs iced {iced_rip:X?}", ours.rip_relative()));
    }
    if let Some(operand) = ours.rip_relative() {
        let at = usize::from(operand.displacement_offset);
        let stored = i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        if ours.next_address().wrapping_add_signed(i64::from(stored)) != operand.target {
            return Some(format!("displacement offset {at} is wrong"));
        }
    }
    let iced_lea = matches!(iced.code(), Code::Lea_r16_m | Code::Lea_r32_m | Code::Lea_r64_m).then(|| {
        let register = iced.op0_register();
        let (base, size) = match register.size() {
            2 => (Register::AX, 16),
            4 => (Register::EAX, 32),
            _ => (Register::RAX, 64),
        };
        (register as u8 - base as u8, size)
    });
    if ours.lea().map(|lea| (lea.register, lea.size)) != iced_lea {
        return Some(format!("lea {:?} vs iced {iced_lea:?}", ours.lea()));
    }
    let iced_jumps_through_memory = matches!(iced.code(), Code::Jmp_rm16 | Code::Jmp_rm32 | Code::Jmp_rm64);
    if ours.jumps_through_memory() != iced_jumps_through_memory {
        return Some(format!("jump through memory {}", ours.jumps_through_memory()));
    }
    ours.legacy().and_then(|operands| legacy_difference(&operands, iced))
}

/// The number of a general-purpose register, 0 (`rax`) to 15 (`r15`), whatever its size.
fn register_number(register: Register) -> Option<u8> {
    let full = register.full_register();
    (full >= Register::RAX && full <= Register::R15).then(|| full as u8 - Register::RAX as u8)
}

/// Compares the operand fields sidestep reports for a legacy instruction with iced's.
fn legacy_difference(operands: &sidestep_x64::decode::LegacyOperands, iced: &Iced) -> Option<String> {
    let has_memory = (0..iced.op_count()).any(|operand| iced.op_kind(operand) == OpKind::Memory);
    if operands.modrm.is_some() && has_memory && !iced.is_ip_rel_memory_operand() {
        // With a 67 prefix, the address is 32 bits wide and iced zero-extends the displacement.
        let displacement = iced.memory_displacement64();
        if operands.displacement as i64 as u64 != displacement && operands.displacement as u32 as u64 != displacement {
            return Some(format!(
                "displacement {} vs iced {:#x}",
                operands.displacement,
                iced.memory_displacement64()
            ));
        }
        if let Some(memory) = operands.sib_memory() {
            let iced_base = register_number(iced.memory_base());
            let iced_index = register_number(iced.memory_index());
            let iced_scale = iced.memory_index_scale() as u8;
            // iced reports scale 1 when there is no index.
            let scale_matches = memory.scale == iced_scale || iced_index.is_none();
            if memory.base != iced_base || memory.index != iced_index || !scale_matches {
                return Some(format!(
                    "SIB {memory:?} vs iced base {iced_base:?} index {iced_index:?} scale {iced_scale}"
                ));
            }
        }
    }
    let immediates: Vec<u32> = (0..iced.op_count())
        .filter_map(|operand| match iced.op_kind(operand) {
            OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => Some(1),
            OpKind::Immediate16 => Some(2),
            OpKind::Immediate32 | OpKind::Immediate32to64 => Some(4),
            OpKind::Immediate8_2nd | OpKind::Immediate64 => Some(0),
            _ => None,
        })
        .collect();
    if let ([size], Some(ours)) = (immediates.as_slice(), operands.immediate) {
        let operand = (0..iced.op_count())
            .find(|&operand| {
                matches!(
                    iced.op_kind(operand),
                    OpKind::Immediate8
                        | OpKind::Immediate8to16
                        | OpKind::Immediate8to32
                        | OpKind::Immediate8to64
                        | OpKind::Immediate16
                        | OpKind::Immediate32
                        | OpKind::Immediate32to64
                )
            })
            .unwrap();
        let mask = if *size == 0 { 0 } else { u64::MAX >> (64 - size * 8) };
        if (ours as u64) & mask != iced.immediate(operand) & mask {
            return Some(format!("immediate {ours:#x} vs iced {:#x}", iced.immediate(operand)));
        }
    }
    None
}

#[derive(Default)]
struct Tally {
    compared: usize,
    iced_valid: usize,
    accepted: usize,
    differences: Vec<String>,
    /// Examples of instructions iced accepts and sidestep rejects.
    rejected: Vec<String>,
}

impl Tally {
    fn compare(&mut self, bytes: &[u8]) {
        self.compared += 1;
        let iced = Decoder::with_ip(64, bytes, ADDRESS, DecoderOptions::NONE).decode();
        if !iced.is_invalid() {
            self.iced_valid += 1;
        }
        let Some(ours) = decode(bytes, ADDRESS) else {
            if !iced.is_invalid() && self.rejected.len() < 100 {
                self.rejected
                    .push(format!("{:02X?} {:?}", &bytes[..iced.len()], iced.code()));
            }
            return;
        };
        self.accepted += 1;
        if let Some(difference) = difference(&ours, &iced, bytes)
            && self.differences.len() < 40
        {
            let shown = &bytes[..bytes.len().min(15)];
            self.differences
                .push(format!("{shown:02X?}: {difference} (iced: {:?})", iced.code()));
        }
    }

    fn check(&self, name: &str) {
        println!(
            "{name}: {} compared, {} valid in iced, {} accepted ({:.2}% of the valid ones)",
            self.compared,
            self.iced_valid,
            self.accepted,
            100.0 * self.accepted as f64 / self.iced_valid.max(1) as f64
        );
        assert!(
            self.differences.is_empty(),
            "{name}: sidestep accepts instructions iced decodes differently:\n{}",
            self.differences.join("\n")
        );
    }
}

const LEGACY_PREFIXES: [u8; 11] = [0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3];

/// Bytes shaped like an instruction: prefixes, an escape, then random bytes.
fn random_instruction(random: &mut Random) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(16);
    for _ in 0..random.pick(&[0, 0, 0, 1, 1, 2, 3]) {
        bytes.push(random.pick(&LEGACY_PREFIXES));
    }
    if random.below(3) == 0 {
        bytes.push(0x40 | random.byte() & 0x0F);
    }
    match random.below(12) {
        0..=3 => {}
        4 => bytes.push(0x0F),
        5 => bytes.extend([0x0F, 0x38]),
        6 => bytes.extend([0x0F, 0x3A]),
        7 => bytes.extend([0x0F, 0x0F]),
        8 => bytes.push(0xC5),
        9 => bytes.push(0xC4),
        10 => bytes.push(0x62),
        _ => bytes.push(0x8F),
    }
    while bytes.len() < 15 {
        bytes.push(random.byte());
    }
    bytes
}

#[test]
fn agrees_with_iced_on_random_bytes() {
    let mut random = Random::new(1);
    let mut tally = Tally::default();
    for _ in 0..iterations() {
        tally.compare(&random_instruction(&mut random));
    }
    tally.check("random");
}

#[test]
fn agrees_with_iced_on_every_opcode_and_modrm() {
    // Every legacy opcode and ModRM, with a few prefix combinations and random bytes after them.
    let mut random = Random::new(2);
    let mut tally = Tally::default();
    let prefix_sets: [&[u8]; 16] = [
        &[],
        &[0x66],
        &[0xF3],
        &[0xF2],
        &[0x48],
        &[0x66, 0x48],
        &[0xF0],
        &[0x67],
        &[0x66, 0xF2],
        &[0xF3, 0x66],
        &[0xF3, 0x48],
        &[0xF0, 0x66],
        &[0xF0, 0xF3, 0x4C],
        &[0x67, 0x41],
        &[0x2E, 0x66, 0x44],
        &[0x65, 0xF2, 0x4F],
    ];
    let escapes: [&[u8]; 4] = [&[], &[0x0F], &[0x0F, 0x38], &[0x0F, 0x3A]];
    for prefixes in prefix_sets {
        for escape in escapes {
            for opcode in 0..=255u8 {
                for modrm in 0..=255u8 {
                    let mut bytes = Vec::with_capacity(20);
                    bytes.extend_from_slice(prefixes);
                    bytes.extend_from_slice(escape);
                    bytes.push(opcode);
                    bytes.push(modrm);
                    while bytes.len() < 15 {
                        bytes.push(random.byte());
                    }
                    tally.compare(&bytes);
                }
            }
        }
    }
    tally.check("every opcode and ModRM");
}

#[test]
fn agrees_with_iced_on_vector_prefixes() {
    // VEX, EVEX and XOP prefixes with every opcode, random payload bits and a valid-looking shape.
    let mut random = Random::new(3);
    let mut tally = Tally::default();
    for iteration in 0..iterations() {
        let mut bytes = Vec::with_capacity(16);
        // Half the time, the fields most encodings need: no extension bits, an unused vvvv, no masking.
        let plain = random.below(2) == 0;
        let field = |random: &mut Random, plain_value: u8, mask: u8| {
            if plain { plain_value } else { random.byte() & mask }
        };
        let vvvv = field(&mut random, 0x78, 0x78);
        let extensions = field(&mut random, 0xE0, 0xE0);
        let w = field(&mut random, 0, 0x80);
        let p2 = field(&mut random, 0x08, 0xFF);
        let r_high = field(&mut random, 0x10, 0x10);
        let length = random.byte() & 0x04;
        let pp = random.byte() & 3;
        let map = random.byte();
        match iteration % 4 {
            0 => bytes.extend([0xC5, extensions & 0x80 | vvvv | length | pp]),
            1 => bytes.extend([0xC4, extensions | (1 + map % 3), w | vvvv | length | pp]),
            2 => {
                let map = [1, 2, 3, 5, 6][usize::from(map % 5)];
                let p0 = extensions | r_high | map;
                let ll = (random.byte() % 3) << 5;
                bytes.extend([0x62, p0, w | vvvv | 0x04 | pp, p2 & 0x9F | ll]);
            }
            _ => bytes.extend([0x8F, extensions | (8 + map % 3), w | vvvv | length]),
        }
        bytes.push((iteration / 4 % 256) as u8);
        while bytes.len() < 15 {
            bytes.push(random.byte());
        }
        tally.compare(&bytes);
    }
    tally.check("vector prefixes");
}

/// The executable sections of a PE file, as (virtual address, bytes).
fn code_sections(image: &[u8]) -> Vec<(u32, &[u8])> {
    let read16 = |at: usize| u16::from_le_bytes(image[at..at + 2].try_into().unwrap()) as usize;
    let read32 = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
    let header = read32(0x3C) as usize;
    let section_count = read16(header + 6);
    let optional_size = read16(header + 20);
    let first_section = header + 24 + optional_size;
    let mut sections = Vec::new();
    for index in 0..section_count {
        let at = first_section + index * 40;
        let characteristics = read32(at + 36);
        const EXECUTE: u32 = 0x2000_0000;
        if characteristics & EXECUTE == 0 {
            continue;
        }
        let virtual_size = read32(at + 8) as usize;
        let virtual_address = read32(at + 12);
        let raw_size = read32(at + 16) as usize;
        let raw_offset = read32(at + 20) as usize;
        let len = virtual_size.min(raw_size);
        sections.push((virtual_address, &image[raw_offset..raw_offset + len]));
    }
    sections
}

#[test]
#[cfg(windows)]
fn agrees_with_iced_on_system_libraries() {
    let system =
        std::path::PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())).join("System32");
    let mut every_offset = Tally::default();
    let mut instructions = Tally::default();
    for name in [
        "ntdll.dll",
        "kernel32.dll",
        "kernelbase.dll",
        "user32.dll",
        "ucrtbase.dll",
        "win32u.dll",
    ] {
        let Ok(image) = std::fs::read(system.join(name)) else {
            continue;
        };
        for (_, code) in code_sections(&image) {
            // Instruction boundaries as iced sees them in a linear sweep: mostly real instructions.
            let mut decoder = Decoder::with_ip(64, code, ADDRESS, DecoderOptions::NONE);
            let mut position = 0;
            while position < code.len() {
                let end = (position + 15).min(code.len());
                instructions.compare(&code[position..end]);
                let iced = decoder.decode();
                position += iced.len().max(1);
                if iced.is_invalid() {
                    decoder.set_position(position).unwrap();
                }
            }
            // Every offset: real bytes that are mostly not instruction boundaries.
            for position in (0..code.len()).step_by(3) {
                let end = (position + 15).min(code.len());
                every_offset.compare(&code[position..end]);
            }
        }
    }
    if std::env::var_os("SIDESTEP_SHOW_REJECTED").is_some() {
        println!("{}", instructions.rejected.join("\n"));
    }
    instructions.check("system library instructions");
    every_offset.check("system library offsets");
}
