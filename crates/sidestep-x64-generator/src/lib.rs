//! Generates the instruction tables of sidestep-x64's decoder from iced's instruction definitions.
//!
//! `data/InstructionDefs.txt` is iced's own description of every x86 instruction encoding,
//! from iced 1.22.0, under the MIT license in `data/LICENSE-iced.txt`.
//! The generator keeps the encodings a 64-bit decoder with iced's default options accepts,
//! reduces each to the fields that decide its length, its flow control and whether it is valid,
//! and writes them as Rust source.
//! Encodings whose validity depends on more than those fields,
//! such as the register numbers that `vgatherdps` requires to differ, are left out,
//! so the decoder rejects them.
//!
//! Run `cargo run -p sidestep-x64-generator` after changing the generator or the definitions;
//! a test fails while the checked-in tables differ from the generator's output.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// iced's instruction definitions.
pub const DEFINITIONS: &str = include_str!("../data/InstructionDefs.txt");

/// The generated file, relative to the workspace root.
pub const OUTPUT_PATH: &str = "crates/sidestep-x64/src/decode/tables.rs";

/// The number of encoding spaces, each indexed by one opcode byte.
const SPACE_COUNT: usize = 16;

/// Encoding spaces, numbered as in sidestep-x64's decoder.
mod space {
    pub const LEGACY: u8 = 0;
    pub const LEGACY_0F: u8 = 1;
    pub const LEGACY_0F38: u8 = 2;
    pub const LEGACY_0F3A: u8 = 3;
    pub const LEGACY_3DNOW: u8 = 4;
    pub const VEX_0F: u8 = 5;
    pub const EVEX_0F: u8 = 8;
    pub const EVEX_MAP5: u8 = 11;
    pub const XOP_8: u8 = 13;
}

/// One encoding as the decoder sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Form {
    prefix: &'static str,
    size: &'static str,
    w: &'static str,
    length: &'static str,
    address: &'static str,
    modrm_mask: u8,
    modrm_value: u8,
    immediate: u8,
    relative: u8,
    flow: &'static str,
    branch: &'static str,
    reg: &'static str,
    rm: &'static str,
    vvvv: &'static str,
    flags: Vec<&'static str>,
}

impl Default for Form {
    fn default() -> Self {
        Form {
            prefix: "Unspecified",
            size: "AnySize",
            w: "AnyW",
            length: "AnyLength",
            address: "AnyAddress",
            modrm_mask: 0,
            modrm_value: 0,
            immediate: 0,
            relative: 0,
            flow: "Next",
            branch: "NoBranch",
            reg: "Unconstrained",
            rm: "Unconstrained",
            vvvv: "Unconstrained",
            flags: Vec::new(),
        }
    }
}

/// A record of `InstructionDefs.txt`.
struct Record<'a> {
    encoding: &'a str,
    syntax: &'a str,
    cpuid: &'a str,
    ops: Vec<&'a str>,
    flags: Vec<&'a str>,
}

fn records(definitions: &str) -> Vec<Record<'_>> {
    let mut records = Vec::new();
    let mut current: Option<Record<'_>> = None;
    for line in definitions.lines() {
        if let Some(head) = line.strip_prefix("INSTRUCTION: ") {
            let mut columns = head.split(" | ");
            let encoding = columns.next().unwrap_or_default();
            let syntax = columns.next().unwrap_or_default();
            let cpuid = columns.next().unwrap_or_default();
            current = Some(Record {
                encoding,
                syntax,
                cpuid,
                ops: Vec::new(),
                flags: Vec::new(),
            });
        } else if line == "END" {
            records.extend(current.take());
        } else if let Some(record) = current.as_mut() {
            let line = line.trim_start();
            if let Some(ops) = line.strip_prefix("ops: ") {
                let ops = ops.split(" | ").next().unwrap_or_default();
                record.ops = ops
                    .split_whitespace()
                    .map(|op| {
                        let kind = op.split_once('=').map_or(op, |(_, kind)| kind);
                        kind.split(';').next().unwrap_or(kind)
                    })
                    .collect();
            } else if let Some(flags) = line.strip_prefix("flags: ") {
                record.flags.extend(flags.split_whitespace());
            }
        }
    }
    records
}

/// The register class of an operand in the syntax column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    General,
    Vector,
    Mask,
    Tile,
    Mmx,
    X87,
    Segment,
    Memory,
    /// Segment, control, debug, test and bound registers, and register groups such as `zmm2+3`:
    /// their validity depends on the register number, so the generator leaves such encodings out.
    Unsupported,
}

fn class_of(alternative: &str) -> Class {
    let name = alternative.trim_end_matches(|c: char| c.is_ascii_digit());
    if alternative.contains('+') {
        return Class::Unsupported;
    }
    match name {
        "xmm" | "ymm" | "zmm" => Class::Vector,
        "k" => Class::Mask,
        "tmm" => Class::Tile,
        "mm" => Class::Mmx,
        "ST(i)" => Class::X87,
        "r" | "r64a" | "r64b" | "r32a" | "r32b" => Class::General,
        "Sreg" => Class::Segment,
        "cr" | "dr" | "tr" | "bnd" => Class::Unsupported,
        _ if name.starts_with('m') || name.starts_with("vm") || name == "sibmem" => Class::Memory,
        _ if alternative.starts_with('r') && alternative[1..].starts_with(|c: char| c.is_ascii_digit()) => {
            Class::General
        }
        _ => panic!("unknown operand `{alternative}`"),
    }
}

/// The classes an operand's alternatives allow, such as `r/m32` (a general register or memory).
fn classes_of(operand: &str) -> Vec<Class> {
    let operand = operand.split([' ', '{']).next().unwrap_or(operand);
    operand.split('/').map(class_of).collect()
}

fn hex_byte(token: &str) -> Option<u8> {
    (token.len() == 2).then(|| u8::from_str_radix(token, 16).ok()).flatten()
}

/// Parses a ModRM token into `form`. Returns false for a token that is not one.
///
/// The tokens are `/r` (any ModRM), `/0` to `/7` (a fixed `reg` field),
/// and patterns such as `11:rrr:bbb` or `!(11):000:bbb` that give `mod`, `reg` and `rm` in binary,
/// with letters for a free field and `!(11)` for any memory form.
fn parse_modrm(token: &str, form: &mut Form) -> bool {
    if token == "/r" {
        form.flags.push("MODRM");
        return true;
    }
    if let Some(digit) = token.strip_prefix('/').and_then(|d| d.parse::<u8>().ok()) {
        form.flags.push("MODRM");
        form.modrm_mask |= 0x38;
        form.modrm_value |= digit << 3;
        return true;
    }
    let fields: Vec<&str> = token.split(':').collect();
    let [mod_field, reg, rm] = fields.as_slice() else {
        return false;
    };
    match *mod_field {
        "!(11)" => form.flags.push("MEMORY_ONLY"),
        "11" => {
            form.modrm_mask |= 0xC0;
            form.modrm_value |= 0xC0;
        }
        _ => return false,
    }
    for (field, shift) in [(reg, 3), (rm, 0)] {
        if let Ok(bits) = u8::from_str_radix(field, 2) {
            form.modrm_mask |= 7 << shift;
            form.modrm_value |= bits << shift;
        } else if field.len() != 3 || !field.chars().all(|c| c.is_ascii_lowercase()) {
            return false;
        }
    }
    form.flags.push("MODRM");
    true
}

/// Why a record does not become a form.
type Skip = &'static str;

/// The flow control of a record, named as in sidestep-x64's `Flow`.
fn flow_of(record: &Record<'_>) -> &'static str {
    match record.flags.iter().find_map(|flag| flag.strip_prefix("cflow=")) {
        None => "Next",
        Some("br") => "UnconditionalBranch",
        Some("br-ind") => "IndirectBranch",
        Some("br-cond") => "ConditionalBranch",
        Some("ret") => "Return",
        Some("call") => "Call",
        Some("call-ind") => "IndirectCall",
        Some("int") => "Interrupt",
        Some("ex") => "Exception",
        Some("tsx") => "XbeginXabortXend",
        Some(other) => panic!("unknown flow `{other}`"),
    }
}

/// The branch kind of a record, named as in sidestep-x64's `FormBranch`.
fn branch_of(record: &Record<'_>) -> &'static str {
    match record.flags.iter().find_map(|flag| flag.strip_prefix("br=")) {
        Some("jmp-short") => "JmpShort",
        Some("jmp-near") => "JmpNear",
        Some("call-near") => "CallNear",
        Some("jcc-short") => "JccShort",
        Some("jcc-near") => "JccNear",
        Some("loop" | "jrcxz") => "CounterLoop",
        Some("xbegin") => "Xbegin",
        Some("jmp-near-indirect") => "JmpNearIndirect",
        _ => "NoBranch",
    }
}

/// Converts one record into the forms a 64-bit decoder sees: one, or eight for an opcode with a register in it.
fn convert(record: &Record<'_>) -> Result<Vec<(u8, u8, Form)>, Skip> {
    if record.encoding.starts_with('<') || record.encoding.starts_with("MVEX") {
        return Err("not an encoding");
    }
    if record.encoding.starts_with("9B ") {
        // `fstcw` and the like are `wait` followed by another instruction, and iced decodes them as two.
        return Err("two instructions");
    }
    if record.cpuid.split_whitespace().any(|feature| feature.contains("KNC")) {
        return Err("Knights Corner");
    }
    let has = |flag: &str| record.flags.contains(&flag);
    if record
        .flags
        .iter()
        .any(|flag| flag.starts_with("dec-opt=") || matches!(*flag, "no-intel-dec" | "no-intel-dec64" | "no-instr"))
    {
        return Err("needs a decoder option");
    }
    if (has("16") || has("32")) && !has("64") {
        return Err("not in 64-bit mode");
    }
    if has("unique-reg-num") || has("unique-dest-reg-num") {
        return Err("validity depends on register numbers");
    }
    if has("a32-req") {
        return Err("needs 32-bit addressing");
    }

    let mut form = Form {
        flow: flow_of(record),
        ..Form::default()
    };
    form.branch = branch_of(record);
    if has("lock") {
        form.flags.push("LOCK");
    }
    let mut tokens = record.encoding.split_whitespace().peekable();
    let head = *tokens.peek().unwrap_or(&"");
    let vector_encoding = ["VEX.", "EVEX.", "XOP."].iter().find(|kind| head.starts_with(*kind));
    let (space, opcodes) = match vector_encoding {
        Some(kind) => {
            tokens.next();
            parse_vector_head(head, &mut form);
            let opcode = tokens.next().and_then(hex_byte).ok_or("no opcode")?;
            (form_space(kind, head)?, vec![opcode])
        }
        None => parse_legacy_head(&mut tokens, record, &mut form)?,
    };

    let mut suffix = None;
    for token in tokens {
        if parse_modrm(token, &mut form) {
            continue;
        }
        match token {
            "ib" | "/is4" | "/is5" => form.immediate += 1,
            "iw" => form.immediate += 2,
            "id" => form.immediate += 4,
            "io" => form.immediate += 8,
            "cb" => form.relative = 1,
            "cw" => form.relative = 2,
            "cd" => form.relative = 4,
            "mo" => form.flags.push("MOFFS"),
            "/vsib" => form.flags.extend(["MODRM", "MEMORY_ONLY", "VSIB"]),
            "cp" => return Err("far pointer"),
            _ => {
                let range = token.strip_suffix("+i").and_then(hex_byte);
                if let Some(first) = range {
                    form.flags.push("MODRM");
                    form.modrm_mask = 0xF8;
                    form.modrm_value = first;
                } else if let Some(byte) = hex_byte(token) {
                    if space == space::LEGACY_3DNOW {
                        suffix = Some(byte);
                    } else {
                        form.flags.push("MODRM");
                        form.modrm_mask = 0xFF;
                        form.modrm_value = byte;
                    }
                } else {
                    panic!("unknown token `{token}` in `{}`", record.encoding);
                }
            }
        }
    }
    let opcodes = match suffix {
        Some(byte) => vec![byte],
        None => opcodes,
    };

    let segment_registers = classify_operands(record, vector_encoding.is_some(), &mut form)?;
    if has("do64") {
        form.flags.push("DEFAULT_64");
    }
    if has("fo64") || has("intel-fo64") {
        form.flags.push("FORCE_64");
    }
    if has("no-66") {
        form.flags.push("NO_66");
    }
    if has("ignore-mod") {
        form.flags.push("IGNORE_MOD");
    }
    if has("knz") {
        form.flags.push("OPMASK_REQUIRED");
    }
    if vector_encoding.is_some() {
        let syntax = record.syntax;
        if syntax.contains("{k1}") || syntax.contains("{k2}") {
            form.flags.push("OPMASK");
        }
        for (decoration, flag) in [
            ("{z}", "ZEROING"),
            ("bcst", "BROADCAST"),
            ("{er}", "ROUNDING"),
            ("{sae}", "SAE"),
        ] {
            if syntax.contains(decoration) {
                form.flags.push(flag);
            }
        }
        // A memory destination cannot be zeroed, only merged.
        if syntax.contains("{z}") && record.ops.first() == Some(&"rm") {
            form.flags.push("ZEROING_NEEDS_REGISTER");
        }
    }
    form.flags.sort_unstable();
    form.flags.dedup();
    // A segment register operand is valid only for the numbers of existing segment registers,
    // so it becomes one form for each.
    let forms: Vec<Form> = match segment_registers {
        Some(numbers) => numbers
            .iter()
            .map(|number| Form {
                modrm_mask: form.modrm_mask | 0x38,
                modrm_value: form.modrm_value | number << 3,
                ..form.clone()
            })
            .collect(),
        None => vec![form],
    };
    Ok(opcodes
        .into_iter()
        .flat_map(|opcode| forms.iter().map(move |form| (space, opcode, form.clone())))
        .collect())
}

/// The space of a VEX, EVEX or XOP encoding, from its kind and its map.
fn form_space(kind: &str, head: &str) -> Result<u8, Skip> {
    let parts: Vec<&str> = head.split('.').collect();
    let map = |name: &str| parts.contains(&name);
    let base = match kind {
        "VEX." => space::VEX_0F,
        "EVEX." => space::EVEX_0F,
        _ => space::XOP_8,
    };
    let offset = if kind == "XOP." {
        ["X8", "X9", "XA"].iter().position(|name| map(name))
    } else if map("MAP5") || map("MAP6") {
        return Ok(space::EVEX_MAP5 + u8::from(map("MAP6")));
    } else {
        ["0F", "0F38", "0F3A"].iter().position(|name| map(name))
    };
    offset.map(|offset| base + offset as u8).ok_or("unknown map")
}

/// Parses the prefix fields of a VEX, EVEX or XOP encoding, such as `EVEX.512.66.0F.W1`.
fn parse_vector_head(head: &str, form: &mut Form) {
    form.prefix = "NoPrefix";
    for part in head.split('.').skip(1) {
        match part {
            "128" | "L0" | "LZ" => form.length = "L128",
            "256" | "L1" => form.length = "L256",
            "512" => form.length = "L512",
            "LIG" => form.length = "AnyLength",
            "66" => form.prefix = "P66",
            "F3" => form.prefix = "PF3",
            "F2" => form.prefix = "PF2",
            "W0" => form.w = "W0",
            "W1" => form.w = "W1",
            "WIG" => form.w = "AnyW",
            "0F" | "0F38" | "0F3A" | "MAP5" | "MAP6" | "X8" | "X9" | "XA" => {}
            _ => panic!("unknown part `{part}` of `{head}`"),
        }
    }
}

/// Parses the prefixes and opcode of a legacy encoding, and returns its space and opcodes.
fn parse_legacy_head<'a>(
    tokens: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
    record: &Record<'_>,
    form: &mut Form,
) -> Result<(u8, Vec<u8>), Skip> {
    while let Some(&token) = tokens.peek() {
        match token {
            "o16" => form.size = "O16",
            "o32" => form.size = "O32",
            "o64" => form.size = "O64",
            "a16" => return Err("16-bit addressing"),
            "a32" => form.address = "A32",
            "a64" => form.address = "A64",
            "NP" => form.prefix = "NoPrefix",
            "66" => form.prefix = "P66",
            "F3" => form.prefix = "PF3",
            "F2" => form.prefix = "PF2",
            _ => break,
        }
        tokens.next();
    }
    let first = tokens.next().ok_or("no opcode")?;
    if first != "0F" {
        return opcode_token(first, space::LEGACY, record);
    }
    match tokens.next().ok_or("no opcode")? {
        "38" => opcode_token(tokens.next().ok_or("no opcode")?, space::LEGACY_0F38, record),
        "3A" => opcode_token(tokens.next().ok_or("no opcode")?, space::LEGACY_0F3A, record),
        "0F" => Ok((space::LEGACY_3DNOW, Vec::new())),
        second => opcode_token(second, space::LEGACY_0F, record),
    }
}

/// An opcode byte, or the eight opcodes of a token such as `50+ro` that holds a register number.
fn opcode_token(token: &str, space: u8, record: &Record<'_>) -> Result<(u8, Vec<u8>), Skip> {
    if let Some(byte) = hex_byte(token) {
        return Ok((space, vec![byte]));
    }
    match token.split_once('+') {
        Some((base, "rb" | "rw" | "rd" | "ro")) => {
            let base = hex_byte(base).ok_or("bad opcode")?;
            Ok((space, (0..8).map(|register| base + register).collect()))
        }
        _ => panic!("unknown opcode `{token}` in `{}`", record.encoding),
    }
}

/// Records the register classes of the operands that ModRM and `vvvv` encode,
/// and whether the ModRM operand can be memory, a register, or both.
/// Returns the register numbers a segment register operand in ModRM's `reg` field may have, if there is one.
fn classify_operands(
    record: &Record<'_>,
    vector_encoding: bool,
    form: &mut Form,
) -> Result<Option<&'static [u8]>, Skip> {
    let mut segment_registers = None;
    let syntax_operands: Vec<&str> = record
        .syntax
        .split_once(' ')
        .map(|(_, operands)| {
            operands
                .split(", ")
                .filter(|operand| !operand.starts_with('<'))
                .collect()
        })
        .unwrap_or_default();
    for (index, kind) in record.ops.iter().enumerate() {
        if !matches!(*kind, "reg" | "rm" | "vvvv") {
            continue;
        }
        let operand = syntax_operands
            .get(index)
            .unwrap_or_else(|| panic!("operand {index} missing in `{}`", record.syntax));
        let classes = classes_of(operand);
        if classes.contains(&Class::Unsupported) {
            return Err("operand validity depends on the register number");
        }
        if classes == [Class::Segment] {
            if *kind != "reg" || vector_encoding {
                return Err("segment register outside ModRM's reg field");
            }
            // es, cs, ss, ds, fs and gs; cs cannot be written.
            segment_registers = Some(if index == 0 {
                &[0, 2, 3, 4, 5][..]
            } else {
                &[0, 1, 2, 3, 4, 5][..]
            });
            continue;
        }
        let register = classes.iter().copied().find(|class| *class != Class::Memory);
        let constraint = match (vector_encoding, register) {
            (_, None) => "Unconstrained",
            (false, Some(_)) => "Unconstrained",
            (true, Some(Class::General)) => "General",
            (true, Some(Class::Vector)) => "Vector",
            (true, Some(Class::Mask | Class::Tile)) => "Restricted",
            (true, Some(class)) => panic!("unexpected {class:?} in `{}`", record.syntax),
        };
        match *kind {
            "reg" => form.reg = constraint,
            "vvvv" => form.vvvv = constraint,
            _ => {
                form.rm = constraint;
                if register.is_none() {
                    form.flags.push("MEMORY_ONLY");
                } else if !classes.contains(&Class::Memory) {
                    form.flags.push("REGISTER_ONLY");
                }
            }
        }
    }
    Ok(segment_registers)
}

/// A form and the mnemonics of the records it stands for.
type Entry = (Form, Vec<String>);

fn mnemonic(syntax: &str) -> String {
    syntax.split(' ').next().unwrap_or(syntax).to_owned()
}

fn add_mnemonics(into: &mut Vec<String>, from: &[String]) {
    for name in from {
        if !into.contains(name) {
            into.push(name.clone());
        }
    }
}

/// The values a size, `W` or vector-length field can take for `form` in 64-bit mode.
fn domain(form: &Form, field: usize) -> &'static [&'static str] {
    let has = |flag: &str| form.flags.contains(&flag);
    match field {
        0 if has("FORCE_64") => &["O64"],
        0 if has("DEFAULT_64") => &["O16", "O64"],
        // An explicit 66 prefix does not change the operand size, and NP means there is no 66.
        0 if matches!(form.prefix, "P66" | "NoPrefix") => &["O32", "O64"],
        0 => &["O16", "O32", "O64"],
        1 => &["W0", "W1"],
        // A rounding mode or {sae} replaces the vector length, so those lengths stay apart.
        _ if has("ROUNDING") || has("SAE") => &[],
        _ => &["L128", "L256", "L512"],
    }
}

/// The value of each field in [`field`] that matches any value.
const ANY: [&str; 3] = ["AnySize", "AnyW", "AnyLength"];

fn field(form: &mut Form, field: usize) -> &mut &'static str {
    match field {
        0 => &mut form.size,
        1 => &mut form.w,
        _ => &mut form.length,
    }
}

/// Replaces groups of forms that differ only in one size, `W` or length field,
/// and together cover every value it can take, by one form that matches any value.
fn merge_fields(slot: &mut Vec<Entry>, evex: bool, vex: bool) {
    loop {
        let mut merged = false;
        'search: for (field_index, any) in ANY.iter().enumerate() {
            for i in 0..slot.len() {
                let mut base = slot[i].0.clone();
                if field(&mut base, field_index).starts_with("Any") {
                    continue;
                }
                let domain: &[&str] = match field_index {
                    2 if vex => &["L128", "L256"],
                    2 if !evex => &[],
                    _ => domain(&base, field_index),
                };
                if domain.is_empty() {
                    continue;
                }
                *field(&mut base, field_index) = any;
                let group: Vec<usize> = (0..slot.len())
                    .filter(|&j| {
                        let mut other = slot[j].0.clone();
                        let value = *field(&mut other, field_index);
                        *field(&mut other, field_index) = any;
                        other == base && !value.starts_with("Any")
                    })
                    .collect();
                let covered = domain.iter().all(|value| {
                    group
                        .iter()
                        .any(|&j| *field(&mut slot[j].0.clone(), field_index) == *value)
                });
                if covered {
                    let mut names = Vec::new();
                    for &j in &group {
                        add_mnemonics(&mut names, &slot[j].1);
                    }
                    for &j in group.iter().rev() {
                        slot.remove(j);
                    }
                    slot.insert(group[0], (base, names));
                    merged = true;
                    break 'search;
                }
            }
        }
        if !merged {
            return;
        }
    }
}

/// Whether every input `narrow` matches is also matched by `wide`, with the same outcome.
fn subsumes(wide: &Form, narrow: &Form) -> bool {
    let loose = |a: &str, b: &str| a.starts_with("Any") || a == b;
    let placement = ["MEMORY_ONLY", "REGISTER_ONLY"];
    let wide_flags: Vec<&str> = wide.flags.iter().copied().filter(|f| !placement.contains(f)).collect();
    let narrow_flags: Vec<&str> = narrow
        .flags
        .iter()
        .copied()
        .filter(|f| !placement.contains(f))
        .collect();
    wide.prefix == narrow.prefix
        && loose(wide.size, narrow.size)
        && loose(wide.w, narrow.w)
        && loose(wide.length, narrow.length)
        && loose(wide.address, narrow.address)
        && wide.modrm_mask & narrow.modrm_mask == wide.modrm_mask
        && narrow.modrm_value & wide.modrm_mask == wide.modrm_value
        && wide.immediate == narrow.immediate
        && wide.relative == narrow.relative
        && wide.flow == narrow.flow
        && wide.branch == narrow.branch
        && wide.reg == narrow.reg
        && wide.rm == narrow.rm
        && wide.vvvv == narrow.vvvv
        && wide_flags == narrow_flags
        && placement
            .iter()
            .all(|flag| !wide.flags.contains(flag) || narrow.flags.contains(flag))
}

/// Generates the Rust source of the tables from `definitions`.
pub fn generate(definitions: &str) -> String {
    let mut slots: BTreeMap<(u8, u8), Vec<Entry>> = BTreeMap::new();
    for record in records(definitions) {
        let Ok(forms) = convert(&record) else {
            continue;
        };
        for (space, opcode, form) in forms {
            let slot = slots.entry((space, opcode)).or_default();
            let names = vec![mnemonic(record.syntax)];
            match slot.iter_mut().find(|(existing, _)| *existing == form) {
                Some((_, existing)) => add_mnemonics(existing, &names),
                None => slot.push((form, names)),
            }
        }
    }
    for (&(space, _), slot) in slots.iter_mut() {
        let evex = (space::EVEX_0F..space::XOP_8).contains(&space);
        let vex = (space::VEX_0F..space::EVEX_0F).contains(&space) || space >= space::XOP_8;
        merge_fields(slot, evex, vex);
        let mut index = 0;
        while index < slot.len() {
            let wider = (0..slot.len()).find(|&other| other != index && subsumes(&slot[other].0, &slot[index].0));
            match wider {
                Some(other) => {
                    let names = slot.remove(index).1;
                    let other = if other > index { other - 1 } else { other };
                    add_mnemonics(&mut slot[other].1, &names);
                    index = 0;
                }
                None => index += 1,
            }
        }
    }

    let mut out = String::new();
    out.push_str(HEADER);
    let count: usize = slots.values().map(Vec::len).sum();
    let _ = writeln!(out, "pub(super) static FORMS: [Form; {count}] = [");
    let mut first_form = vec![0u16; SPACE_COUNT * 256 + 1];
    let mut index = 0usize;
    for space in 0..SPACE_COUNT as u8 {
        for opcode in 0..=255u8 {
            first_form[usize::from(space) * 256 + usize::from(opcode)] = index as u16;
            for (form, names) in slots.get(&(space, opcode)).into_iter().flatten() {
                let _ = writeln!(out, "    {}, // {}", emit(form), names.join(" "));
                index += 1;
            }
        }
    }
    first_form[SPACE_COUNT * 256] = index as u16;
    out.push_str("];\n\n");
    out.push_str(
        "/// The index in [`FORMS`] of the first form of each space and opcode, and the number of forms at the end.\n",
    );
    let _ = writeln!(out, "pub(super) static FIRST_FORM: [u16; {}] = [", first_form.len());
    for chunk in first_form.chunks(16) {
        let line: Vec<String> = chunk.iter().map(u16::to_string).collect();
        let _ = writeln!(out, "    {},", line.join(", "));
    }
    out.push_str("];\n");
    out
}

const HEADER: &str = "\
// Generated by sidestep-x64-generator from iced's instruction definitions; do not edit.
// Regenerate with `cargo run -p sidestep-x64-generator`.
//
// The definitions are Copyright (C) 2018-present iced project and contributors,
// under the MIT license in crates/sidestep-x64-generator/data/LICENSE-iced.txt.

use super::form::*;
use super::form::{Address::*, Flow::*, FormBranch::*, Length::*, Prefix::*, Registers::*, Size::*, W::*};

/// Every encoding the decoder accepts, sorted by space and opcode.
";

fn emit(form: &Form) -> String {
    let default = Form::default();
    let mut fields = Vec::new();
    let mut add = |name: &str, value: &str, default: &str| {
        if value != default {
            fields.push(format!("{name}: {value}"));
        }
    };
    add("prefix", form.prefix, default.prefix);
    add("size", form.size, default.size);
    add("w", form.w, default.w);
    add("length", form.length, default.length);
    add("address", form.address, default.address);
    add("flow", form.flow, default.flow);
    add("branch", form.branch, default.branch);
    add("reg", form.reg, default.reg);
    add("rm", form.rm, default.rm);
    add("vvvv", form.vvvv, default.vvvv);
    if form.modrm_mask != 0 {
        fields.push(format!(
            "modrm_mask: 0x{:02X}, modrm_value: 0x{:02X}",
            form.modrm_mask, form.modrm_value
        ));
    }
    if form.immediate != 0 {
        fields.push(format!("immediate: {}", form.immediate));
    }
    if form.relative != 0 {
        fields.push(format!("relative_size: {}", form.relative));
    }
    if !form.flags.is_empty() {
        fields.push(format!("flags: {}", form.flags.join(" | ")));
    }
    fields.push("..DEFAULT".to_owned());
    format!("Form {{ {} }}", fields.join(", "))
}
