//! Assembly listings of each patch shape on one function, before, during and after the write,
//! for the page's method windows.

use crate::analyze::{SHAPES, describe, instance};
use crate::image::{Export, MappedImage};
use iced_x86::{
    Decoder, DecoderOptions, Formatter, FormatterTextKind, Instruction, IntelFormatter, OpKind, SymbolResolver,
    SymbolResult,
};
use serde_json::{Value, json};
use sidestep::Detour;
use sidestep_core::patch::PatchWrite;

type Target = unsafe extern "C" fn();
unsafe extern "C" fn never_called() {}
static DETOUR: Detour<Target> = Detour::new();

/// How many original instructions after the written bytes each listing shows.
const INSTRUCTIONS_AFTER: usize = 2;

/// Names addresses: the function and the padding by name, anything outside the image as the hook's own memory.
struct Names {
    function: String,
    target: u64,
    image: (u64, u64),
    padding: Option<(u64, u64)>,
}

impl SymbolResolver for Names {
    fn symbol(
        &mut self,
        instruction: &Instruction,
        _: u32,
        operand: Option<u32>,
        address: u64,
        _: u32,
    ) -> Option<SymbolResult<'_>> {
        let is_memory = match instruction.op_kind(operand?) {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => false,
            OpKind::Memory if instruction.is_ip_rel_memory_operand() => true,
            _ => return None,
        };
        let text = if self.padding.is_some_and(|(start, end)| (start..end).contains(&address)) {
            "padding".to_owned()
        } else if (self.image.0..self.image.1).contains(&address) {
            match address.cmp(&self.target) {
                core::cmp::Ordering::Equal => self.function.clone(),
                core::cmp::Ordering::Greater => format!("{}+0x{:X}", self.function, address - self.target),
                core::cmp::Ordering::Less => format!("{}-0x{:X}", self.function, self.target - address),
            }
        } else if is_memory {
            "switch".to_owned()
        } else {
            "stub".to_owned()
        };
        Some(SymbolResult::with_string_kind(address, text, FormatterTextKind::Label))
    }
}

/// Lists `bytes` at `address` as instructions; the bytes in `changed` are marked,
/// and the `raw` bytes are listed as data, because they hold no whole instruction.
fn list(bytes: &[u8], address: u64, changed: (u64, u64), raw: Option<(u64, u64)>, names: &Names) -> Vec<Value> {
    let mut formatter = IntelFormatter::with_options(
        Some(Box::new(Names {
            function: names.function.clone(),
            target: names.target,
            image: names.image,
            padding: names.padding,
        })),
        None,
    );
    formatter.options_mut().set_space_after_operand_separator(true);
    let mut lines = Vec::new();
    let mut offset = 0usize;
    let mut after = 0usize;
    let end = address + bytes.len() as u64;
    while offset < bytes.len() && after < INSTRUCTIONS_AFTER {
        let at = address + offset as u64;
        let is_changed = |start: u64, len: u64| start < changed.1 && start + len > changed.0;
        if let Some((raw_start, raw_end)) = raw
            && at == raw_start
        {
            let data: Vec<String> = bytes[offset..(raw_end - address) as usize]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect();
            lines.push(json!({"text": format!("db {}", data.join(" ")), "changed": true}));
            offset = (raw_end - address) as usize;
            continue;
        }
        let mut decoder = Decoder::with_ip(64, &bytes[offset..], at, DecoderOptions::NONE);
        let instruction = decoder.decode();
        if instruction.is_invalid() || at + instruction.len() as u64 > end {
            break;
        }
        let mut text = String::new();
        formatter.format(&instruction, &mut text);
        let len = instruction.len() as u64;
        let changed_here = is_changed(at, len);
        lines.push(json!({"text": text, "changed": changed_here}));
        offset += len as usize;
        // `jmp [rip]` is followed by the address it jumps to.
        if bytes[offset - len as usize..offset] == [0xFF, 0x25, 0, 0, 0, 0] && offset + 8 <= bytes.len() {
            lines.push(json!({"text": "dq stub", "changed": true}));
            offset += 8;
        }
        if !changed_here && at >= changed.1 {
            after += 1;
        }
    }
    lines
}

/// One region a plan writes: its listings before, during each gate, and after.
fn region(image: &MappedImage, write: &PatchWrite, names: &Names) -> Value {
    let start = write.address;
    let len = write.new.len();
    let window = len + 32;
    let offset = (start - image.base) as usize;
    let original = &image.bytes()[offset..(offset + window).min(image.bytes().len())];
    let changed = (start, start + len as u64);
    let with = |patch: &[u8]| {
        let mut bytes = original.to_vec();
        bytes[..patch.len()].copy_from_slice(patch);
        bytes
    };
    let new = write.new.as_slice();
    let gated = |gate: &[u8]| {
        if !write.is_entered_directly() {
            // Bytes that threads reach only through another write are written whole before any gate.
            return list(&with(new), start, changed, None, names);
        }
        let mut patch = new.to_vec();
        patch[..gate.len()].copy_from_slice(gate);
        let raw = (gate.len() < len).then_some((start + gate.len() as u64, start + len as u64));
        list(&with(&patch), start, changed, raw, names)
    };
    // Padding never runs, so its bytes are listed as data.
    let before_raw = (!write.is_entered_directly()).then_some(changed);
    json!({
        "label": if write.is_entered_directly() { names.function.clone() } else { "padding".to_owned() },
        "before": list(original, start, changed, before_raw, names),
        "spin_gate": gated(&[0xEB, 0xFE]),
        "exception_gate": gated(&[0xF4]),
        "after": list(&with(new), start, changed, None, names),
    })
}

pub fn listings(dll: &str, module: &str, function: &str) -> Result<Value, String> {
    let file = std::fs::read(dll).map_err(|e| format!("{dll}: {e}"))?;
    let image = MappedImage::map(&file)?;
    let rva = image
        .exports
        .iter()
        .find_map(|(name, export)| match export {
            Export::Code(rva) if name == function => Some(*rva),
            _ => None,
        })
        .ok_or(format!("{module} exports no function {function}"))?;
    let target = image.base + u64::from(rva);
    let (sidestep, _) = instance(&image, module.eq_ignore_ascii_case("ntdll.dll"))?;
    let mut shapes = Vec::new();
    for (name, shape) in SHAPES {
        let mut transaction = sidestep.transaction();
        // SAFETY: the plan is listed and dropped, never committed.
        let options =
            unsafe { transaction.install_at(&DETOUR, target, never_called as Target) }.map_err(|e| e.to_string())?;
        options.patch_shape(shape).max_jumps_followed(0);
        let plan = match transaction.prepare() {
            Ok(plan) => plan,
            Err(error) => {
                shapes.push(json!({"shape": name, "error": describe(&error, target, &image)}));
                continue;
            }
        };
        let padding = plan
            .writes()
            .iter()
            .find(|write| !write.is_entered_directly())
            .map(|write| (write.address, write.address + write.new.len() as u64));
        let names = Names {
            function: function.to_owned(),
            target,
            image: (image.base, image.base + image.bytes().len() as u64),
            padding,
        };
        let regions: Vec<Value> = plan
            .writes()
            .iter()
            .map(|write| region(&image, write, &names))
            .collect();
        shapes.push(json!({"shape": name, "regions": regions}));
    }
    Ok(json!({"module": module, "function": function, "shapes": shapes}))
}
