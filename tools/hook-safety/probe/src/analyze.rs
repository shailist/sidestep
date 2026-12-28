//! Plans a hook on every function of one DLL build under every patch shape, option set and protocol.

use crate::image::{Export, MappedImage};
use crate::symbols::Symbols;
use iced_x86::{Decoder, DecoderOptions};
use serde_json::{Value, json};
use sidestep::{
    Absolute14, AtomicWrite, Detour, Error, ErrorKind, ExceptionGate, ImageUnwindTables, IndirectSlot, NearPool, NtdllExports,
    PatchShape, Rel32, ShortJumpToPadding, Sidestep, SpinGate, SuspendAndRelocate, SystemCalls, ThreadSafety, X64,
    exception_dispatch_code, resolve_target,
};
use sidestep_core::AddressRange;
use sidestep_core::patch::PatchWrite;
use sidestep_core::os::{Protection, Region, ThreadHandle, ThreadRegisters};
use std::collections::HashMap;

pub const SHAPES: [(&str, &dyn PatchShape); 4] = [
    ("Rel32", &Rel32),
    ("ShortJumpToPadding", &ShortJumpToPadding),
    ("Absolute14", &Absolute14),
    ("IndirectSlot", &IndirectSlot),
];
pub const PROTOCOLS: [&str; 4] = ["SuspendAndRelocate", "SpinGate", "ExceptionGate", "AtomicWrite"];
/// One column per protocol and shape, at `protocol * SHAPES.len() + shape`.
const COLUMNS: usize = PROTOCOLS.len() * SHAPES.len();
/// The `max_jumps_followed` values the page offers.
pub const JUMPS: [usize; 2] = [0, 16];

type Target = unsafe extern "C" fn();
unsafe extern "C" fn never_called() {}
static DETOUR: Detour<Target> = Detour::new();

/// The live system calls, except that the code the commit runs is that of the mapped ntdll, if the image is ntdll.
/// The commit never calls into any other DLL.
pub struct ProbeSystem {
    live: NtdllExports,
    commit_code: Vec<AddressRange>,
}

impl SystemCalls for ProbeSystem {
    fn page_size(&self) -> u64 {
        self.live.page_size()
    }
    fn allocation_granularity(&self) -> u64 {
        self.live.allocation_granularity()
    }
    fn query(&self, address: u64) -> sidestep::Result<Region> {
        self.live.query(address)
    }
    fn allocate(&self, address: u64, size: u64, protection: Protection) -> sidestep::Result<()> {
        self.live.allocate(address, size, protection)
    }
    fn free(&self, address: u64) -> sidestep::Result<()> {
        self.live.free(address)
    }
    fn protect(&self, range: AddressRange, protection: Protection) -> sidestep::Result<Protection> {
        self.live.protect(range, protection)
    }
    fn flush_instruction_cache(&self, range: AddressRange) -> sidestep::Result<()> {
        self.live.flush_instruction_cache(range)
    }
    fn serialize_processors(&self) {
        self.live.serialize_processors();
    }
    fn next_thread(&self, previous: Option<ThreadHandle>) -> sidestep::Result<Option<ThreadHandle>> {
        self.live.next_thread(previous)
    }
    fn thread_id(&self, thread: ThreadHandle) -> sidestep::Result<u32> {
        self.live.thread_id(thread)
    }
    fn has_exited(&self, thread: ThreadHandle) -> sidestep::Result<bool> {
        self.live.has_exited(thread)
    }
    fn current_thread_id(&self) -> u32 {
        self.live.current_thread_id()
    }
    fn suspend(&self, thread: ThreadHandle) -> sidestep::Result<()> {
        self.live.suspend(thread)
    }
    fn resume(&self, thread: ThreadHandle) -> sidestep::Result<()> {
        self.live.resume(thread)
    }
    fn registers(&self, thread: ThreadHandle) -> sidestep::Result<ThreadRegisters> {
        self.live.registers(thread)
    }
    fn set_instruction_pointer(&self, thread: ThreadHandle, address: u64) -> sidestep::Result<()> {
        self.live.set_instruction_pointer(thread, address)
    }
    fn close(&self, thread: ThreadHandle) {
        self.live.close(thread)
    }
    fn now(&self) -> u64 {
        self.live.now()
    }
    fn yield_now(&self) {
        self.live.yield_now()
    }
    fn runs_code_in(&self, range: AddressRange) -> bool {
        self.commit_code.iter().any(|code| code.overlaps(&range))
    }
}

/// Creates an instance that plans against `image`, and the dispatch code `ExceptionGate` checks against.
pub fn instance(image: &MappedImage, is_ntdll: bool) -> Result<(Sidestep, Vec<AddressRange>), String> {
    let live = NtdllExports::resolve().map_err(|e| format!("NtdllExports: {e}"))?;
    let commit_code = if is_ntdll {
        // SAFETY: the image is a whole ntdll, mapped as the loader maps it.
        unsafe { NtdllExports::code_in_image(image.base) }.map_err(|e| format!("code_in_image: {e}"))?
    } else {
        Vec::new()
    };
    let system = ProbeSystem { live, commit_code };
    let sidestep = Sidestep::new(&X64, &ImageUnwindTables, system, NearPool::new()).map_err(|e| e.to_string())?;
    // The dispatch code lies in ntdll, so it overlaps no other DLL.
    let dispatch = if is_ntdll {
        exception_dispatch_code(&sidestep.check_context(), image.base)
            .map_err(|e| format!("exception_dispatch_code: {e}"))?
    } else {
        Vec::new()
    };
    Ok((sidestep, dispatch))
}

/// A table of distinct values, each with its index.
struct Table<T: std::hash::Hash + Eq + Clone> {
    list: Vec<T>,
    index: HashMap<T, usize>,
}

impl<T: std::hash::Hash + Eq + Clone> Table<T> {
    fn new() -> Self {
        Table {
            list: Vec::new(),
            index: HashMap::new(),
        }
    }
    fn id(&mut self, value: T) -> usize {
        if let Some(&id) = self.index.get(&value) {
            return id;
        }
        self.list.push(value.clone());
        self.index.insert(value, self.list.len() - 1);
        self.list.len() - 1
    }
}

/// The outcome of one plan, as the page shows it:
/// `ok`, `error;Kind;description;strategy;offset;mnemonic`, or `lands;dll!name`.
///
/// The offset is from `anchor`, the address the hook's patch overwrites.
/// It is left out when the error's address lies outside the image, such as in memory the plan allocated.
pub fn describe(error: &Error, anchor: u64, image: &MappedImage) -> String {
    let kind = error.kind();
    let offset = match error.address() {
        Some(address) if image.contains(address) => {
            let difference = address as i64 - anchor as i64;
            if difference < 0 {
                format!("-0x{:X}", -difference)
            } else {
                format!("+0x{difference:X}")
            }
        }
        _ => String::new(),
    };
    // The mnemonic says what the instruction is; its bytes would make nearly every outcome distinct.
    let instruction = error
        .instruction()
        .map(|bytes| {
            let instruction = Decoder::with_ip(64, bytes.as_slice(), 0, DecoderOptions::NONE).decode();
            format!("{:?}", instruction.mnemonic()).to_lowercase()
        })
        .unwrap_or_default();
    format!(
        "error;{kind:?};{};{};{offset};{instruction}",
        kind.description(),
        error.strategy().unwrap_or("")
    )
}

/// Padding that a plan writes a jump into and that holds a PDB symbol.
struct PaddingSymbol {
    function: String,
    padding: (u32, u32),
    symbol: String,
}

struct Probe<'a> {
    image: &'a MappedImage,
    sidestep: &'a Sidestep,
    dispatch: &'a [AddressRange],
    symbols: Option<&'a Symbols>,
    strings: Table<String>,
    vectors: Table<[usize; COLUMNS]>,
    padding_symbols: Vec<PaddingSymbol>,
}

impl Probe<'_> {
    /// Plans one hook and checks it under each protocol.
    /// Returns the outcome under each protocol, and whether planning failed only because of a call inside the patch.
    fn plan(
        &mut self,
        function: &str,
        target: u64,
        anchor: u64,
        shape: usize,
        jumps: usize,
        inner: bool,
    ) -> ([usize; PROTOCOLS.len()], bool) {
        let mut transaction = self.sidestep.transaction();
        // SAFETY: the plan is checked and dropped, never committed, so nothing is patched.
        let options = match unsafe { transaction.install_at(&DETOUR, target, never_called as Target) } {
            Ok(options) => options,
            Err(error) => {
                let id = self.strings.id(describe(&error, anchor, self.image));
                return ([id; PROTOCOLS.len()], false);
            }
        };
        options.patch_shape(SHAPES[shape].1).max_jumps_followed(jumps);
        if inner {
            options.allow_inner_calls();
        }
        let plan = match transaction.prepare() {
            Ok(plan) => plan,
            Err(error) => {
                let id = self.strings.id(describe(&error, anchor, self.image));
                return ([id; PROTOCOLS.len()], error.kind() == ErrorKind::InnerCall);
            }
        };
        let writes = plan.writes();
        if let Some(symbols) = self.symbols {
            for write in writes.iter().filter(|write| !write.is_entered_directly()) {
                let start = (write.address - self.image.base) as u32;
                let end = start + write.new.len() as u32;
                if let Some((_, symbol)) = symbols.first_within(start, end) {
                    self.padding_symbols.push(PaddingSymbol {
                        function: function.to_owned(),
                        padding: (start, end - start),
                        symbol: symbol.clone(),
                    });
                }
            }
        }
        let context = self.sidestep.check_context();
        let checks = [
            SuspendAndRelocate::all_threads().check(&context, writes),
            SpinGate::new().check(&context, writes),
            ExceptionGate::new().check_with(writes, self.dispatch),
            AtomicWrite::new().check(&context, writes),
        ];
        let outcomes = checks.map(|check| match check {
            Ok(()) => self.strings.id("ok".to_owned()),
            Err(error) => {
                let mut outcome = describe(&error, anchor, self.image);
                // SpinGate and AtomicWrite refuse with `Unsupported` for several reasons; these facts tell the reader which.
                if error.kind() == ErrorKind::Unsupported
                    && let Some(write) = writes.iter().find(|write| Some(write.address) == error.address())
                {
                    outcome.push(';');
                    outcome.push_str(&unsupported_note(error.strategy(), write));
                }
                self.strings.id(outcome)
            }
        });
        (outcomes, false)
    }

    /// The outcomes of every shape and protocol for each `allow_inner_calls` setting, for one `max_jumps_followed`.
    fn columns(&mut self, function: &str, target: u64, anchor: u64, jumps: usize) -> [[usize; COLUMNS]; 2] {
        let mut columns = [[0usize; COLUMNS]; 2];
        for shape in 0..SHAPES.len() {
            let (refused, inner_call) = self.plan(function, target, anchor, shape, jumps, false);
            let allowed = if inner_call {
                self.plan(function, target, anchor, shape, jumps, true).0
            } else {
                refused
            };
            for protocol in 0..PROTOCOLS.len() {
                columns[0][protocol * SHAPES.len() + shape] = refused[protocol];
                columns[1][protocol * SHAPES.len() + shape] = allowed[protocol];
            }
        }
        columns
    }

    /// The vector of each option set, in the order (jumps 0, no inner calls), (jumps 0, inner calls),
    /// (jumps 16, no inner calls), (jumps 16, inner calls).
    fn function(&mut self, name: &str, rva: u32) -> [usize; 4] {
        let target = self.image.base + u64::from(rva);
        let mut combos = [0usize; 4];
        let mut previous: Option<(u64, [[usize; COLUMNS]; 2])> = None;
        for (index, &jumps) in JUMPS.iter().enumerate() {
            let resolved = resolve_target(&X64, self.sidestep.system(), target, jumps);
            let columns = match &resolved {
                Err(error) => [[self.strings.id(describe(error, target, self.image)); COLUMNS]; 2],
                Ok(landed) => match self.image.import_at(*landed) {
                    Some(import) => [[self.strings.id(format!("lands;{import}")); COLUMNS]; 2],
                    None => match previous {
                        Some((address, columns)) if address == *landed => columns,
                        _ => self.columns(name, target, *landed, jumps),
                    },
                },
            };
            if let Ok(landed) = resolved {
                previous = Some((landed, columns));
            }
            combos[index * 2] = self.vectors.id(columns[0]);
            combos[index * 2 + 1] = self.vectors.id(columns[1]);
        }
        combos
    }
}

/// Probes every exported function of the DLL at `dll`, and the functions `pdb_functions` names for it.
pub fn analyze(dll: &str, module: &str, pdb: Option<&str>, pdb_functions: &[String]) -> Result<Value, String> {
    let started = std::time::Instant::now();
    let file = std::fs::read(dll).map_err(|e| format!("{dll}: {e}"))?;
    let image = MappedImage::map(&file)?;
    let symbols = pdb.map(Symbols::load).transpose()?;
    let is_ntdll = module.eq_ignore_ascii_case("ntdll.dll");
    let (sidestep, dispatch) = instance(&image, is_ntdll)?;
    let mut probe = Probe {
        image: &image,
        sidestep: &sidestep,
        dispatch: &dispatch,
        symbols: symbols.as_ref(),
        strings: Table::new(),
        vectors: Table::new(),
        padding_symbols: Vec::new(),
    };

    let mut functions = Vec::new();
    for (name, export) in &image.exports {
        functions.push(match export {
            Export::Code(rva) => {
                json!({"name": name, "kind": "export", "rva": rva, "combos": probe.function(name, *rva)})
            }
            Export::Data => json!({"name": name, "kind": "data"}),
            Export::Forward(target) => json!({"name": name, "kind": "forward", "forward": target}),
        });
    }
    for name in pdb_functions {
        let rva = symbols.as_ref().and_then(|symbols| symbols.method(name));
        functions.push(match rva {
            Some(rva) => json!({"name": name, "kind": "pdb", "rva": rva, "combos": probe.function(name, rva)}),
            None => json!({"name": name, "kind": "missing"}),
        });
    }

    let padding_symbols: Vec<Value> = probe
        .padding_symbols
        .iter()
        .map(|hit| {
            json!({
                "function": hit.function,
                "padding_rva": hit.padding.0,
                "padding_len": hit.padding.1,
                "symbol": hit.symbol,
            })
        })
        .collect();
    Ok(json!({
        "module": module,
        "pdb": symbols.is_some(),
        "dispatch_ranges": dispatch.len(),
        "strings": probe.strings.list,
        "vectors": probe.vectors.list,
        "functions": functions,
        "padding_symbols": padding_symbols,
        "seconds": started.elapsed().as_secs_f64(),
    }))
}

/// Why SpinGate or AtomicWrite found `write` unsupported.
/// AtomicWrite's note leaves out where the patch lies in its cache line unless that is the reason,
/// so that its many refusals share a few reasons.
fn unsupported_note(strategy: Option<&str>, write: &PatchWrite) -> String {
    let bytes = |len: usize| if len == 1 { "1 byte".to_owned() } else { format!("{len} bytes") };
    let first = write.first_instruction_len;
    let line_offset = write.address % 64;
    if strategy != Some("AtomicWrite") {
        return format!("first instruction {}, at byte {line_offset} of its 64-byte cache line", bytes(first));
    }
    let after_first = write.expected.as_slice().get(first..).unwrap_or_default();
    if after_first.iter().any(|&byte| byte != 0xCC) {
        format!("the patch overwrites more than the first instruction, which is {}", bytes(first))
    } else if write.new.len() > 8 {
        format!("the patch is {}, more than one store writes", bytes(write.new.len()))
    } else {
        "the patch crosses a 64-byte cache line".to_owned()
    }
}
