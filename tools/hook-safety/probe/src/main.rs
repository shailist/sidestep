//! Plans sidestep hooks on the functions of one DLL build, for the hook-safety page.
//!
//! Each DLL build is mapped into this process the way the loader maps it, at an address the system picks,
//! and is never run.
//! The probe then runs the library's own planning and protocol checks on it, so the page copies none of their rules.
//! `regenerate.py` runs one probe process per build.
//!
//! ```text
//! probe analyze DLL MODULE [--pdb PDB] [--pdb-functions FILE]
//! probe listings DLL MODULE FUNCTION
//! probe apiset
//! ```
//! Each command writes JSON to standard output.

mod analyze;
mod image;
mod listing;
mod symbols;

use std::process::ExitCode;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result = match arguments.first().map(String::as_str) {
        Some("analyze") => run_analyze(&arguments[1..]),
        Some("listings") => match &arguments[1..] {
            [dll, module, function] => listing::listings(dll, module, function),
            _ => Err("usage: probe listings DLL MODULE FUNCTION".to_owned()),
        },
        Some("apiset") => api_set_map(),
        _ => Err("usage: probe analyze|listings|apiset ...".to_owned()),
    };
    match result {
        Ok(value) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("probe: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_analyze(arguments: &[String]) -> Result<serde_json::Value, String> {
    let usage = || "usage: probe analyze DLL MODULE [--pdb PDB] [--pdb-functions FILE]".to_owned();
    let [dll, module, options @ ..] = arguments else {
        return Err(usage());
    };
    let (mut pdb, mut functions_file) = (None, None);
    let mut options = options.iter();
    while let Some(option) = options.next() {
        match option.as_str() {
            "--pdb" => pdb = Some(options.next().ok_or_else(usage)?.as_str()),
            "--pdb-functions" => functions_file = Some(options.next().ok_or_else(usage)?.as_str()),
            _ => return Err(usage()),
        }
    }
    let functions = match functions_file {
        Some(path) => pdb_functions(path, module)?,
        None => Vec::new(),
    };
    analyze::analyze(dll, module, pdb, &functions)
}

/// The functions `path` lists for `module`: one `module!Class::Method` per line; `#` starts a comment.
fn pdb_functions(path: &str, module: &str) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(text
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .filter_map(|line| line.split_once('!'))
        .filter(|(dll, _)| dll.eq_ignore_ascii_case(module))
        .map(|(_, function)| function.to_owned())
        .collect())
}

/// The API set map of this system: for each contract name, such as `api-ms-win-core-file-l1-1`,
/// the DLL that implements it by default, and the DLLs that implement it for particular importers.
/// Names are cut to the length the loader compares, which drops the last version number.
fn api_set_map() -> Result<serde_json::Value, String> {
    let peb: u64;
    // SAFETY: on x64 Windows, gs:[0x60] holds the address of the process environment block.
    unsafe { core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb) };
    // SAFETY: the PEB is mapped for the life of the process; offset 0x68 holds ApiSetMap.
    let map = unsafe { *((peb + 0x68) as *const u64) };
    let read = |offset: u64| -> u32 {
        // SAFETY: the API set map is mapped read-only for the life of the process,
        // and every offset read lies inside it.
        unsafe { *((map + offset) as *const u32) }
    };
    let string = |offset: u32, len: u32| -> String {
        // SAFETY: as above; names are UTF-16, `len` bytes long.
        let units = unsafe { core::slice::from_raw_parts((map + u64::from(offset)) as *const u16, len as usize / 2) };
        String::from_utf16_lossy(units).to_lowercase()
    };
    if read(0) != 6 {
        return Err(format!("API set schema version {} is not 6", read(0)));
    }
    let (count, entries) = (read(12), read(16));
    let mut contracts = serde_json::Map::new();
    for index in 0..count {
        let entry = u64::from(entries) + u64::from(index) * 24;
        let (name, hashed_len) = (read(entry + 4), read(entry + 12));
        let (values, value_count) = (read(entry + 16), read(entry + 20));
        if value_count == 0 {
            continue;
        }
        // Each value names a host; the one with no importer name is the default,
        // and the others apply only when the DLL they name imports the contract.
        let mut hosts = serde_json::Map::new();
        for value_index in 0..value_count {
            let value = u64::from(values) + u64::from(value_index) * 20;
            let importer = string(read(value + 4), read(value + 8));
            let host = string(read(value + 12), read(value + 16));
            let importer = if importer.is_empty() {
                "default".to_owned()
            } else {
                importer
            };
            hosts.insert(importer, serde_json::Value::String(host));
        }
        contracts.insert(string(name, hashed_len), serde_json::Value::Object(hosts));
    }
    Ok(serde_json::Value::Object(contracts))
}
