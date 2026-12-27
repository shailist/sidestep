//! Writes the generated tables into sidestep-x64.

use std::path::Path;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = root.join(sidestep_x64_generator::OUTPUT_PATH);
    let source = sidestep_x64_generator::generate(sidestep_x64_generator::DEFINITIONS);
    if let Err(error) = std::fs::write(&output, source) {
        eprintln!("cannot write {}: {error}", output.display());
        std::process::exit(1);
    }
    println!("wrote {}", output.display());
}
