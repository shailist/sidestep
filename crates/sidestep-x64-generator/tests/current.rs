//! The checked-in tables must be what the generator writes.

use sidestep_x64_generator::{DEFINITIONS, OUTPUT_PATH, generate};
use std::path::Path;

#[test]
fn the_checked_in_tables_are_current() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(OUTPUT_PATH);
    let checked_in = std::fs::read_to_string(&path).expect("the tables exist");
    // Git may check the file out with CRLF line endings.
    let checked_in = checked_in.replace("\r\n", "\n");
    assert!(
        checked_in == generate(DEFINITIONS),
        "{} is out of date; run `cargo run -p sidestep-x64-generator`",
        path.display()
    );
}
