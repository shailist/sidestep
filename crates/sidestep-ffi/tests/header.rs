//! Checks that `include/sidestep.h` matches what cbindgen generates from this crate.
//!
//! To regenerate it, run `cargo test -p sidestep-ffi --test header` with `SIDESTEP_UPDATE_HEADER=1`.

use std::path::Path;

#[test]
fn the_checked_in_header_is_current() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let config = cbindgen::Config::from_file(crate_dir.join("cbindgen.toml")).unwrap();
    let bindings = cbindgen::generate_with_config(crate_dir, config).unwrap();
    let mut generated = Vec::new();
    bindings.write(&mut generated);
    let generated = String::from_utf8(generated).unwrap();

    let path = crate_dir.join("../../include/sidestep.h");
    if std::env::var_os("SIDESTEP_UPDATE_HEADER").is_some() {
        std::fs::write(&path, &generated).unwrap();
        return;
    }
    // Git may check the header out with CRLF line endings.
    let checked_in = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
    assert!(
        checked_in == generated,
        "include/sidestep.h is out of date: run `cargo test -p sidestep-ffi --test header` with SIDESTEP_UPDATE_HEADER=1"
    );
}
