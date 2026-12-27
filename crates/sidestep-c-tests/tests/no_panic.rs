//! sidestep's static library must not contain Rust's panic machinery.
//!
//! sidestep never panics, so nothing should reach the panic handler;
//! if the linker keeps `rust_begin_unwind`, some code can still call it.
//! The test builds the library in release, links a C program with it, and reads the linker's map.

#![cfg(all(windows, target_env = "msvc"))]

use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn the_static_library_has_no_panic_code() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // A separate target directory, so the build does not wait for the one running this test.
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("no-panic");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let built = Command::new(cargo)
        .args([
            "build",
            "--quiet",
            "--package",
            "sidestep-c",
            "--release",
            "--target-dir",
        ])
        .arg(&target)
        .current_dir(&workspace)
        .status()
        .expect("cargo runs");
    assert!(built.success(), "the static library builds");

    let output = target.join("link");
    std::fs::create_dir_all(&output).expect("the output directory is created");
    let program = output.join("main.exe");
    let map = output.join("main.map");
    let compiler = cc::windows_registry::find_tool("x86_64-pc-windows-msvc", "cl.exe").expect("MSVC is installed");
    let linked = compiler
        .to_command()
        .args(["/nologo", "/std:c11", "/W4", "/WX", "/I"])
        .arg(workspace.join("include"))
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/link/main.c"))
        .arg(format!("/Fo{}\\", output.display()))
        .arg(format!("/Fe{}", program.display()))
        .arg("/link")
        .arg(target.join("release/sidestep_c.lib"))
        .arg("/OPT:REF")
        .arg(format!("/MAP:{}", map.display()))
        .output()
        .expect("cl runs");
    assert!(
        linked.status.success(),
        "the C program links:\n{}",
        String::from_utf8_lossy(&linked.stdout)
    );

    let map = std::fs::read_to_string(&map).expect("the linker writes a map");
    assert!(
        !map.contains("rust_begin_unwind"),
        "the static library contains code that can reach the panic handler"
    );
    let run = Command::new(&program).output().expect("the program runs");
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "ok");
}
