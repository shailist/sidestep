//! Compiles the C and C++ test files into static libraries that the tests link.

fn main() {
    println!("cargo::rerun-if-changed=tests/c");
    println!("cargo::rerun-if-changed=tests/cpp");
    println!("cargo::rerun-if-changed=../../include");
    cc::Build::new()
        .file("tests/c/api.c")
        .include("../../include")
        .std("c11")
        .warnings(true)
        .warnings_into_errors(true)
        .compile("sidestep_c_tests");
    cc::Build::new()
        .cpp(true)
        .file("tests/cpp/wrapper.cpp")
        .include("../../include")
        .std("c++17")
        .warnings(true)
        .warnings_into_errors(true)
        .compile("sidestep_cpp_tests");
    // MSVC's standard library reads _HAS_EXCEPTIONS; /EHs-c- turns off exception handling in the compiler.
    cc::Build::new()
        .cpp(true)
        .cpp_set_stdlib(None)
        .file("tests/cpp/without_exceptions.cpp")
        .include("../../include")
        .std("c++17")
        .define("_HAS_EXCEPTIONS", "0")
        .flag("/EHs-c-")
        .warnings(true)
        .warnings_into_errors(true)
        .compile("sidestep_cpp_without_exceptions");
}
