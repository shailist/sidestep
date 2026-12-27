//! Tests of sidestep's C interface, written in C and C++.
//!
//! The build script compiles the C and C++ files under `tests/`;
//! the Rust tests there provide the functions to hook and call the C and C++ test functions.

#![no_std]

// The C and C++ test files call the C interface, whose functions are in this crate.
use sidestep_ffi as _;
