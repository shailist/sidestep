//! The C interface of sidestep.
//!
//! This crate holds the `extern "C"` functions and the types the C header declares;
//! cbindgen generates `include/sidestep.h` from it.
//! It is an ordinary `no_std` library, so Rust tests can call the functions directly.
//! The static library that C and C++ programs link is `sidestep-c`,
//! which adds the global allocator and the panic handler to this crate.
//!
//! Every function reports failure through its status and never panics.
//! Pointers from C are checked for null; any other invalid pointer is the caller's error,
//! as each function's safety section says.

#![no_std]
#![allow(non_camel_case_types, reason = "the C names are the interface")]
// sidestep never panics: every failure is handled or returned as an error.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

extern crate alloc;

pub mod context;
pub mod error;
pub mod hooks;
pub mod options;
pub mod transaction;
