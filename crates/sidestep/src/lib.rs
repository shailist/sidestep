//! sidestep: a Windows function-hooking library with explicit control over every side effect.
//!
//! This crate wires the architecture and OS layers into the core.
//! Nothing is implemented yet; see `docs/design.md`.

#![no_std]

pub use sidestep_core as core;
