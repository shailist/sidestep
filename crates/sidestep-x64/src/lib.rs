//! x64 support for sidestep: decoding the code at a target and relocating it into a trampoline.
//!
//! Decoding uses iced-x86.
//! Relocation planning is sidestep's own: it chooses an encoding for every instruction
//! and keeps an exact map from original to relocated instruction offsets.

#![no_std]

extern crate alloc;

pub mod decode;
pub mod relocate;

pub use decode::decode_covering;
pub use relocate::{Relocated, relocate};
