//! The architecture- and OS-independent core of sidestep.
//!
//! This crate holds what every architecture and OS layer shares:
//! address arithmetic, the error type, and (later) transactions, plans and strategy traits.
//! It contains no machine code and no system calls, so it can be verified on any host.

#![no_std]

pub mod address;
pub mod error;
pub mod near;
pub mod os;

pub use address::{AddressRange, Displacement};
pub use error::{Error, ErrorKind, InstructionBytes, Result};
