//! The architecture- and OS-independent core of sidestep.
//!
//! This crate holds what every architecture and OS layer shares:
//! address arithmetic, errors, the strategy traits, the detour handle, and transactions.
//! It contains no machine code and no system calls, so it can be verified on any host.
//! Its two OS-neutral built-in strategies, `NearPool` and `PlainWrite`, live here too:
//! they reach the OS only through the system-call strategy.

#![no_std]

extern crate alloc;

pub mod address;
pub mod arch;
pub mod detour;
pub mod error;
pub mod function;
pub mod memory;
pub mod near;
pub mod os;
pub mod patch;
pub mod transaction;

pub use address::{AddressRange, Displacement};
pub use detour::Detour;
pub use error::{Error, ErrorKind, InstructionBytes, Result};
pub use function::Function;
pub use memory::NearPool;
pub use patch::PlainWrite;
pub use transaction::{CommitError, Plan, Sidestep, Transaction};
