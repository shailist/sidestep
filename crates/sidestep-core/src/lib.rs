//! The architecture- and OS-independent core of sidestep.
//!
//! This crate holds what every architecture and OS layer shares:
//! address arithmetic, errors, the strategy traits, the hook handles, and transactions.
//! It contains no machine code and no system calls, so it can be verified on any host.
//! Its two OS-neutral built-in strategies, `NearPool` and `PlainWrite`, live here too:
//! they reach the OS only through the system-call strategy.

#![no_std]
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

pub mod address;
pub mod arch;
pub mod branches;
pub mod context;
pub mod detour;
pub mod error;
pub mod fallible;
pub mod function;
pub mod memory;
pub mod near;
pub mod once;
pub mod os;
pub mod patch;
pub mod sort;
pub mod transaction;

pub use address::{AddressRange, Displacement};
pub use context::{ContextFunction, ContextHook};
pub use detour::Detour;
pub use error::{Error, ErrorKind, InstructionBytes, Result};
pub use function::Function;
pub use memory::NearPool;
pub use patch::{CheckContext, PlainWrite};
pub use transaction::{
    CommitError, ContextHookOptions, Hook, InstallOptions, Plan, Sidestep, Transaction, resolve_target,
};
