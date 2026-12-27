//! The thread-safety protocols that need the OS:
//! suspend-and-relocate, the spin gate, the exception gate and the atomic write.

pub mod atomic;
pub mod exception;
pub mod gate;
pub mod suspend;
pub mod threads;
