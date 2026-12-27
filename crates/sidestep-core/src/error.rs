//! The error type shared by every sidestep crate.
//!
//! An [`Error`] never allocates, so it can be created inside a commit window,
//! where allocating could deadlock on a heap lock held by a suspended thread.

use core::fmt;

/// What went wrong, without the details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The bytes at an address do not decode as a valid instruction.
    InvalidInstruction,
    /// An instruction cannot be rewritten to run from another address.
    Unrelocatable,
    /// The code ends (for example with `ret` or `jmp`) before the patch would end, so the patch would overwrite whatever follows it.
    TargetTooShort,
    /// An address that must be reached with a relative displacement is too far away.
    OutOfRange,
    /// No memory is available where the plan needs it.
    NoMemory,
    /// The bytes at a target changed between planning and committing.
    TargetChanged,
    /// Changing the protection of memory failed.
    MemoryProtection,
    /// A thread could not be suspended, resumed, read or changed.
    ThreadOperation,
    /// A bounded wait ran out of time.
    Timeout,
    /// The request is valid, but this strategy, architecture or OS does not support it.
    Unsupported,
    /// An argument is invalid, for example a null address.
    InvalidArgument,
    /// The hook is not in the state the operation needs, for example installing a detour that is already installed.
    HookState,
    /// A commit failed after writing some patches, and restoring the bytes it had written also failed.
    PartiallyApplied,
    /// A call inside the bytes the patch overwrites, other than the last instruction, would return into the middle of the patch.
    InnerCall,
    /// A patch shape that jumps through padding found no padding it could use near the target.
    NoPadding,
    /// A branch in the target's function lands inside the bytes the patch overwrites.
    BranchIntoPatch,
    /// The branches of the target's function could not all be followed, so a branch might land inside the patch.
    UncheckedBranches,
    /// The system runs the target while it dispatches an exception, so an exception gate there would fault again.
    ExceptionDispatch,
    /// The commit itself runs the target while the protocol has it gated.
    UsedByCommit,
}

impl ErrorKind {
    /// A short English description of the kind.
    pub const fn description(self) -> &'static str {
        match self {
            ErrorKind::InvalidInstruction => "invalid instruction",
            ErrorKind::Unrelocatable => "instruction cannot be relocated",
            ErrorKind::TargetTooShort => "code ends before the patch would",
            ErrorKind::OutOfRange => "address out of range",
            ErrorKind::NoMemory => "no memory available where needed",
            ErrorKind::TargetChanged => "target bytes changed since planning",
            ErrorKind::MemoryProtection => "changing memory protection failed",
            ErrorKind::ThreadOperation => "thread operation failed",
            ErrorKind::Timeout => "timed out",
            ErrorKind::Unsupported => "unsupported",
            ErrorKind::InvalidArgument => "invalid argument",
            ErrorKind::HookState => "hook is in the wrong state for this operation",
            ErrorKind::PartiallyApplied => "commit failed and could not restore what it wrote",
            ErrorKind::InnerCall => "a call inside the overwritten bytes would return into the patch",
            ErrorKind::NoPadding => "no usable padding near the target",
            ErrorKind::BranchIntoPatch => "a branch in the function lands inside the overwritten bytes",
            ErrorKind::UncheckedBranches => "the function's branches could not all be followed",
            ErrorKind::ExceptionDispatch => "the system runs the target while dispatching exceptions",
            ErrorKind::UsedByCommit => "the commit runs the target while it is gated",
        }
    }
}

/// The bytes of one instruction, stored inline.
///
/// 15 bytes is the longest x86 instruction, and no architecture sidestep targets has longer ones.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InstructionBytes {
    bytes: [u8; InstructionBytes::CAPACITY],
    len: u8,
}

impl InstructionBytes {
    /// The most bytes an `InstructionBytes` holds.
    pub const CAPACITY: usize = 15;

    /// Stores the first [`Self::CAPACITY`] bytes of `bytes`.
    pub fn new(bytes: &[u8]) -> Self {
        let mut stored = [0u8; Self::CAPACITY];
        let mut len = 0u8;
        for (slot, &byte) in stored.iter_mut().zip(bytes) {
            *slot = byte;
            len = len.wrapping_add(1);
        }
        InstructionBytes { bytes: stored, len }
    }

    /// The stored bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len as usize).unwrap_or_default()
    }
}

impl fmt::Debug for InstructionBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.as_slice().iter().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

/// A failure, with every detail sidestep knows about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    address: Option<u64>,
    instruction: Option<InstructionBytes>,
    strategy: Option<&'static str>,
    os_status: Option<i32>,
}

impl Error {
    /// An error of the given kind, with no details yet.
    pub const fn new(kind: ErrorKind) -> Self {
        Error {
            kind,
            address: None,
            instruction: None,
            strategy: None,
            os_status: None,
        }
    }

    /// Records the address the error is about.
    pub const fn at(mut self, address: u64) -> Self {
        self.address = Some(address);
        self
    }

    /// Records the instruction the error is about.
    pub fn with_instruction(mut self, bytes: &[u8]) -> Self {
        self.instruction = Some(InstructionBytes::new(bytes));
        self
    }

    /// Records the name of the strategy that failed.
    pub const fn in_strategy(mut self, name: &'static str) -> Self {
        self.strategy = Some(name);
        self
    }

    /// Records the status code the OS returned, such as an `NTSTATUS`.
    pub const fn with_os_status(mut self, status: i32) -> Self {
        self.os_status = Some(status);
        self
    }

    /// What went wrong.
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The address the error is about, if known.
    pub const fn address(&self) -> Option<u64> {
        self.address
    }

    /// The instruction the error is about, if known.
    pub const fn instruction(&self) -> Option<&InstructionBytes> {
        self.instruction.as_ref()
    }

    /// The name of the strategy that failed, if a strategy failed.
    pub const fn strategy(&self) -> Option<&'static str> {
        self.strategy
    }

    /// The status code the OS returned, if an OS call failed.
    pub const fn os_status(&self) -> Option<i32> {
        self.os_status
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Error::new(kind)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.description())?;
        if let Some(address) = self.address {
            write!(f, " at {address:#X}")?;
        }
        if let Some(instruction) = &self.instruction {
            write!(f, " (instruction {instruction:?})")?;
        }
        if let Some(strategy) = self.strategy {
            write!(f, " in strategy {strategy}")?;
        }
        if let Some(status) = self.os_status {
            write!(f, ", OS status {status:#010X}")?;
        }
        Ok(())
    }
}

impl core::error::Error for Error {}

/// The result type of every fallible sidestep operation.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_includes_every_detail() {
        let error = Error::new(ErrorKind::Unrelocatable)
            .at(0x7FF6_0000_1000)
            .with_instruction(&[0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00])
            .in_strategy("Rel32");
        assert_eq!(
            error.to_string(),
            "instruction cannot be relocated at 0x7FF600001000 (instruction 48 8B 05 10 00 00 00) in strategy Rel32"
        );
    }

    #[test]
    fn instruction_bytes_are_truncated_to_capacity() {
        let bytes = InstructionBytes::new(&[0x90; 20]);
        assert_eq!(bytes.as_slice().len(), InstructionBytes::CAPACITY);
    }
}
