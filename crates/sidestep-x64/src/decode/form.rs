//! The types of the generated tables in `tables.rs`.
//!
//! A form is one encoding of an instruction, reduced to what decides its length, its flow control and its validity.
//! Fields whose value is `Any…` or `Unconstrained` match every input.
//! The tables import every variant by name, so each name says which field it belongs to.

#![allow(
    clippy::enum_variant_names,
    reason = "the variants are imported by name into the tables"
)]

/// The mandatory prefix of a form: the last of `F2` and `F3`, or else `66`,
/// or the `pp` field of a VEX, EVEX or XOP prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Prefix {
    /// A legacy form that names no mandatory prefix.
    /// `66` then sets the operand size, and `F2` and `F3` are ignored,
    /// unless another form of the same opcode names a mandatory prefix.
    Unspecified,
    /// `NP`: none of `66`, `F2` and `F3`.
    NoPrefix,
    P66,
    PF3,
    PF2,
}

/// The operand size of a legacy form, from `66` and `REX.W`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Size {
    AnySize,
    O16,
    O32,
    O64,
}

/// The `W` bit of a VEX, EVEX or XOP prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum W {
    AnyW,
    W0,
    W1,
}

/// The vector length of a VEX, EVEX or XOP form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Length {
    AnyLength,
    L128,
    L256,
    L512,
}

/// The address size, from `67`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Address {
    AnyAddress,
    A32,
    A64,
}

/// How an instruction affects the flow of execution, as iced classifies it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// Execution continues with the next instruction.
    Next,
    /// `jmp` to an address in the instruction.
    UnconditionalBranch,
    /// `jmp` through a register or memory.
    IndirectBranch,
    /// `jcc`, `loop`, `jrcxz` and similar.
    ConditionalBranch,
    /// `ret` and similar.
    Return,
    /// `call` to an address in the instruction.
    Call,
    /// `call` through a register or memory.
    IndirectCall,
    /// `int3`, `int n` and similar.
    Interrupt,
    /// An instruction that always raises an exception, such as `ud2`.
    Exception,
    /// `xbegin`.
    XbeginXabortXend,
}

/// The kind of a branch whose target the relocator needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FormBranch {
    NoBranch,
    JmpShort,
    JmpNear,
    CallNear,
    JccShort,
    JccNear,
    /// `loop`, `loope`, `loopne`, `jecxz` and `jrcxz`.
    CounterLoop,
    Xbegin,
    /// `jmp` through memory or a register, which has no relative target.
    JmpNearIndirect,
}

/// Which extensions of a register number a VEX, EVEX or XOP form allows for an operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Registers {
    /// Not a register operand, or a legacy form, where extension bits never make an encoding invalid.
    Unconstrained,
    /// A general register: r0 to r15, so EVEX's fifth register bit must be clear.
    General,
    /// A vector register: any extension.
    Vector,
    /// An opmask or tile register: no extension at all.
    Restricted,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Form {
    pub(crate) prefix: Prefix,
    pub(crate) size: Size,
    pub(crate) w: W,
    pub(crate) length: Length,
    pub(crate) address: Address,
    pub(crate) flow: Flow,
    pub(crate) branch: FormBranch,
    /// The operand in ModRM's `reg` field.
    pub(crate) reg: Registers,
    /// The operand in ModRM's `rm` field, when it is a register.
    pub(crate) rm: Registers,
    /// The operand in the `vvvv` field; `Unconstrained` if the form does not use the field.
    pub(crate) vvvv: Registers,
    /// The ModRM bits the form fixes, and their values.
    pub(crate) modrm_mask: u8,
    pub(crate) modrm_value: u8,
    /// The bytes of immediates, other than a branch displacement.
    pub(crate) immediate: u8,
    /// The bytes of a branch displacement.
    pub(crate) relative_size: u8,
    pub(crate) flags: u32,
}

pub(crate) const DEFAULT: Form = Form {
    prefix: Prefix::Unspecified,
    size: Size::AnySize,
    w: W::AnyW,
    length: Length::AnyLength,
    address: Address::AnyAddress,
    flow: Flow::Next,
    branch: FormBranch::NoBranch,
    reg: Registers::Unconstrained,
    rm: Registers::Unconstrained,
    vvvv: Registers::Unconstrained,
    modrm_mask: 0,
    modrm_value: 0,
    immediate: 0,
    relative_size: 0,
    flags: 0,
};

/// The form has a ModRM byte.
pub(crate) const MODRM: u32 = 1 << 0;
/// The form allows a `lock` prefix with a memory operand.
pub(crate) const LOCK: u32 = 1 << 1;
/// The operand size is 64 bits unless `66` makes it 16.
pub(crate) const DEFAULT_64: u32 = 1 << 2;
/// The operand size is always 64 bits. Intel and AMD processors disagree on what `66` does, so the decoder refuses it.
pub(crate) const FORCE_64: u32 = 1 << 3;
/// An immediate memory offset follows the opcode, 8 bytes long, or 4 with `67`.
pub(crate) const MOFFS: u32 = 1 << 4;
/// ModRM always names registers, whatever its `mod` field holds, as in `mov cr0, rax`.
pub(crate) const IGNORE_MOD: u32 = 1 << 5;
/// The memory operand has a vector index, so it needs a SIB byte.
pub(crate) const VSIB: u32 = 1 << 6;
/// EVEX: the form takes an opmask register in `aaa`.
pub(crate) const OPMASK: u32 = 1 << 7;
/// EVEX: the form allows zeroing masking.
pub(crate) const ZEROING: u32 = 1 << 8;
/// EVEX: the memory operand can be broadcast.
pub(crate) const BROADCAST: u32 = 1 << 9;
/// EVEX: a register form can give a rounding mode.
pub(crate) const ROUNDING: u32 = 1 << 10;
/// EVEX: a register form can suppress exceptions.
pub(crate) const SAE: u32 = 1 << 11;
/// EVEX: the opmask must not be `k0`.
pub(crate) const OPMASK_REQUIRED: u32 = 1 << 12;
/// The ModRM operand must be memory.
pub(crate) const MEMORY_ONLY: u32 = 1 << 13;
/// The ModRM operand must be a register.
pub(crate) const REGISTER_ONLY: u32 = 1 << 14;
/// EVEX: the ModRM operand is the destination, so zeroing masking needs it to be a register.
pub(crate) const ZEROING_NEEDS_REGISTER: u32 = 1 << 15;
/// The form refuses a `66` prefix, even one that `REX.W` overrides.
pub(crate) const NO_66: u32 = 1 << 16;
