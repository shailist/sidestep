//! The built-in x64 patch shapes.

use crate::decode::decode;
use sidestep_core::arch::{ExtraArea, HookCode, PatchBytes, PatchShape, ShapePlan, ShapeRequest};
use sidestep_core::os::read_memory;
use sidestep_core::{AddressRange, Displacement, Error, ErrorKind, Result};

/// Every address: the window of a patch that can lead anywhere.
const ANYWHERE: AddressRange = AddressRange {
    start: 0,
    end: u64::MAX,
};

fn no_address_taken(request: &ShapeRequest<'_>, shape: &dyn PatchShape) -> Result<()> {
    match request.address {
        Some(address) => Err(Error::new(ErrorKind::InvalidArgument)
            .at(address)
            .in_strategy(shape.name())),
        None => Ok(()),
    }
}

fn out_of_range(address: u64, shape: &dyn PatchShape) -> Error {
    Error::new(ErrorKind::OutOfRange).at(address).in_strategy(shape.name())
}

/// The 32-bit displacement from the end of an instruction of `len` bytes at `address` to `destination`.
fn rel32(address: u64, len: usize, destination: u64, shape: &dyn PatchShape) -> Result<[u8; 4]> {
    address
        .checked_add(len as u64)
        .and_then(|end| Displacement::Rel32.between(end, destination))
        .map(|displacement| (displacement as i32).to_le_bytes())
        .ok_or_else(|| out_of_range(address, shape))
}

/// The default patch shape: `jmp rel32` (`E9`), 5 bytes, to a stub within ±2 GB of the target.
#[derive(Clone, Copy, Debug, Default)]
pub struct Rel32;

impl Rel32 {
    const LEN: usize = 5;
}

impl PatchShape for Rel32 {
    fn name(&self) -> &'static str {
        "Rel32"
    }

    fn plan(&self, request: &ShapeRequest<'_>) -> Result<ShapePlan> {
        no_address_taken(request, self)?;
        Ok(ShapePlan {
            patch_len: Self::LEN,
            memory_window: Displacement::Rel32.window(request.target.wrapping_add(Self::LEN as u64)),
            extra: None,
        })
    }

    fn encode(
        &self,
        target: u64,
        _: &ShapePlan,
        hook: HookCode,
        patch: &mut PatchBytes,
        _: &mut PatchBytes,
    ) -> Result<()> {
        let displacement = rel32(target, Self::LEN, hook.stub, self)?;
        patch.extend(&[0xE9])?;
        patch.extend(&displacement)
    }
}

/// `jmp [rip+0]` followed by the stub's address, 14 bytes, to a stub anywhere.
///
/// It needs no memory near the target, but overwrites the most bytes.
/// sidestep still allocates the hook's memory near the target when it can,
/// because the trampoline's RIP-relative instructions must reach what they reference.
#[derive(Clone, Copy, Debug, Default)]
pub struct Absolute14;

impl Absolute14 {
    const LEN: usize = 14;
}

impl PatchShape for Absolute14 {
    fn name(&self) -> &'static str {
        "Absolute14"
    }

    fn plan(&self, request: &ShapeRequest<'_>) -> Result<ShapePlan> {
        no_address_taken(request, self)?;
        Ok(ShapePlan {
            patch_len: Self::LEN,
            memory_window: ANYWHERE,
            extra: None,
        })
    }

    fn encode(&self, _: u64, _: &ShapePlan, hook: HookCode, patch: &mut PatchBytes, _: &mut PatchBytes) -> Result<()> {
        patch.extend(&[0xFF, 0x25, 0, 0, 0, 0])?;
        patch.extend(&hook.stub.to_le_bytes())
    }
}

/// `jmp [rip+rel32]` (`FF 25`), 6 bytes, through an 8-byte pointer slot within ±2 GB of the target.
///
/// With an address from `patch_shape_address`, the slot is there:
/// the commit stores the stub's address in it, the stub may be anywhere, and removal restores the slot's bytes.
/// Without one, the slot is the hook's own switch, so calls skip the stub,
/// and the hook's memory must lie within ±2 GB of the target.
#[derive(Clone, Copy, Debug, Default)]
pub struct IndirectSlot;

impl IndirectSlot {
    const LEN: usize = 6;
    const SLOT_LEN: usize = 8;
}

impl PatchShape for IndirectSlot {
    fn name(&self) -> &'static str {
        "IndirectSlot"
    }

    fn plan(&self, request: &ShapeRequest<'_>) -> Result<ShapePlan> {
        let end = request
            .target
            .checked_add(Self::LEN as u64)
            .ok_or_else(|| out_of_range(request.target, self))?;
        Ok(match request.address {
            Some(slot) => {
                // The slot's whole 8 bytes must be addressable, and its start reachable from the jump.
                if slot.checked_add(Self::SLOT_LEN as u64).is_none() || !Displacement::Rel32.reaches(end, slot) {
                    return Err(out_of_range(slot, self));
                }
                ShapePlan {
                    patch_len: Self::LEN,
                    memory_window: ANYWHERE,
                    extra: Some(ExtraArea {
                        address: slot,
                        len: Self::SLOT_LEN,
                    }),
                }
            }
            None => ShapePlan {
                patch_len: Self::LEN,
                memory_window: Displacement::Rel32.window(end),
                extra: None,
            },
        })
    }

    fn encode(
        &self,
        target: u64,
        plan: &ShapePlan,
        hook: HookCode,
        patch: &mut PatchBytes,
        extra: &mut PatchBytes,
    ) -> Result<()> {
        let slot = match plan.extra {
            Some(area) => {
                extra.extend(&hook.stub.to_le_bytes())?;
                area.address
            }
            None => hook.switch,
        };
        let displacement = rel32(target, Self::LEN, slot, self)?;
        patch.extend(&[0xFF, 0x25])?;
        patch.extend(&displacement)
    }
}

/// `jmp rel8` (`EB`), 2 bytes, to a 5-byte `jmp rel32` in padding near the target, which goes on to the stub.
///
/// It suits targets whose first instruction is short.
/// The padding is the address from `patch_shape_address` if there is one.
/// Otherwise the shape looks for it in the gap between the target and the end of the nearest function before it,
/// as the instance's function table reports that end.
/// The gap qualifies only if it decodes, from that end, as whole `int3` and `nop` instructions
/// and holds at least 5 bytes; the shape then uses its last 5 bytes.
/// Decoding from a function's end means that every byte in the gap belongs to a padding instruction
/// and none to the displacement of an instruction before it.
/// A target in the middle of a function the table describes has no such gap.
///
/// The commit writes the padding jump before the short jump can lead there, and removal restores the padding.
#[derive(Clone, Copy, Debug, Default)]
pub struct ShortJumpToPadding;

impl ShortJumpToPadding {
    const LEN: usize = 2;
    const PADDING_LEN: usize = 5;
    /// The longest gap the search reads; a longer one is not padding between two functions.
    const MAX_GAP: u64 = 4096;

    fn find_padding(&self, request: &ShapeRequest<'_>) -> Result<u64> {
        let target = request.target;
        let no_padding = || Error::new(ErrorKind::NoPadding).at(target).in_strategy(self.name());
        let around = request.functions.around(request.system, target)?;
        if around.containing.is_some_and(|function| function.start != target) {
            return Err(no_padding());
        }
        let start = around.previous_end.ok_or_else(no_padding)?;
        let gap = target.checked_sub(start).ok_or_else(no_padding)?;
        if gap < Self::PADDING_LEN as u64 || gap > Self::MAX_GAP {
            return Err(no_padding());
        }
        let code = read_memory(request.system, start, gap as usize)?;
        if code.len() as u64 != gap || !is_padding(&code, start) {
            return Err(no_padding());
        }
        Ok(target.wrapping_sub(Self::PADDING_LEN as u64))
    }
}

impl PatchShape for ShortJumpToPadding {
    fn name(&self) -> &'static str {
        "ShortJumpToPadding"
    }

    fn plan(&self, request: &ShapeRequest<'_>) -> Result<ShapePlan> {
        let padding = match request.address {
            Some(address) => address,
            None => self.find_padding(request)?,
        };
        let reaches = request
            .target
            .checked_add(Self::LEN as u64)
            .is_some_and(|end| Displacement::Rel8.reaches(end, padding));
        let padding_end = padding.checked_add(Self::PADDING_LEN as u64);
        let (true, Some(padding_end)) = (reaches, padding_end) else {
            return Err(out_of_range(padding, self));
        };
        Ok(ShapePlan {
            patch_len: Self::LEN,
            memory_window: Displacement::Rel32.window(padding_end),
            extra: Some(ExtraArea {
                address: padding,
                len: Self::PADDING_LEN,
            }),
        })
    }

    fn encode(
        &self,
        target: u64,
        plan: &ShapePlan,
        hook: HookCode,
        patch: &mut PatchBytes,
        extra: &mut PatchBytes,
    ) -> Result<()> {
        let padding = plan
            .extra
            .ok_or(Error::new(ErrorKind::InvalidArgument).in_strategy(self.name()))?;
        let short = target
            .checked_add(Self::LEN as u64)
            .and_then(|end| Displacement::Rel8.between(end, padding.address))
            .ok_or_else(|| out_of_range(padding.address, self))?;
        patch.extend(&[0xEB, short as i8 as u8])?;
        let near = rel32(padding.address, Self::PADDING_LEN, hook.stub, self)?;
        extra.extend(&[0xE9])?;
        extra.extend(&near)
    }
}

/// Returns whether `code`, the memory at `address`, consists of whole `int3` and `nop` instructions.
pub fn is_padding(code: &[u8], address: u64) -> bool {
    let mut offset = 0usize;
    while let Some(rest) = code.get(offset..).filter(|rest| !rest.is_empty()) {
        match padding_instruction_len(rest, address.wrapping_add(offset as u64)) {
            Some(len) => offset = offset.saturating_add(len),
            None => return false,
        }
    }
    true
}

/// The length of the `int3` or `nop` instruction at the start of `code`,
/// or `None` if it starts with another instruction.
///
/// The `nop` forms are `90` without prefixes, `66 90`, and `0F 1F /0` with any number of `66` and `2E` prefixes,
/// which are the forms compilers emit for padding.
pub(crate) fn padding_instruction_len(code: &[u8], address: u64) -> Option<usize> {
    match code {
        [0xCC, ..] | [0x90, ..] => Some(1),
        [0x66, 0x90, ..] => Some(2),
        _ => {
            let prefixes = code.iter().take_while(|&&byte| matches!(byte, 0x66 | 0x2E)).count();
            match code.get(prefixes..)? {
                [0x0F, 0x1F, modrm, ..] if modrm & 0x38 == 0 => {
                    decode(code, address).map(|instruction| instruction.len())
                }
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use sidestep_core::arch::{FunctionTable, FunctionsAround};
    use sidestep_core::os::{Region, RegionState, SystemCalls};

    /// Answers queries for the test's own buffers; nothing else is called.
    struct Memory;

    impl SystemCalls for Memory {
        fn page_size(&self) -> u64 {
            0x1000
        }
        fn allocation_granularity(&self) -> u64 {
            0x1_0000
        }
        fn query(&self, address: u64) -> Result<Region> {
            Ok(Region {
                range: AddressRange::new(address, address + 0x1000).unwrap(),
                allocation_start: address,
                state: RegionState::Committed,
                protection: sidestep_core::os::Protection::ReadExecute,
            })
        }
        fn allocate(&self, _: u64, _: u64, _: sidestep_core::os::Protection) -> Result<()> {
            unimplemented!()
        }
        fn free(&self, _: u64) -> Result<()> {
            unimplemented!()
        }
        fn protect(&self, _: AddressRange, _: sidestep_core::os::Protection) -> Result<sidestep_core::os::Protection> {
            unimplemented!()
        }
        fn flush_instruction_cache(&self, _: AddressRange) -> Result<()> {
            unimplemented!()
        }
        fn serialize_processors(&self) {
            unimplemented!()
        }
        fn next_thread(
            &self,
            _: Option<sidestep_core::os::ThreadHandle>,
        ) -> Result<Option<sidestep_core::os::ThreadHandle>> {
            unimplemented!()
        }
        fn thread_id(&self, _: sidestep_core::os::ThreadHandle) -> Result<u32> {
            unimplemented!()
        }
        fn has_exited(&self, _: sidestep_core::os::ThreadHandle) -> Result<bool> {
            unimplemented!()
        }
        fn current_thread_id(&self) -> u32 {
            unimplemented!()
        }
        fn suspend(&self, _: sidestep_core::os::ThreadHandle) -> Result<()> {
            unimplemented!()
        }
        fn resume(&self, _: sidestep_core::os::ThreadHandle) -> Result<()> {
            unimplemented!()
        }
        fn registers(&self, _: sidestep_core::os::ThreadHandle) -> Result<sidestep_core::os::ThreadRegisters> {
            unimplemented!()
        }
        fn set_instruction_pointer(&self, _: sidestep_core::os::ThreadHandle, _: u64) -> Result<()> {
            unimplemented!()
        }
        fn close(&self, _: sidestep_core::os::ThreadHandle) {}
        fn now(&self) -> u64 {
            0
        }
        fn yield_now(&self) {}
        fn runs_code_in(&self, _: AddressRange) -> bool {
            false
        }
    }

    fn request(target: u64, address: Option<u64>) -> ShapeRequest<'static> {
        request_with(target, address, &Table::NONE)
    }

    fn request_with(target: u64, address: Option<u64>, functions: &'static dyn FunctionTable) -> ShapeRequest<'static> {
        ShapeRequest {
            target,
            address,
            system: &Memory,
            functions,
        }
    }

    fn encode(shape: &dyn PatchShape, target: u64, address: Option<u64>, hook: HookCode) -> (PatchBytes, PatchBytes) {
        let plan = shape.plan(&request(target, address)).unwrap();
        let (mut patch, mut extra) = (PatchBytes::new(), PatchBytes::new());
        shape.encode(target, &plan, hook, &mut patch, &mut extra).unwrap();
        assert_eq!(patch.len(), plan.patch_len);
        assert_eq!(extra.len(), plan.extra.map_or(0, |area| area.len));
        (patch, extra)
    }

    const HOOK: HookCode = HookCode {
        stub: 0x2000,
        switch: 0x3000,
    };

    #[test]
    fn rel32_jumps_to_the_stub_and_refuses_far_stubs_and_addresses() {
        let (patch, _) = encode(&Rel32, 0x1000, None, HOOK);
        assert_eq!(patch.as_slice(), &[0xE9, 0xFB, 0x0F, 0x00, 0x00]);
        let plan = Rel32.plan(&request(0x1000, None)).unwrap();
        assert!(plan.memory_window.contains(0x2000));
        let far = HookCode {
            stub: 0x1_0000_1000,
            ..HOOK
        };
        let (mut patch, mut extra) = (PatchBytes::new(), PatchBytes::new());
        let error = Rel32.encode(0x1000, &plan, far, &mut patch, &mut extra).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::OutOfRange);
        assert_eq!(
            Rel32.plan(&request(0x1000, Some(0x900))).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn absolute14_stores_the_stub_address_after_the_jump() {
        let hook = HookCode {
            stub: 0x1122_3344_5566_7788,
            ..HOOK
        };
        let (patch, _) = encode(&Absolute14, 0x1000, None, hook);
        assert_eq!(
            patch.as_slice(),
            &[0xFF, 0x25, 0, 0, 0, 0, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]
        );
        assert_eq!(Absolute14.plan(&request(0x1000, None)).unwrap().memory_window, ANYWHERE);
    }

    #[test]
    fn indirect_slot_jumps_through_the_switch_or_the_given_slot() {
        let (patch, extra) = encode(&IndirectSlot, 0x1000, None, HOOK);
        // jmp [rip+0x1FFA]: 0x1006 + 0x1FFA = 0x3000, the switch.
        assert_eq!(patch.as_slice(), &[0xFF, 0x25, 0xFA, 0x1F, 0x00, 0x00]);
        assert!(extra.is_empty());

        let (patch, extra) = encode(&IndirectSlot, 0x1000, Some(0x1800), HOOK);
        assert_eq!(patch.as_slice(), &[0xFF, 0x25, 0xFA, 0x07, 0x00, 0x00]);
        assert_eq!(extra.as_slice(), &0x2000u64.to_le_bytes());
        let plan = IndirectSlot.plan(&request(0x1000, Some(0x1800))).unwrap();
        assert_eq!(plan.memory_window, ANYWHERE);
        assert_eq!(
            IndirectSlot
                .plan(&request(0x1000, Some(0x1_0000_2000)))
                .unwrap_err()
                .kind(),
            ErrorKind::OutOfRange
        );
    }

    #[test]
    fn short_jump_reaches_given_padding_within_a_byte_and_jumps_on_to_the_stub() {
        let shape = ShortJumpToPadding;
        let (patch, extra) = encode(&shape, 0x1000, Some(0x0FFB), HOOK);
        // jmp -7 lands on 0x0FFB, five bytes before the target.
        assert_eq!(patch.as_slice(), &[0xEB, 0xF9]);
        // jmp +0x1000 from the padding's end, 0x1000, reaches the stub.
        assert_eq!(extra.as_slice(), &[0xE9, 0x00, 0x10, 0x00, 0x00]);
        assert!(shape.plan(&request(0x1000, Some(0x1002 + 127))).is_ok());
        assert_eq!(
            shape.plan(&request(0x1000, Some(0x1002 + 128))).unwrap_err().kind(),
            ErrorKind::OutOfRange
        );
        assert_eq!(
            shape.plan(&request(0x1000, None)).unwrap_err().kind(),
            ErrorKind::NoPadding
        );
    }

    /// A function table that reports the same functions around every address.
    struct Table {
        previous_end: Option<u64>,
        containing: Option<AddressRange>,
    }

    impl Table {
        const NONE: Table = Table {
            previous_end: None,
            containing: None,
        };
    }

    impl FunctionTable for Table {
        fn name(&self) -> &'static str {
            "Table"
        }
        fn around(&self, _: &dyn SystemCalls, _: u64) -> Result<FunctionsAround> {
            Ok(FunctionsAround {
                containing: self.containing,
                previous_end: self.previous_end,
                next_start: None,
            })
        }
        fn parts(&self, _: &dyn SystemCalls, part: AddressRange) -> Result<alloc::vec::Vec<AddressRange>> {
            Ok(alloc::vec![part])
        }
    }

    fn search(code: &'static [u8], gap: usize, containing: Option<AddressRange>) -> Result<ShapePlan> {
        let start = code.as_ptr() as u64;
        let target = start + gap as u64;
        let table: &'static Table = Box::leak(Box::new(Table {
            previous_end: Some(start),
            containing,
        }));
        ShortJumpToPadding.plan(&request_with(target, None, table))
    }

    #[test]
    fn searches_padding_between_the_previous_function_and_the_target() {
        // int3 x3, then a 4-byte nop (0F 1F 40 00), then the target.
        static CODE: [u8; 8] = [0xCC, 0xCC, 0xCC, 0x0F, 0x1F, 0x40, 0x00, 0x55];
        let plan = search(&CODE, 7, None).unwrap();
        let target = CODE.as_ptr() as u64 + 7;
        assert_eq!(plan.extra.unwrap().address, target - 5);
        assert_eq!(plan.patch_len, 2);

        // A target that starts the function the table reports is fine, too.
        let containing = AddressRange::new(target, target + 1);
        assert!(search(&CODE, 7, containing).is_ok());
    }

    #[test]
    fn refuses_gaps_that_are_short_hold_code_or_lie_inside_a_function() {
        static CODE: [u8; 8] = [0xCC, 0xCC, 0xCC, 0xCC, 0x55, 0x90, 0x90, 0x90];
        // Four bytes of int3 are too few.
        assert_eq!(search(&CODE, 4, None).unwrap_err().kind(), ErrorKind::NoPadding);
        // `push rbp` in the gap is code.
        assert_eq!(search(&CODE, 8, None).unwrap_err().kind(), ErrorKind::NoPadding);
        // The target is in the middle of a function.
        static PADDING: [u8; 8] = [0xCC; 8];
        let start = PADDING.as_ptr() as u64;
        let containing = AddressRange::new(start + 2, start + 8);
        assert_eq!(
            search(&PADDING, 6, containing).unwrap_err().kind(),
            ErrorKind::NoPadding
        );
    }

    #[test]
    fn recognises_the_padding_forms_compilers_emit() {
        let nops: [&[u8]; 8] = [
            &[0xCC],
            &[0x90],
            &[0x66, 0x90],
            &[0x0F, 0x1F, 0x00],
            &[0x0F, 0x1F, 0x44, 0x00, 0x00],
            &[0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00],
            &[0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x66, 0x2E, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        ];
        for nop in nops {
            assert!(is_padding(nop, 0x1000), "{nop:02X?}");
        }
        let others: [&[u8]; 5] = [
            // pause
            &[0xF3, 0x90],
            // xchg r8d, eax
            &[0x41, 0x90],
            // a nop cut short
            &[0x0F, 0x1F, 0x44, 0x00],
            // 0F 1F /1 is not a nop form compilers emit
            &[0x0F, 0x1F, 0x48, 0x00],
            &[0xC3],
        ];
        for other in others {
            assert!(!is_padding(other, 0x1000), "{other:02X?}");
        }
    }
}
