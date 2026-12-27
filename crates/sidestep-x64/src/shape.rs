//! The built-in x64 patch shapes.

use sidestep_core::arch::{PatchBytes, PatchShape};
use sidestep_core::{AddressRange, Displacement, Error, ErrorKind, Result};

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

    fn patch_len(&self) -> usize {
        Self::LEN
    }

    fn destination_window(&self, target: u64) -> AddressRange {
        Displacement::Rel32.window(target.wrapping_add(Self::LEN as u64))
    }

    fn encode(&self, target: u64, destination: u64, out: &mut PatchBytes) -> Result<()> {
        let displacement = target
            .checked_add(Self::LEN as u64)
            .and_then(|end| Displacement::Rel32.between(end, destination))
            .ok_or(Error::new(ErrorKind::OutOfRange).at(target).in_strategy(self.name()))?;
        out.extend(&[0xE9])?;
        out.extend(&(displacement as i32).to_le_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_a_jump_and_refuses_far_destinations() {
        let mut out = PatchBytes::new();
        Rel32.encode(0x1000, 0x2000, &mut out).unwrap();
        assert_eq!(out.as_slice(), &[0xE9, 0xFB, 0x0F, 0x00, 0x00]);
        let mut out = PatchBytes::new();
        assert_eq!(
            Rel32.encode(0x1000, 0x1_0000_1000, &mut out).unwrap_err().kind(),
            ErrorKind::OutOfRange
        );
        assert!(Rel32.destination_window(0x1000).contains(0x2000));
    }
}
