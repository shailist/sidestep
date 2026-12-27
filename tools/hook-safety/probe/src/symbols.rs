//! The public symbols of a PDB: every function and global variable the linker kept a name for.

use pdb::FallibleIterator;

pub struct Symbols {
    /// Sorted by RVA.
    by_rva: Vec<(u32, String)>,
}

impl Symbols {
    pub fn load(path: &str) -> Result<Self, String> {
        let error = |e: pdb::Error| format!("{path}: {e}");
        let file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
        let mut pdb = pdb::PDB::open(file).map_err(error)?;
        let address_map = pdb.address_map().map_err(error)?;
        let globals = pdb.global_symbols().map_err(error)?;
        let mut symbols = globals.iter();
        let mut by_rva = Vec::new();
        while let Some(symbol) = symbols.next().map_err(error)? {
            if let Ok(pdb::SymbolData::Public(public)) = symbol.parse()
                && let Some(rva) = public.offset.to_rva(&address_map)
            {
                by_rva.push((rva.0, public.name.to_string().into_owned()));
            }
        }
        by_rva.sort();
        Ok(Symbols { by_rva })
    }

    /// The first symbol in `start..end`, if any.
    pub fn first_within(&self, start: u32, end: u32) -> Option<&(u32, String)> {
        let index = self.by_rva.partition_point(|(rva, _)| *rva < start);
        self.by_rva.get(index).filter(|(rva, _)| *rva < end)
    }

    /// The RVA of `Class::Method`, from its decorated name `?Method@Class@@...`.
    /// Adjustor thunks (`@@W...`) and special members (`@@$...`) are skipped.
    /// Of several overloads, the lowest RVA is taken.
    pub fn method(&self, qualified: &str) -> Option<u32> {
        let (class, method) = qualified.rsplit_once("::")?;
        let prefix = format!("?{method}@{class}@@");
        self.by_rva
            .iter()
            .filter(|(_, name)| {
                name.strip_prefix(&prefix)
                    .is_some_and(|rest| !rest.starts_with('W') && !rest.starts_with('$'))
            })
            .map(|(rva, _)| *rva)
            .min()
    }
}
