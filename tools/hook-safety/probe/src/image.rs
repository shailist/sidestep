//! Maps a DLL file into this process the way the loader maps it, without running any of it.

use object::LittleEndian as LE;
use object::pe;
use object::read::pe::RelocationBlockIterator;
use object::read::pe::{ExportTable, ExportTarget, ImageNtHeaders, ImageOptionalHeader, Import, ImportTable, PeFile64};

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_SIZE: usize = 0x1000;

/// The bytes each import's placeholder takes. Placeholders hold `int3`, so a jump that reaches one goes no further.
const PLACEHOLDER_LEN: usize = 16;

unsafe extern "system" {
    fn VirtualAlloc(address: *mut u8, size: usize, allocation_type: u32, protection: u32) -> *mut u8;
    fn VirtualFree(address: *mut u8, size: usize, free_type: u32) -> i32;
    fn VirtualProtect(address: *mut u8, size: usize, protection: u32, old: *mut u32) -> i32;
}

/// Where an export leads.
pub enum Export {
    /// Code in this image, at this RVA.
    Code(u32),
    /// Data in this image: no executable section holds it.
    Data,
    /// Another DLL's export, as the forwarder string names it, such as `NTDLL.RtlAllocateHeap`.
    Forward(String),
}

/// A DLL mapped at an address the system picked, with relocations applied and protections set.
///
/// Each import slot points at a placeholder in a separate allocation,
/// so following a jump through an import ends at a known address instead of in another DLL.
pub struct MappedImage {
    pub base: u64,
    size: usize,
    placeholders: u64,
    placeholders_size: usize,
    /// The import each placeholder stands for, as `dll!name` or `dll!#ordinal`, by placeholder index.
    imports: Vec<String>,
    pub exports: Vec<(String, Export)>,
}

fn allocate(size: usize) -> Result<*mut u8, String> {
    // SAFETY: a fresh private allocation at an address the system picks.
    let memory = unsafe { VirtualAlloc(core::ptr::null_mut(), size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
    if memory.is_null() {
        return Err(format!("VirtualAlloc of {size:#x} bytes failed"));
    }
    Ok(memory)
}

fn protect(address: *mut u8, size: usize, protection: u32) -> Result<(), String> {
    let mut old = 0;
    // SAFETY: the range lies inside an allocation this module made.
    if unsafe { VirtualProtect(address, size, protection, &mut old) } == 0 {
        return Err(format!("VirtualProtect at {address:?} failed"));
    }
    Ok(())
}

impl MappedImage {
    pub fn map(file: &[u8]) -> Result<Self, String> {
        fn error(what: &'static str) -> impl Fn(object::Error) -> String {
            move |e| format!("{what}: {e}")
        }
        let pe = PeFile64::parse(file).map_err(error("not an x64 PE file"))?;
        let optional = pe.nt_headers().optional_header();
        let size = optional.size_of_image() as usize;
        let image_base = optional.image_base();
        let headers_len = (optional.size_of_headers() as usize).min(file.len()).min(size);
        let sections = pe.section_table();

        let memory = allocate(size)?;
        let mut image = MappedImage {
            base: memory as u64,
            size,
            placeholders: 0,
            placeholders_size: 0,
            imports: Vec::new(),
            exports: Vec::new(),
        };
        // SAFETY: the allocation is `size` bytes, readable and writable until the protections are set below.
        let mem = unsafe { core::slice::from_raw_parts_mut(memory, size) };
        mem[..headers_len].copy_from_slice(&file[..headers_len]);
        for section in sections.iter() {
            let data = section.pe_data(file).map_err(error("section data"))?;
            let start = section.virtual_address.get(LE) as usize;
            let len = data.len().min(size.saturating_sub(start));
            mem[start..start + len].copy_from_slice(&data[..len]);
        }

        let directories = pe.data_directories();
        let directory = |index: usize| {
            directories
                .get(index)
                .map(|d| (d.virtual_address.get(LE) as usize, d.size.get(LE) as usize))
                .filter(|&(rva, len)| rva != 0 && len != 0 && rva + len <= size)
        };

        let delta = image.base.wrapping_sub(image_base);
        if let Some((rva, len)) = directory(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC) {
            let blocks = mem[rva..rva + len].to_vec();
            let mut blocks = RelocationBlockIterator::new(&blocks);
            while let Some(block) = blocks.next().map_err(error("relocations"))? {
                for relocation in block {
                    if relocation.typ != pe::IMAGE_REL_BASED_DIR64 {
                        continue;
                    }
                    let at = relocation.virtual_address as usize;
                    let Some(bytes) = mem.get_mut(at..at + 8) else {
                        return Err(format!("relocation at {at:#x} lies outside the image"));
                    };
                    let value = u64::from_le_bytes(bytes.try_into().unwrap()).wrapping_add(delta);
                    bytes.copy_from_slice(&value.to_le_bytes());
                }
            }
        }

        if let Some((rva, _)) = directory(pe::IMAGE_DIRECTORY_ENTRY_IMPORT) {
            let slots = import_slots(mem, rva as u32)?;
            image.placeholders_size = (slots.len() * PLACEHOLDER_LEN).max(1).next_multiple_of(PAGE_SIZE);
            let placeholders = allocate(image.placeholders_size)?;
            // SAFETY: the allocation is `placeholders_size` bytes and writable.
            unsafe { core::ptr::write_bytes(placeholders, 0xCC, image.placeholders_size) };
            protect(placeholders, image.placeholders_size, PAGE_EXECUTE_READ)?;
            image.placeholders = placeholders as u64;
            for (index, (slot, name)) in slots.into_iter().enumerate() {
                let value = image.placeholders + (index * PLACEHOLDER_LEN) as u64;
                mem[slot as usize..slot as usize + 8].copy_from_slice(&value.to_le_bytes());
                image.imports.push(name);
            }
        }

        if let Some((rva, len)) = directory(pe::IMAGE_DIRECTORY_ENTRY_EXPORT) {
            let table = ExportTable::parse(&mem[rva..rva + len], rva as u32).map_err(error("exports"))?;
            for export in table.exports().map_err(error("exports"))? {
                let Some(name) = export.name else { continue };
                let name = String::from_utf8_lossy(name).into_owned();
                let target = match export.target {
                    ExportTarget::Address(rva) => {
                        let executable = sections.iter().any(|section| {
                            let (start, len) = section.pe_address_range();
                            let flags = section.characteristics.get(LE);
                            (start..start.saturating_add(len)).contains(&rva) && flags & pe::IMAGE_SCN_MEM_EXECUTE != 0
                        });
                        if executable { Export::Code(rva) } else { Export::Data }
                    }
                    ExportTarget::ForwardByName(library, function) => Export::Forward(format!(
                        "{}.{}",
                        String::from_utf8_lossy(library),
                        String::from_utf8_lossy(function)
                    )),
                    ExportTarget::ForwardByOrdinal(library, ordinal) => {
                        Export::Forward(format!("{}.#{ordinal}", String::from_utf8_lossy(library)))
                    }
                };
                image.exports.push((name, target));
            }
        }

        protect(memory, headers_len.max(1), PAGE_READONLY)?;
        for section in sections.iter() {
            let (start, len) = section.pe_address_range();
            let (start, len) = (start as usize, (len as usize).next_multiple_of(PAGE_SIZE));
            let len = len.min(size.saturating_sub(start));
            if len == 0 {
                continue;
            }
            let flags = section.characteristics.get(LE);
            let protection = match (
                flags & pe::IMAGE_SCN_MEM_EXECUTE != 0,
                flags & pe::IMAGE_SCN_MEM_WRITE != 0,
            ) {
                (true, true) => PAGE_EXECUTE_READWRITE,
                (true, false) => PAGE_EXECUTE_READ,
                (false, true) => PAGE_READWRITE,
                (false, false) => PAGE_READONLY,
            };
            // SAFETY: the section lies inside the allocation.
            protect(unsafe { memory.add(start) }, len, protection)?;
        }
        Ok(image)
    }

    /// The import a placeholder address stands for, if `address` is one.
    pub fn import_at(&self, address: u64) -> Option<&str> {
        let offset = address.checked_sub(self.placeholders)? as usize;
        if self.placeholders == 0 || offset >= self.placeholders_size {
            return None;
        }
        self.imports.get(offset / PLACEHOLDER_LEN).map(String::as_str)
    }

    pub fn contains(&self, address: u64) -> bool {
        (self.base..self.base + self.size as u64).contains(&address)
    }

    /// The image's bytes, as mapped.
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: every page of the image stays readable until the image is dropped.
        unsafe { core::slice::from_raw_parts(self.base as *const u8, self.size) }
    }
}

impl Drop for MappedImage {
    fn drop(&mut self) {
        // SAFETY: both allocations were made by `map` and nothing refers to them after the image is dropped.
        unsafe {
            VirtualFree(self.base as *mut u8, 0, MEM_RELEASE);
            if self.placeholders != 0 {
                VirtualFree(self.placeholders as *mut u8, 0, MEM_RELEASE);
            }
        }
    }
}

/// The RVA of every import slot, and the import it holds, as `dll!name` or `dll!#ordinal`.
fn import_slots(mem: &[u8], directory: u32) -> Result<Vec<(u32, String)>, String> {
    let error = |e: object::Error| format!("imports: {e}");
    let table = ImportTable::new(mem, 0, directory);
    let mut descriptors = table.descriptors().map_err(error)?;
    let mut slots = Vec::new();
    while let Some(descriptor) = descriptors.next().map_err(error)? {
        let library = String::from_utf8_lossy(table.name(descriptor.name.get(LE)).map_err(error)?).to_lowercase();
        let first_thunk = descriptor.first_thunk.get(LE);
        let names = match descriptor.original_first_thunk.get(LE) {
            0 => first_thunk,
            names => names,
        };
        let mut thunks = table.thunks(names).map_err(error)?;
        let mut index = 0u32;
        while let Some(thunk) = thunks.next::<pe::ImageNtHeaders64>().map_err(error)? {
            let name = match table.import::<pe::ImageNtHeaders64>(thunk).map_err(error)? {
                Import::Ordinal(ordinal) => format!("{library}!#{ordinal}"),
                Import::Name(_, name) => format!("{library}!{}", String::from_utf8_lossy(name)),
            };
            slots.push((first_thunk + index * 8, name));
            index += 1;
        }
    }
    Ok(slots)
}
