use std::path::PathBuf;

/// A constructor/destructor function pointer from a library's init/fini array.
#[derive(Debug, Clone)]
pub struct InitFiniEntry {
    /// Path to the library this entry came from.
    pub source_lib: PathBuf,
    /// Name of the extracted unit holding the constructor/destructor function.
    pub unit_name: String,
}

/// Extracted init/fini arrays from merged libraries.
#[derive(Debug, Clone, Default)]
pub struct InitFiniArrays {
    pub init_entries: Vec<InitFiniEntry>,
    pub fini_entries: Vec<InitFiniEntry>,
}

/// Plan for running merged library constructors/destructors.
///
/// Constructor timing is subtle: glibc runs shared library constructors in
/// `_dl_init`, then `__libc_start_main` registers `_dl_fini` with
/// `__cxa_atexit`, and only then runs the executable's own init_array. C++
/// static destructors are registered via `__cxa_atexit` *by the constructors*,
/// so their position relative to `_dl_fini` in the exit-handler LIFO depends
/// on which phase the constructor ran in. Merged library constructors
/// therefore go into DT_PREINIT_ARRAY — which `_dl_init` processes before
/// `_dl_fini` is registered — reproducing the dynamic-linking destructor
/// order exactly. The executable's own init_array is left untouched.
///
/// Merged destructors are appended in front of the executable's fini_array
/// entries (ld.so runs DT_FINI_ARRAY backward, so the executable's entries
/// still run first, then each merged library's, dependents before
/// dependencies).
#[derive(Debug, Clone)]
pub struct InitFiniPlan {
    /// The preinit array. Entries: the exe's existing preinit entries first,
    /// then merged library constructors in dependency order. Empty when no
    /// library constructors are merged.
    pub preinit: MergedArray,
    /// The combined fini_array. Entries: merged library destructors in
    /// dependency order (original array order within each library), then the
    /// exe's original entries. Empty when no library destructors are merged.
    pub fini: MergedArray,
}

impl InitFiniPlan {
    /// Both arrays, each tagged with which one it is. Laying an array out,
    /// writing its pointers into the merged segment and repointing `.dynamic`
    /// at it is the same work either way, so each of those is done once over
    /// this list instead of once per array.
    pub fn arrays(&self) -> [(InitFiniKind, &MergedArray); 2] {
        [
            (InitFiniKind::Preinit, &self.preinit),
            (InitFiniKind::Fini, &self.fini),
        ]
    }
}

/// Which of an [`InitFiniPlan`]'s two arrays a [`MergedArray`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitFiniKind {
    Preinit,
    Fini,
}

impl InitFiniKind {
    /// The `DT_*` pair giving the array's address and its size in bytes. The
    /// same pair is read out of the executable (for the entries the merge has
    /// to keep running) and written back (pointing at the rebuilt array), so
    /// it is spelled out once here.
    pub fn dynamic_tags(self) -> (u64, u64) {
        use goblin::elf::dynamic::{
            DT_FINI_ARRAY, DT_FINI_ARRAYSZ, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ,
        };
        match self {
            Self::Preinit => (DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ),
            Self::Fini => (DT_FINI_ARRAY, DT_FINI_ARRAYSZ),
        }
    }

    /// The section that describes the executable's array of this kind.
    ///
    /// The merge rebuilds the array in the merged segment and repoints the
    /// `DT_*` pair above at it, so this is the header that has to be repointed
    /// with it: everything that reads section headers rather than `PT_DYNAMIC`
    /// — `readelf`, `objdump`, `gdb` — otherwise goes on describing the
    /// pre-merge array (see `rewrite_section_headers`). Where the executable
    /// had no array of this kind the header does not exist yet and is added
    /// under this name instead.
    pub fn section(self) -> &'static str {
        match self {
            Self::Preinit => ".preinit_array",
            Self::Fini => ".fini_array",
        }
    }

    /// `sh_type` of that section.
    ///
    /// Needed because the merge has to *create* the header whenever the
    /// executable had no array of this kind — overwhelmingly the case for
    /// `.preinit_array`, which the merge is what introduces. The type is what
    /// tells a reader those bytes are a list of functions the loader calls
    /// rather than untyped data.
    pub fn section_type(self) -> u32 {
        match self {
            Self::Preinit => object::elf::SHT_PREINIT_ARRAY.0,
            Self::Fini => object::elf::SHT_FINI_ARRAY.0,
        }
    }

    /// How the array is named in diagnostics.
    pub fn name(self) -> &'static str {
        match self {
            Self::Preinit => "preinit array",
            Self::Fini => "fini array",
        }
    }
}

/// One entry of an init/fini array: a function pointer, so a 64-bit address.
/// It is `sh_entsize` of the section describing the array as well as the
/// divisor its `DT_*_ARRAYSZ` is counted in.
pub const ARRAY_ENTRY_SIZE: u64 = 8;

/// A function-pointer array laid out in the merged segment.
#[derive(Debug, Clone)]
pub struct MergedArray {
    /// VA of the array in the merged segment.
    pub vaddr: u64,
    /// VA the executable's own array of this kind had before the merge, when
    /// it had one. The rebuilt array is somewhere else — the merged segment
    /// starts past the end of the image — so this is what says whether the
    /// move took the array out of the executable's RELRO region. See
    /// [`crate::layout::relro_downgrade`].
    pub exe_vaddr: Option<u64>,
    /// The function pointers, in the order the loader will read them.
    pub entries: Vec<u64>,
}

impl MergedArray {
    /// Size in bytes, for the matching `DT_*_ARRAYSZ`.
    pub fn size(&self) -> u64 {
        self.entries.len() as u64 * ARRAY_ENTRY_SIZE
    }
}

/// A runtime relocation (R_X86_64_RELATIVE) to be added to .rela.dyn for PIE executables.
/// At runtime, ld.so computes: `*(vaddr + load_base) = load_base + addend`
#[derive(Debug, Clone)]
pub struct RelativeReloc {
    /// Virtual address (offset from load base) of the 8-byte slot to fix up.
    pub vaddr: u64,
    /// The addend value (the offset-based address already stored at the location).
    pub addend: i64,
}

/// Stable identifier for an extracted unit across pipeline stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnitId(pub u32);

/// A GOT slot copied into the merged segment (inside a data blob) whose value
/// must be resolved by the dynamic loader at startup, exactly as it was for
/// the original library: the resolved symbol address, or 0 for an unresolved
/// weak symbol. Trampoline addresses are NOT a substitute — code null-checks
/// these slots (e.g. `register_tm_clones` testing `_ITM_registerTMCloneTable`).
///
/// Recorded during extraction as (unit, offset); layout converts it to a
/// `GotSlotImport` once the blob has an assigned VA.
#[derive(Debug, Clone)]
pub struct GotSlotFixup {
    pub unit: UnitId,
    pub offset: u64,
    pub name: String,
    /// Whether the symbol is weak in the source library. Preserved on the
    /// injected .dynsym entry so ld.so tolerates it staying unresolved.
    pub weak: bool,
}

/// A GOT slot in the merged segment for ld.so to fill with `name`'s address:
/// either a resolved `GotSlotFixup`, or the fresh slot layout allocates for a
/// trampoline whose symbol the executable does not already import. The writer
/// emits a `GLOB_DAT` at `got_vaddr` against `name`, reusing the executable's
/// `.dynsym` entry when one exists and otherwise injecting one.
#[derive(Debug, Clone)]
pub struct GotSlotImport {
    /// VA of the 8-byte GOT slot in the merged segment.
    pub got_vaddr: u64,
    pub name: String,
    /// Whether an injected `.dynsym` entry is weak, so ld.so tolerates the
    /// symbol staying unresolved. A trampoline's slot is weak when every
    /// merged library that calls the symbol imports it weak: a library guards
    /// such a call with a null check of its own, and a strong entry would
    /// fail the load where the library's import did not.
    pub weak: bool,
}

/// A copied GOT slot the loader fills from a dynamic TLS relocation (see
/// [`crate::tls`]): a module id, a variable's offset in its block or from the
/// thread pointer, or a TLS descriptor.
///
/// Recorded during extraction as (unit, offset) like a [`GotSlotFixup`];
/// layout turns it into a [`TlsReloc`] once both the slot and the library's
/// place in the merged TLS block are known.
#[derive(Debug, Clone)]
pub struct TlsSlotFixup {
    pub unit: UnitId,
    pub offset: u64,
    /// The library whose block the variable is in.
    pub lib: PathBuf,
    pub slot: crate::arch::TlsSlot,
    /// The variable's offset within that library's block; 0 for a module id.
    pub offset_in_block: u64,
    /// A module id the library's code asked for without naming a variable —
    /// `R_*_DTPMOD64` with no symbol. Local-dynamic code asks for that, then
    /// adds offsets in the library's block that the linker wrote into the
    /// instructions, which are only right if the block still starts the
    /// module's.
    pub module_base: bool,
}

/// A dynamic TLS relocation the writer adds to the executable, against the
/// executable's own module: no symbol, `addend` the variable's offset in the
/// merged block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsReloc {
    pub vaddr: u64,
    pub r_type: u32,
    pub addend: i64,
}

/// The executable's TLS block once the merged libraries' blocks have joined
/// it: a new `PT_TLS`, whose template sits in the merged constants.
#[derive(Debug, Clone)]
pub struct TlsPlan {
    /// Where the template is; its `p_vaddr`.
    pub vaddr: u64,
    /// The merged block; its image is the template's `p_filesz` bytes.
    pub block: crate::tls::TlsBlock,
    /// One per copied TLS slot.
    pub relocs: Vec<TlsReloc>,
}

/// A symbol that the executable imports from a shared library.
#[derive(Debug, Clone)]
pub struct ImportedSymbol {
    pub name: String,
    /// Resolved path to the library that defines this symbol.
    pub source_library: PathBuf,
    /// Every 8-byte word of the executable the loader would have filled in
    /// with this symbol's address: the `r_offset` of each JUMP_SLOT, GLOB_DAT
    /// or 64-bit absolute relocation naming it. Never empty.
    pub slots: Vec<ImportSlot>,
}

/// One word of the executable that holds an imported symbol's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportSlot {
    pub vaddr: u64,
    /// What the word holds past the symbol's address: the relocation's addend
    /// for a 64-bit absolute one (a typeinfo points 16 bytes into its
    /// vtable), zero for a GOT slot, which holds the address itself.
    pub addend: i64,
}

/// Which kind of section a unit came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionKind {
    Text,
    ReadOnlyData,
    Data,
}

/// Target of a relocation within an extracted unit.
#[derive(Debug, Clone)]
pub enum RelocTarget {
    /// Another unit that is being merged into the executable. The id is the one
    /// extraction reserved for that unit when this reference was found, so it
    /// names the unit the merge ends up holding even though that unit may not
    /// have been extracted yet when the relocation was recorded.
    MergedUnit(UnitId),
    /// A symbol that stays external (e.g. a glibc function).
    /// At runtime, calls go through a trampoline stub in the merged segment.
    External(String),
    /// A raw virtual address within a data blob (used for RIP-relative data references).
    /// The tuple is (blob_id, offset_within_blob).
    DataBlobOffset(UnitId, u64),
}

/// A relocation entry within an extracted unit's byte range.
#[derive(Debug, Clone)]
pub struct ExtractedReloc {
    /// Byte offset within `ExtractedUnit::bytes` where the patch is applied.
    pub offset_within_unit: u64,
    /// How the value is written there.
    pub site: crate::arch::Site,
    pub addend: i64,
    pub target: RelocTarget,
}

impl ExtractedReloc {
    /// Whether this is a 64-bit absolute patch site, which under PIE the
    /// loader rebases (see [`Site::is_absolute64`](crate::arch::Site::is_absolute64)).
    pub fn is_absolute64(&self) -> bool {
        self.site.is_absolute64()
    }
}

/// A chunk of code or data extracted from a shared library.
#[derive(Debug, Clone)]
pub struct ExtractedUnit {
    pub id: UnitId,
    pub name: String,
    pub source_lib: PathBuf,
    /// The unit's contents; `bytes.len()` is the space it occupies in the
    /// merged segment.
    pub bytes: Vec<u8>,
    pub section_kind: SectionKind,
    /// Required alignment in bytes.
    pub alignment: u64,
    pub relocations: Vec<ExtractedReloc>,
}

/// Alignment of a copied data section, and so of every object in it: the
/// objects a blob holds are placed relative to its first byte, and 32 bytes
/// covers every aligned access x86-64 has (`movdqa` wants 16, the AVX forms
/// 32). It is also the granularity the copy's start can move in, since moving
/// it by anything else would change what each object in it is aligned to.
pub const DATA_BLOB_ALIGNMENT: u64 = 32;

/// A data section the merge copied because it could not name the object that
/// was referenced inside it.
///
/// Extraction reaches a data address through a symbol, through an unwind
/// record, or — failing both — through a blob of the containing section. A GOT
/// is sliced per slot, which is exact and is not recorded here. Every other
/// section is copied up to the last byte any reference into it reads, and then
/// *every* pointer in that range is followed and whatever it points at is
/// extracted too.
///
/// How long that range is depends on what the references are. An instruction
/// with a memory operand says how many bytes it touches, so the copy stops
/// where the furthest of them does; an address taken by `lea`, or stored in a
/// pointer slot, says nothing about the size of what lives there, and the copy
/// has to run to the next object the library names — or, in a library that
/// names nothing in its data sections, to the end of the section. One such
/// reference therefore roots every pointer up to there, which is where an
/// extraction far larger than the symbols asked for comes from (see issue
/// #66).
///
/// Either way the cost is otherwise invisible — the output is correct, and
/// only its size, its injected imports and its inherited `DT_NEEDED` entries
/// give the blow-up away — so each copy is reported with what it cost and what
/// reached into it.
#[derive(Debug, Clone)]
pub struct DataSectionCopy {
    /// The library the section was copied out of.
    pub library: PathBuf,
    /// The section's name, e.g. `.data.rel.ro`.
    pub section: String,
    /// Bytes copied.
    pub bytes: usize,
    /// The whole of the section's contents, which `bytes` equals when neither
    /// end of the copy could be bounded.
    pub section_bytes: usize,
    /// Where in the section the copied bytes start. The copy is built anchored
    /// at the section's first byte, so that a later reference can extend it
    /// without moving it, and is moved up to the lowest byte anything
    /// references once the closure is complete.
    pub start_offset: usize,
    /// How many of the copied bytes lie before the first byte anything
    /// references. Below [`DATA_BLOB_ALIGNMENT`] that is the padding which
    /// keeps the objects in the copy aligned; above it, a prefix the copy had
    /// to keep because it holds pointers the extraction already rests on.
    pub unreferenced_prefix: usize,
    /// How many pointers the copied range holds: the dynamic relocations over
    /// it, each of which the merge has to make valid and so each of which
    /// roots whatever it points at. This is the number that decides how much
    /// the copy drags in, and it is zero for a section ld.so never writes to —
    /// a `.rodata` copied whole is expensive in bytes only.
    pub pointers: usize,
    /// The reference the copy's end comes from, when that reference is one
    /// that says nothing about the size of what it points at: the copy then
    /// ends where the next symbol or the section does rather than where the
    /// merged code stops reading. That is the one step of the merge with no
    /// bound of its own, and the bytes and pointers between the last read and
    /// that end are what it costs. `None` when some read reaches at least as
    /// far, so every byte of the copy is a byte the merged code reads — the
    /// copy still exists because no symbol covered the address it was asked
    /// about, but its extent is justified.
    ///
    /// This is deliberately not [`Self::address`]: the reference that *creates*
    /// the copy is the first one into the section, and that one is often a
    /// bounded read of a few bytes, while the one that decides the extent can
    /// be any later reference. Reporting the first as though it were the
    /// unbounded one sends a reader of the warning to an instruction that cost
    /// nothing.
    pub unbounded_end: Option<UnboundedEnd>,
    /// The address whose reference caused the copy.
    pub address: u64,
    /// The unit being extracted when that reference was found: a symbol name,
    /// or the name of another section whose own pointers reached in here.
    pub reached_from: String,
}

/// The reference a [`DataSectionCopy`] runs to the end of its bound for: the
/// one that says nothing about the size of what it points at and reaches
/// furthest into the section.
#[derive(Debug, Clone)]
pub struct UnboundedEnd {
    /// The address the reference names.
    pub address: u64,
    /// The unit being extracted when it was found: a symbol name, or the name
    /// of another section whose own pointers reached in here.
    pub reached_from: String,
}

impl DataSectionCopy {
    /// Whether the copy takes the whole of the section's contents. A copy
    /// never holds more than `section_bytes - start_offset`, so this also says
    /// it starts at the section's first byte.
    pub fn is_whole_section(&self) -> bool {
        self.bytes >= self.section_bytes
    }

    /// Whether the copy holds bytes nothing asked for. A bounded copy that
    /// begins where the first reference does and ends where the last one does
    /// is exactly the merged code's own reads and is not worth a word; so is
    /// one carrying no more than the alignment padding under its first
    /// reference.
    pub fn is_oversized(&self) -> bool {
        self.unbounded_end.is_some() || self.unreferenced_prefix as u64 >= DATA_BLOB_ALIGNMENT
    }
}

/// An extracted unit with its assigned virtual address in the merged segment.
#[derive(Debug)]
pub struct AssignedUnit {
    pub unit: ExtractedUnit,
    /// Virtual address in the output executable where this unit will live.
    pub assigned_vaddr: u64,
}

/// A trampoline stub (`arch::Trampoline`) that jumps through a GOT slot.
/// Used so that merged library code can call external (e.g. glibc) symbols via
/// the executable's existing GOT entries, or ones the merge adds.
#[derive(Debug, Clone)]
pub struct TrampolineStub {
    pub symbol_name: String,
    /// VA of this stub in the merged segment.
    pub vaddr: u64,
    /// VA of the target GOT slot in the (unchanged) executable GOT.
    pub target_got_vaddr: u64,
}

/// A patch to apply to the executable's GOT.
#[derive(Debug, Clone)]
pub struct GotPatch {
    /// File offset of the 8-byte GOT slot.
    pub got_file_offset: u64,
    /// Virtual address of the GOT slot (for PIE relative reloc generation).
    pub got_vaddr: u64,
    /// The value to write (the resolved virtual address of the merged symbol).
    pub value: u64,
}

/// The complete merge plan produced after layout, ready for relocation application and output.
#[derive(Debug)]
pub struct MergePlan {
    /// The executable's architecture, which numbers the relocations the writer
    /// adds to it.
    pub arch: &'static crate::arch::Arch,
    /// Whether the executable is PIE (ET_DYN).
    pub is_pie: bool,
    /// Page size every boundary between the merged region's mappings is
    /// aligned to, and the `p_align` of each: the executable's
    /// `elf_reader::page_size`.
    pub page_size: u64,
    /// Base virtual address of the new PT_LOAD segments.
    pub load_address: u64,
    /// Size of the leading executable run of the merged segment — the code
    /// units followed by the trampoline stubs — padded up to a page boundary.
    /// Nothing at or past this offset is mapped executable, and nothing before
    /// it is mapped writable, so no page of the merged region is ever both.
    pub exec_size: u64,
    /// Offset at which the read-only run of merged constants ends, padded up to
    /// a page boundary. It starts at `exec_size` and holds the extracted
    /// read-only data nothing writes to at runtime (string literals, jump
    /// tables, lookup tables), which the library itself had mapped read-only.
    /// Equal to `exec_size` when there is no such data.
    pub rodata_end: u64,
    /// Offset at which the writable run of the merged segment ends, padded up
    /// to a page boundary. It starts at `rodata_end` and covers the data units,
    /// the read-only data the dynamic loader still has to rebase, the GOT slots
    /// it fills in, and the init/fini arrays. The writer appends the rebuilt
    /// `.dynstr`/`.dynsym`/`.gnu.version`/`.rela.dyn` and the new program
    /// header table after it, in a read-only mapping.
    pub writable_end: u64,
    /// Every extracted unit with the address it was assigned, in layout order:
    /// the code units, then the merged constants, then everything the dynamic
    /// loader writes to.
    ///
    /// Which run a unit ended up in is a fact about its address — compare it
    /// against `exec_size`, `rodata_end` and `writable_end` — and a unit's
    /// origin is `AssignedUnit::unit`'s own `section_kind`. Neither is a
    /// reason to hold the units in more than one list.
    pub units: Vec<AssignedUnit>,
    /// One stub per unique External symbol referenced by merged code.
    pub trampoline_stubs: Vec<TrampolineStub>,
    /// GOT entries in the executable to patch with merged symbol addresses.
    pub got_patches: Vec<GotPatch>,
    /// File offsets of the `r_info` fields of the executable's relocations to
    /// turn into R_X86_64_NONE (r_info and r_addend zeroed):
    ///
    ///   * the JUMP_SLOTs and GLOB_DATs of merged symbols, so ld.so does not
    ///     re-resolve them and overwrite the GOT slots the merge pre-filled;
    ///   * the R_X86_64_COPYs of data symbols a fully-merged library provided
    ///     (e.g. ncurses' UP/PC/BC), or ld.so fails to resolve the now-absent
    ///     symbol.
    pub neutralized_relocs: Vec<u64>,
    /// DT_NEEDED string values to remove from the dynamic section.
    pub remove_needed: Vec<String>,
    /// Sonames to add to DT_NEEDED: dependencies of the merged-away libraries
    /// that still provide symbols the extracted code references. See
    /// `symbol_analysis::inherited_needed`.
    pub add_needed: Vec<String>,
    /// R_X86_64_RELATIVE relocations to add for PIE executables.
    pub relative_relocs: Vec<RelativeReloc>,
    /// GOT slots in the merged segment that ld.so resolves at startup: the
    /// fresh slot behind each trampoline whose symbol the executable doesn't
    /// import, then the GOT slots copied along with a library's data.
    pub got_imports: Vec<GotSlotImport>,
    /// Plan for extending init/fini arrays with merged library constructors/destructors.
    pub init_fini: Option<InitFiniPlan>,
    /// The merged TLS block, when a merged library brought thread-local
    /// variables with it.
    pub tls: Option<TlsPlan>,
}

impl MergePlan {
    /// Total size in bytes of the merged segment as laid out: every unit,
    /// trampoline, injected GOT slot and init/fini array, plus the page
    /// padding that separates the executable, read-only and writable runs.
    pub fn segment_size(&self) -> usize {
        self.writable_end as usize
    }
}
