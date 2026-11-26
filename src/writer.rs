use anyhow::{Context, Result, bail};

use crate::elf_reader::{
    DynamicTable, SH_ADDR, SH_ADDRALIGN, SH_ENTSIZE, SH_FLAGS, SH_NAME, SH_OFFSET, SH_SIZE,
    SH_TYPE, SHDR_SIZE, SectionTable, VER_NDX_GLOBAL, dynamic_table_bytes,
};
use crate::layout::align_up;
use crate::types::{ARRAY_ENTRY_SIZE, InitFiniKind, MergePlan, RelativeReloc};

/// Build the merged segment bytes (all units + trampoline stubs) in one flat buffer.
///
/// Each unit is placed at its `assigned_vaddr - plan.load_address` offset.
/// Gaps between units are zero-filled.
///
/// For PIE executables, this also populates `plan.relative_relocs` with entries
/// for the trampoline GOT address slots that need R_X86_64_RELATIVE relocations.
pub fn build_merged_segment(plan: &mut MergePlan) -> Result<Vec<u8>> {
    let size = plan.segment_size();
    let mut seg = vec![0u8; size];

    for au in &plan.units {
        let off = (au.assigned_vaddr - plan.load_address) as usize;
        let end = off + au.unit.bytes.len();
        if end > seg.len() {
            bail!(
                "unit '{}' at offset 0x{:x} + {} overflows segment of size {}",
                au.unit.name,
                off,
                au.unit.bytes.len(),
                seg.len()
            );
        }
        seg[off..end].copy_from_slice(&au.unit.bytes);
    }

    // Each stub jumps through the GOT slot the loader resolves its symbol
    // into, addressing the slot PC-relatively, so the load base does not
    // matter and no RELATIVE relocation is needed under PIE.
    let trampoline = &plan.arch.trampoline;
    for stub in &plan.trampoline_stubs {
        let code = (trampoline.encode)(stub.vaddr, stub.target_got_vaddr)
            .with_context(|| format!("trampoline for '{}'", stub.symbol_name))?;
        if code.len() as u64 > trampoline.len {
            bail!(
                "trampoline for '{}' is {} bytes but {} were reserved — internal error",
                stub.symbol_name,
                code.len(),
                trampoline.len
            );
        }
        let off = (stub.vaddr - plan.load_address) as usize;
        let end = off + trampoline.len as usize;
        if end > seg.len() {
            bail!("trampoline for '{}' overflows segment", stub.symbol_name);
        }
        seg[off..off + code.len()].copy_from_slice(&code);
    }

    // The merged TLS template, which the new PT_TLS points the loader at.
    if let Some(tls) = &plan.tls {
        let off = (tls.vaddr - plan.load_address) as usize;
        let end = off + tls.block.image.len();
        if end > seg.len() {
            bail!("TLS template at offset 0x{off:x} overflows segment");
        }
        seg[off..end].copy_from_slice(&tls.block.image);
    }

    // Write the preinit and fini arrays if present. Each entry is a link-time
    // VA in the output image, so under PIE each one also needs an
    // R_X86_64_RELATIVE relocation for ld.so to rebase it.
    if let Some(init_fini) = &plan.init_fini {
        for (kind, array) in init_fini.arrays() {
            for (i, &func_va) in array.entries.iter().enumerate() {
                let vaddr = array.vaddr + (i * 8) as u64;
                let off = (vaddr - plan.load_address) as usize;
                if off + 8 > seg.len() {
                    bail!("{} entry {i} overflows segment", kind.name());
                }
                seg[off..off + 8].copy_from_slice(&func_va.to_le_bytes());
                if plan.is_pie {
                    plan.relative_relocs.push(RelativeReloc {
                        vaddr,
                        addend: func_va as i64,
                    });
                }
            }
        }
    }

    Ok(seg)
}

/// Write the final output ELF file.
///
/// Structure:
///   [patched original ELF bytes]
///   [merged segment bytes + rela.dyn extension + PHT]
///
/// The PHT is embedded within the new PT_LOAD segment so PT_PHDR can point to it.
/// The ELF header is updated in-place to point e_phoff at the new PHT location.
///
/// The result goes to `dest.output`; see [`install`] for how it gets there.
pub fn write_output(
    patched_exe: &[u8],
    plan: &MergePlan,
    merged_seg: &[u8],
    dest: &Destination,
) -> Result<()> {
    use object::elf::{PF_R, PF_W, PF_X, PT_LOAD, PT_PHDR, PT_TLS};
    use object::read::elf::{ElfFile64, ProgramHeader};

    check_runtime_writes_are_writable(plan)?;

    let exe = ElfFile64::<object::Endianness>::parse(patched_exe)
        .context("parsing patched executable for output")?;
    let endian = exe.endian();

    // Read .dynamic from the ORIGINAL exe before we modify headers.
    let mut dynamic = DynamicTable::parse(patched_exe).context("reading .dynamic for output")?;

    // The existing program headers, as the parsed entries and as the bytes
    // they were parsed from — both are wanted below, and `bytes_of_slice` is
    // the one view of the other.
    let old_phdrs = exe.elf_program_headers();
    let old_pht = object::bytes_of_slice(old_phdrs);
    let phdr_entry_size = std::mem::size_of::<object::elf::ProgramHeader64<object::Endianness>>();

    // File offset where the merged segment will start. It is pinned to
    // `load_address` so that `p_vaddr - p_offset` comes out the same for the
    // merged mappings as for the executable's own — `PT_PHDR` lands inside the
    // merged region, and tools read its difference as the whole image's (see
    // `merged_load_address`). Everything between the end of the executable and
    // here is unmapped zero padding.
    let base_delta = crate::elf_reader::image_base_delta(&exe, plan.page_size);
    let seg_file_offset = plan
        .load_address
        .checked_sub(base_delta)
        .filter(|offset| *offset >= patched_exe.len() as u64)
        .with_context(|| {
            format!(
                "merged region at {:#x} would start at file offset {:#x}, inside the \
                 {:#x}-byte executable (image base delta {base_delta:#x})",
                plan.load_address,
                plan.load_address.wrapping_sub(base_delta),
                patched_exe.len()
            )
        })?;

    // Build the extended merged segment: the original segment plus any table
    // the merge has to rebuild there (.dynstr/.dynsym/.gnu.version when
    // injecting new external symbols; .rela.dyn whenever PIE relocs or new
    // GLOB_DATs are added). `build_extended_segment` decides which of those
    // apply; with none of them it hands the segment back as it came, so there
    // is nothing for a second copy of that decision here to save.
    let (extended_seg, ext_info) =
        build_extended_segment(patched_exe, merged_seg, plan, &dynamic, &exe)?;

    // The merged region is described by up to four PT_LOADs rather than one
    // read-write-execute mapping: the code and trampolines, then the merged
    // constants, then everything ld.so writes to at startup, then the rebuilt
    // symbol/relocation tables and the new program header table. `layout`
    // page-aligned the boundaries so each mapping starts on a page, and
    // `seg_file_offset` and `plan.load_address` are both page-aligned, which
    // keeps p_offset and p_vaddr congruent modulo the page size for all of
    // them.
    //
    // Each element is the start offset of a mapping within the region, with
    // the flags that mapping gets; a mapping runs to the next one's start, or
    // to the end of the region.
    let mut boundaries: Vec<(u64, u32)> = Vec::with_capacity(4);
    if plan.exec_size > 0 {
        boundaries.push((0, (PF_R | PF_X).0));
    }
    if plan.rodata_end > plan.exec_size {
        boundaries.push((plan.exec_size, PF_R.0));
    }
    if plan.writable_end > plan.rodata_end {
        boundaries.push((plan.rodata_end, (PF_R | PF_W).0));
    }
    boundaries.push((plan.writable_end, PF_R.0));

    // The merged TLS block replaces the executable's PT_TLS, or is a new one
    // when it had none.
    let old_tls = old_phdrs
        .iter()
        .position(|phdr| phdr.p_type(endian) == PT_TLS);
    let adds_tls = plan.tls.is_some() && old_tls.is_none();

    // Calculate sizes for embedding PHT within the new PT_LOAD segments.
    let new_phnum = old_phdrs.len() + boundaries.len() + usize::from(adds_tls);
    let pht_size = (new_phnum * phdr_entry_size) as u64;

    // PHT will be placed at the end of the extended segment, aligned to 8 bytes.
    // This makes it part of the new PT_LOAD's mapped memory.
    let pht_offset_in_seg = align_up(extended_seg.len() as u64, 8);
    let pht_file_offset = seg_file_offset + pht_offset_in_seg;
    let pht_vaddr = plan.load_address + pht_offset_in_seg;

    // Total size of the extended segment including PHT
    let total_seg_size = pht_offset_in_seg + pht_size;

    // Now that the region's total size is known, turn the boundaries into the
    // mappings themselves. Doing it here is what keeps "a mapping ends where
    // the next one starts" in one place: both the program headers below and
    // the section headers further down walk the mappings, and each used to
    // re-derive the end of one from the start of the next.
    let regions: Vec<MergedRegion> = boundaries
        .iter()
        .enumerate()
        .map(|(i, &(start, flags))| {
            let end = boundaries.get(i + 1).map_or(total_seg_size, |&(n, _)| n);
            MergedRegion {
                range: start..end,
                flags,
            }
        })
        .collect();

    // Build the output buffer.
    let total_file_size = seg_file_offset + total_seg_size;
    let mut out = vec![0u8; total_file_size as usize];

    // Copy patched exe bytes.
    out[..patched_exe.len()].copy_from_slice(patched_exe);
    // Copy extended merged segment.
    let seg_start = seg_file_offset as usize;
    let seg_end = seg_start + extended_seg.len();
    out[seg_start..seg_end].copy_from_slice(&extended_seg);

    // Build the new PHT at its location within the segment.
    let pht_start = pht_file_offset as usize;

    // The old entries go over byte for byte; only PT_PHDR changes, to describe
    // the table in its new home.
    out[pht_start..pht_start + old_pht.len()].copy_from_slice(old_pht);
    let mut written = old_pht.len();

    if let Some(i) = old_phdrs
        .iter()
        .position(|phdr| phdr.p_type(endian) == PT_PHDR)
    {
        let dst = pht_start + i * phdr_entry_size;
        write_u64_le(&mut out, dst + 8, pht_file_offset); // p_offset
        write_u64_le(&mut out, dst + 16, pht_vaddr); // p_vaddr
        write_u64_le(&mut out, dst + 24, pht_vaddr); // p_paddr
        write_u64_le(&mut out, dst + 32, pht_size); // p_filesz
        write_u64_le(&mut out, dst + 40, pht_size); // p_memsz
    }

    // Write one PT_LOAD per mapping of the merged region. The last one runs to
    // the end of the region, so it is the one that covers the PHT.
    for region in &regions {
        let start = region.range.start;
        let size = region.size();
        let dst = pht_start + written;
        write_u32_le(&mut out, dst, PT_LOAD.0);
        write_u32_le(&mut out, dst + 4, region.flags);
        write_u64_le(&mut out, dst + 8, seg_file_offset + start);
        write_u64_le(&mut out, dst + 16, plan.load_address + start);
        write_u64_le(&mut out, dst + 24, plan.load_address + start); // p_paddr = p_vaddr
        write_u64_le(&mut out, dst + 32, size);
        write_u64_le(&mut out, dst + 40, size);
        write_u64_le(&mut out, dst + 48, plan.page_size);
        written += phdr_entry_size;
    }

    if let Some(tls) = &plan.tls {
        let dst = match old_tls {
            Some(i) => pht_start + i * phdr_entry_size,
            None => {
                written += phdr_entry_size;
                pht_start + written - phdr_entry_size
            }
        };
        write_u32_le(&mut out, dst, PT_TLS.0);
        write_u32_le(&mut out, dst + 4, PF_R.0);
        write_u64_le(
            &mut out,
            dst + 8,
            seg_file_offset + (tls.vaddr - plan.load_address),
        );
        write_u64_le(&mut out, dst + 16, tls.vaddr);
        write_u64_le(&mut out, dst + 24, tls.vaddr);
        write_u64_le(&mut out, dst + 32, tls.block.image.len() as u64);
        write_u64_le(&mut out, dst + 40, tls.block.memsz);
        write_u64_le(&mut out, dst + 48, tls.block.align);
    }
    debug_assert_eq!(written, new_phnum * phdr_entry_size);

    // Update ELF header: e_phoff and e_phnum.
    write_u64_le(&mut out, 32, pht_file_offset);
    write_u16_le(&mut out, 56, new_phnum as u16);

    // Update .dynamic entries for any sections we relocated into the merged
    // segment. Each update writes only the d_val field (offset +8 from the
    // entry start); d_tag is untouched.
    apply_extension_info(&mut out, &dynamic, &ext_info);

    // Point DT_PREINIT_ARRAY/DT_FINI_ARRAY at our arrays and add a DT_NEEDED
    // entry per inherited soname.
    if plan.init_fini.is_some() || !plan.add_needed.is_empty() {
        update_dynamic_entries(&mut out, plan, &mut dynamic, &ext_info)?;
    }

    // Everything above describes the merge to the dynamic loader, which reads
    // PT_DYNAMIC. Now describe it to everything that reads section headers.
    rewrite_section_headers(&mut out, plan, &ext_info, seg_file_offset, &regions)?;

    install(dest, &out)
}

/// Where the merged binary goes, and what it has to pass on the way.
pub struct Destination<'a> {
    /// The executable that was merged. Never written; its mode (and owner,
    /// where allowed) is what the output is given.
    pub input: &'a std::path::Path,
    /// Where the merged binary is put.
    pub output: &'a std::path::Path,
    /// Ask the executable's loader to resolve the merge (`--verify`) before
    /// it is put at `output`.
    pub verify: bool,
}

/// One mapping of the merged region: the bytes it covers as offsets from the
/// start of the region, and the `p_flags` it is mapped with.
///
/// `layout` page-aligned the boundaries between them, so each mapping starts
/// on a page; the program headers describe them to the loader and a section
/// header is emitted per mapping for everything that reads those instead.
struct MergedRegion {
    range: std::ops::Range<u64>,
    flags: u32,
}

impl MergedRegion {
    fn size(&self) -> u64 {
        self.range.end - self.range.start
    }
}

/// Put `bytes` at `dest.output` by writing a temporary file beside it and
/// renaming that over the top.
///
/// Writing straight to the path — `fs::write`, which truncates before it
/// writes — means a write that fails partway leaves whatever was there
/// destroyed. Merging `test/grep` under `ulimit -f 500` turned the 198K fixture
/// into 500K of garbage that no longer parsed as ELF. A rename, by contrast,
/// either happened or did not: the path holds the merge or exactly what it held
/// before. That is also what lets `--verify` refuse a merge after it has been
/// written: the temporary file is what the loader is pointed at, and a merge it
/// rejects never reaches the output path at all.
///
/// It also leaves a copy that something is *running* alone, since the old inode
/// stays alive as long as it is mapped instead of having the pages a live
/// process executes from rewritten underneath it.
fn install(dest: &Destination, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

    // A symlink only names the file; what is written belongs to the file at
    // the end of it, not to the link, so that is what the rename has to
    // replace — and the temporary file has to be created in *that* file's
    // directory, because a rename cannot cross filesystems. A path that does
    // not exist yet is the output's own.
    let target = dest
        .output
        .canonicalize()
        .unwrap_or_else(|_| dest.output.to_owned());
    let dir = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    };
    let (temp, mut file) = create_temp_beside(dir, &target)?;
    let written = (|| -> Result<()> {
        file.write_all(bytes)
            .with_context(|| format!("writing {}", temp.display()))?;

        // Carry over the input's mode, and its owner and group where we are
        // allowed to. A fresh file is 0o600 and owned by whoever ran `solder`, so without
        // this the merge would narrow who can run the executable and, under
        // `sudo`, hand it to root. Owner-execute is added in case the input
        // somehow lacked it; the mode is otherwise left exactly as it was,
        // setuid and setgid bits included — widening a 0o700 binary to
        // world-executable is not the merge's business either.
        //
        // Both go through the open descriptor rather than through `temp`. The
        // name is predictable (see `create_temp_beside`), so when the directory
        // is writable by someone other than the user running `solder` — a
        // merge under `sudo` of a binary in a staging directory the invoking
        // user owns — a path-based `chown`/`chmod` here is theirs to redirect:
        // unlink the temporary file and put a link to a file of their choosing
        // under the same name, and the mode this applies, setuid bit included,
        // lands on that file instead. A descriptor cannot be substituted that
        // way; it still names the file `create_temp_beside` created.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let metadata = std::fs::metadata(dest.input).ok();
            if let Some(m) = metadata.as_ref() {
                // Only root may give a file away, so a failure here is the
                // ordinary case of merging a file you own. This has to come
                // first: `chown` clears the setuid and setgid bits.
                let _ = std::os::unix::fs::fchown(&file, Some(m.uid()), Some(m.gid()));
            }
            let mode = metadata
                .as_ref()
                .map_or(0o755, |m| m.permissions().mode() & 0o7777)
                | 0o100;
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("setting the mode of {}", temp.display()))?;
        }

        // The merged binary is worth more than the few milliseconds: a rename
        // over unflushed data can leave the path naming a file of zeroes after
        // a crash, which is the failure this function exists to rule out.
        file.sync_all()
            .with_context(|| format!("flushing {}", temp.display()))?;
        drop(file);

        if dest.verify {
            crate::verify::check(&temp, dest.output, bytes)?;
        }

        std::fs::rename(&temp, &target)
            .with_context(|| format!("moving {} to {}", temp.display(), target.display()))
    })();

    if written.is_err() {
        // The rename never happened, so the temporary file is ours to remove.
        let _ = std::fs::remove_file(&temp);
    }
    written
}

/// Create a file for `target`'s replacement in `dir`, returning its path and an
/// open handle. The name is hidden and carries the pid so two `solder` runs over
/// the same directory cannot collide.
///
/// It is created 0o600 rather than at the default 0o666-minus-umask, which is
/// world-readable almost everywhere: between here and the `chmod` in
/// [`install`] the file holds the whole merged binary, and a 0o700 input's
/// bytes are not for anyone who happens to look in the directory. `install`
/// widens it to the input's own mode before the rename, so what the merged
/// executable ends up readable by is unaffected.
fn create_temp_beside(
    dir: &std::path::Path,
    target: &std::path::Path,
) -> Result<(std::path::PathBuf, std::fs::File)> {
    use std::ffi::OsString;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let stem = target
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("solder.out"));
    for attempt in 0..16u32 {
        let mut name = OsString::from(".");
        name.push(stem);
        name.push(format!(".solder.{}.{attempt}", std::process::id()));
        let candidate = dir.join(name);
        match options.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "creating {} to write the merged output to",
                        candidate.display()
                    )
                });
            }
        }
    }
    bail!(
        "no free temporary file name for the merged output in {}",
        dir.display()
    )
}

/// Make the section header table describe the merged binary.
///
/// The merge moves `.dynstr`, `.dynsym`, `.gnu.version`, `.rela.dyn` and the
/// init/fini arrays into the merged region (rebuilt larger) and repoints the
/// matching `DT_*` tags at the new copies, but their section headers kept
/// describing the pre-merge file. Everything that reads section headers instead
/// of `PT_DYNAMIC` — and that is every binutils tool, plus gdb and patchelf —
/// therefore saw the executable as it was before the merge: the old relocation
/// and symbol tables, the destructor list the executable had on its own, and no
/// trace at all of the merged code and data.
///
/// `solder` is itself one of those readers: `read_dynsym_tables` takes the
/// `.dynsym` and `.gnu.version` sizes from their section headers, because
/// `.dynamic` has no tag that gives them. Left stale, a second merge over an
/// already-merged executable copied only as many symbols as the *first* merge
/// started with, dropping the ones it had injected while the `GLOB_DAT`
/// relocations still referenced them by index.
///
/// So: repoint the headers of the rebuilt sections, add one covering each
/// mapping of the merged region, add one for each rebuilt init/fini array the
/// executable had no header for, and write a fresh section header table and
/// `.shstrtab` at the end of the file.
fn rewrite_section_headers(
    out: &mut Vec<u8>,
    plan: &MergePlan,
    ext: &ExtensionInfo,
    seg_file_offset: u64,
    regions: &[MergedRegion],
) -> Result<()> {
    use object::elf::{PF_W, PF_X, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_PROGBITS};

    // An executable whose section header table was already stripped has nothing
    // to keep in sync; the loader never needed it.
    let Some(table) = SectionTable::parse(out)? else {
        return Ok(());
    };

    let mut shdrs = out[table.byte_range()].to_vec();
    let shstrtab_hdr = table.shstrndx * SHDR_SIZE;
    let shstrtab = table.shstrtab();
    let names_at = shstrtab.offset as usize;
    let mut names = out[names_at..names_at + shstrtab.size as usize].to_vec();

    // The preinit and fini arrays are rebuilt in the merged region as well,
    // and `update_dynamic_entries` repoints their `DT_*` pairs at the copies
    // there. Their sections move with them for the same reason the tables do:
    // `.fini_array` left behind went on claiming the executable's own
    // single-entry array, inside the range `PT_GNU_RELRO` covers, while the
    // loader ran a longer array somewhere else — so `readelf -x .fini_array`
    // on a merged binary printed the pre-merge destructor list and nothing in
    // the section table named the destructors the merge had just added.
    //
    // An array the merge did not rebuild is left alone, matching
    // `update_dynamic_entries`: with no entries there is no copy to point at.
    let rebuilt_arrays: Vec<(InitFiniKind, u64, u64)> = plan
        .init_fini
        .iter()
        .flat_map(|init_fini| init_fini.arrays())
        .filter(|(_, array)| !array.entries.is_empty())
        .map(|(kind, array)| (kind, array.vaddr, array.size()))
        .collect();

    // File offset of a merged-region address, which is where every rebuilt
    // section and every array above now lives.
    let offset_of = |vaddr: u64| seg_file_offset + (vaddr - plan.load_address);

    // Repoint the sections the merge rebuilt. A *table* the executable does not
    // have a header for is skipped: nothing described the old copy either, and
    // the merge did not invent it. The arrays are the other way round — see
    // below.
    let rebuilt = ext.rebuilt_sections.iter().copied().chain(
        rebuilt_arrays
            .iter()
            .map(|&(kind, vaddr, size)| (kind.section(), vaddr, size)),
    );
    for (section, vaddr, size) in rebuilt {
        let Some(header) = table.by_name(section) else {
            continue;
        };
        let base = header.index * SHDR_SIZE;
        write_u64_le(&mut shdrs, base + SH_ADDR, vaddr);
        write_u64_le(&mut shdrs, base + SH_OFFSET, offset_of(vaddr));
        write_u64_le(&mut shdrs, base + SH_SIZE, size);
    }

    // One section per mapping of the merged region, so tools that rebuild a
    // file from its sections (`strip`, `objcopy`) carry the merged code and
    // data along instead of dropping everything no section claimed. The last
    // mapping is skipped: it holds the rebuilt tables repointed above plus the
    // program header table, which no section describes in a linker's output
    // either.
    let append_name = |names: &mut Vec<u8>, s: &str| -> u32 {
        let offset = names.len() as u32;
        names.extend_from_slice(s.as_bytes());
        names.push(0);
        offset
    };
    let mut added = 0usize;
    // Which section index each of those mappings got, for the symbols below.
    let mut region_sections: Vec<(std::ops::Range<u64>, u16)> = Vec::new();
    for region in &regions[..regions.len().saturating_sub(1)] {
        region_sections.push((region.range.clone(), (table.sections.len() + added) as u16));
        let (name, sh_flags) = if region.flags & PF_X.0 != 0 {
            (".solder.text", (SHF_ALLOC | SHF_EXECINSTR).0)
        } else if region.flags & PF_W.0 != 0 {
            (".solder.data", (SHF_ALLOC | SHF_WRITE).0)
        } else {
            (".solder.rodata", SHF_ALLOC.0)
        };
        let name_off = append_name(&mut names, name);

        let mut shdr = [0u8; SHDR_SIZE];
        write_u32_le(&mut shdr, SH_NAME, name_off);
        write_u32_le(&mut shdr, SH_TYPE, SHT_PROGBITS.0);
        write_u64_le(&mut shdr, SH_FLAGS, sh_flags);
        write_u64_le(&mut shdr, SH_ADDR, plan.load_address + region.range.start);
        write_u64_le(&mut shdr, SH_OFFSET, seg_file_offset + region.range.start);
        write_u64_le(&mut shdr, SH_SIZE, region.size());
        write_u64_le(&mut shdr, SH_ADDRALIGN, plan.page_size);
        shdrs.extend_from_slice(&shdr);
        added += 1;
    }

    // An array the merge rebuilt that the executable had no header for needs
    // one added rather than repointed, and `.preinit_array` is that for
    // essentially every executable: the merge is what introduces the preinit
    // array, so a linker had no reason to emit a header for it. Left out, the
    // merged binary carried a live `DT_PREINIT_ARRAY` naming the merged
    // libraries' constructors while the section table said nothing about them
    // — `readelf -x .preinit_array` answered "does not exist", and the only
    // header covering those bytes was `.solder.data`, which describes them as
    // untyped `SHT_PROGBITS`. That is the same gap repointing `.fini_array`
    // closed for the destructors, and the constructors still had it.
    for &(kind, vaddr, size) in &rebuilt_arrays {
        if table.by_name(kind.section()).is_some() {
            continue;
        }
        let name_off = append_name(&mut names, kind.section());

        let mut shdr = [0u8; SHDR_SIZE];
        write_u32_le(&mut shdr, SH_NAME, name_off);
        write_u32_le(&mut shdr, SH_TYPE, kind.section_type());
        // `SHF_ALLOC | SHF_WRITE` is what a linker gives these arrays, and it
        // is what the merged region's writable run actually is: the array sits
        // there because `ld.so` rebases each entry before calling it.
        write_u64_le(&mut shdr, SH_FLAGS, (SHF_ALLOC | SHF_WRITE).0);
        write_u64_le(&mut shdr, SH_ADDR, vaddr);
        write_u64_le(&mut shdr, SH_OFFSET, offset_of(vaddr));
        write_u64_le(&mut shdr, SH_SIZE, size);
        write_u64_le(&mut shdr, SH_ADDRALIGN, ARRAY_ENTRY_SIZE);
        write_u64_le(&mut shdr, SH_ENTSIZE, ARRAY_ENTRY_SIZE);
        shdrs.extend_from_slice(&shdr);
        added += 1;
    }

    // Name the merged code and data in `.symtab`, the way a static link would
    // have, so `gdb`, `perf` and `nm` see functions in `.solder.text` instead
    // of one anonymous run of bytes.
    added += write_symbol_table(
        out,
        &mut shdrs,
        &mut names,
        &table,
        &merged_symbols(plan, &region_sections),
    )?;

    // Lay the rebuilt `.shstrtab` and section header table past the last
    // PT_LOAD, where a linker puts them: neither is mapped at runtime.
    let names_offset = out.len() as u64;
    write_u64_le(&mut shdrs, shstrtab_hdr + SH_OFFSET, names_offset);
    write_u64_le(&mut shdrs, shstrtab_hdr + SH_SIZE, names.len() as u64);
    out.extend_from_slice(&names);
    pad_to(out, 8);
    let new_shoff = out.len() as u64;
    out.extend_from_slice(&shdrs);

    write_u64_le(out, 0x28, new_shoff);
    write_u16_le(out, 0x3c, (table.sections.len() + added) as u16);
    Ok(())
}

/// `STB_LOCAL` binding, `st_info`'s high nibble.
const STB_LOCAL: u8 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STT_FILE: u8 = 4;
/// `SHN_ABS`: the `st_shndx` of a symbol no section holds, as `STT_FILE` is.
const SHN_ABS: u16 = 0xfff1;
/// What the `STT_FILE` ahead of the trampolines is called: `solder` wrote
/// them, no library did.
const TRAMPOLINE_FILE: &str = "solder";
/// Suffix of a trampoline's symbol, after the `foo@plt` binutils gives the PLT
/// entry that does the same job in a linker's output.
const TRAMPOLINE_SUFFIX: &str = "@solder.plt";

/// A `.symtab` entry the merge adds, before its name has an offset.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MergedSymbol {
    name: String,
    info: u8,
    shndx: u16,
    value: u64,
    size: u64,
}

/// The `.symtab` entries naming what the merge put in the merged region: per
/// library, an `STT_FILE` with the library's file name followed by one
/// `STT_FUNC` per code unit and one `STT_OBJECT` per data unit, then the
/// trampolines under an `STT_FILE` of their own.
///
/// Every one of them is `STB_LOCAL`. They describe code only the merged region
/// calls, and nothing may bind to it from outside — `.symtab` is never read by
/// the loader anyway — and two merged libraries that both define a static
/// `init` would otherwise look like a duplicate definition to every tool.
///
/// `region_sections` maps the merged region's mappings, as offsets from its
/// start, to the `.solder.*` section that covers each. A unit outside all of
/// them has no section to be relative to and is left unnamed; layout never
/// puts one there.
fn merged_symbols(
    plan: &MergePlan,
    region_sections: &[(std::ops::Range<u64>, u16)],
) -> Vec<MergedSymbol> {
    let section_of = |vaddr: u64| {
        let offset = vaddr.checked_sub(plan.load_address)?;
        region_sections
            .iter()
            .find(|(range, _)| range.contains(&offset))
            .map(|&(_, index)| index)
    };

    // Libraries in the order their first unit was laid out, so the table
    // reads in the same order as `.solder.text`.
    let mut libs: Vec<&std::path::Path> = Vec::new();
    for au in &plan.units {
        if !libs.contains(&au.unit.source_lib.as_path()) {
            libs.push(&au.unit.source_lib);
        }
    }

    let file_symbol = |name: String| MergedSymbol {
        name,
        info: (STB_LOCAL << 4) | STT_FILE,
        shndx: SHN_ABS,
        value: 0,
        size: 0,
    };

    let mut symbols = Vec::new();
    for lib in libs {
        let units: Vec<MergedSymbol> = plan
            .units
            .iter()
            .filter(|au| au.unit.source_lib == lib)
            .filter_map(|au| {
                let kind = match au.unit.section_kind {
                    crate::types::SectionKind::Text => STT_FUNC,
                    _ => STT_OBJECT,
                };
                Some(MergedSymbol {
                    name: au.unit.name.clone(),
                    info: (STB_LOCAL << 4) | kind,
                    shndx: section_of(au.assigned_vaddr)?,
                    value: au.assigned_vaddr,
                    size: au.unit.bytes.len() as u64,
                })
            })
            .collect();
        if units.is_empty() {
            continue;
        }
        let file = lib.file_name().unwrap_or(lib.as_os_str());
        symbols.push(file_symbol(file.to_string_lossy().into_owned()));
        symbols.extend(units);
    }

    let stubs: Vec<MergedSymbol> = plan
        .trampoline_stubs
        .iter()
        .filter_map(|stub| {
            Some(MergedSymbol {
                name: format!("{}{TRAMPOLINE_SUFFIX}", stub.symbol_name),
                info: (STB_LOCAL << 4) | STT_FUNC,
                shndx: section_of(stub.vaddr)?,
                value: stub.vaddr,
                size: plan.arch.trampoline.len,
            })
        })
        .collect();
    if !stubs.is_empty() {
        symbols.push(file_symbol(TRAMPOLINE_FILE.to_owned()));
        symbols.extend(stubs);
    }
    symbols
}

/// A `.symtab` and the `.strtab` its names are in, as bytes, with the index
/// of its first non-local symbol (its `sh_info`).
struct SymbolTable {
    symbols: Vec<u8>,
    strings: Vec<u8>,
    first_global: u32,
}

/// Build the `.symtab` holding `new`, keeping every entry of `old` — the
/// executable's own table and its `.strtab`, with its `sh_info` — when it had
/// one.
///
/// The ELF rule is that all locals precede all globals, with `sh_info` the
/// index of the first global. The new symbols are all local, so they go after
/// the old locals and before the old globals, which therefore move. Nothing
/// in an executable refers to `.symtab` indices — its relocations are in
/// `.rela.dyn`/`.rela.plt` and index `.dynsym` — so that renumbering is safe.
/// The old strings stay at their offsets, so their `st_name`s stay valid; the
/// new names are appended after them.
fn build_symbol_table(old: Option<(&[u8], &[u8], usize)>, new: &[MergedSymbol]) -> SymbolTable {
    let (old_symbols, mut strings, first_global) = match old {
        Some((symbols, strings, first_global)) => (symbols, strings.to_vec(), first_global),
        // A fresh table starts with the null symbol, and its strings with the
        // empty name that symbol has.
        None => (&[0u8; SYM_ENTRY_SIZE][..], vec![0], 1),
    };
    let split = first_global * SYM_ENTRY_SIZE;

    let mut symbols = Vec::with_capacity(old_symbols.len() + new.len() * SYM_ENTRY_SIZE);
    symbols.extend_from_slice(&old_symbols[..split]);
    for sym in new {
        let name = strings.len() as u32;
        strings.extend_from_slice(sym.name.as_bytes());
        strings.push(0);

        let mut entry = [0u8; SYM_ENTRY_SIZE];
        write_u32_le(&mut entry, 0, name);
        entry[4] = sym.info;
        entry[5] = 0; // st_other: STV_DEFAULT
        write_u16_le(&mut entry, 6, sym.shndx);
        write_u64_le(&mut entry, 8, sym.value);
        write_u64_le(&mut entry, 16, sym.size);
        symbols.extend_from_slice(&entry);
    }
    symbols.extend_from_slice(&old_symbols[split..]);

    SymbolTable {
        symbols,
        strings,
        first_global: (first_global + new.len()) as u32,
    }
}

/// The executable's own `.symtab`, as `write_symbol_table` extends it.
struct ExistingSymtab<'a> {
    /// Its section header's index.
    index: usize,
    /// Index of its `.strtab`, its `sh_link`.
    strtab_index: usize,
    symbols: &'a [u8],
    strings: &'a [u8],
    /// Its `sh_info`.
    first_global: usize,
}

/// Find the executable's own `.symtab`. `Ok(None)` when it has none, and an
/// error for one too malformed to extend — including one whose strings share
/// `.shstrtab` or `.dynstr`, both of which the merge rebuilds on their own.
fn existing_symbol_table<'a>(
    out: &'a [u8],
    shdrs: &[u8],
    table: &SectionTable,
) -> Result<Option<ExistingSymtab<'a>>> {
    use crate::elf_reader::SH_INFO;
    const SH_LINK: usize = 40;

    let read_u32 = |at: usize| u32::from_le_bytes(shdrs[at..at + 4].try_into().expect("4 bytes"));
    let Some(index) = (0..table.sections.len())
        .find(|i| read_u32(i * SHDR_SIZE + SH_TYPE) == object::elf::SHT_SYMTAB.0)
    else {
        return Ok(None);
    };
    let strtab_index = read_u32(index * SHDR_SIZE + SH_LINK) as usize;
    let first_global = read_u32(index * SHDR_SIZE + SH_INFO) as usize;

    let bytes_of = |header: &crate::elf_reader::SectionHeader| {
        let start = header.offset as usize;
        out.get(start..start.checked_add(header.size as usize)?)
    };
    let symbols = bytes_of(&table.sections[index])
        .filter(|s| s.len() % SYM_ENTRY_SIZE == 0 && first_global * SYM_ENTRY_SIZE <= s.len())
        .filter(|_| first_global >= 1)
        .context("its entries are not a whole number of symbols, or sh_info is out of range")?;
    let strings = table
        .sections
        .get(strtab_index)
        .filter(|s| strtab_index != 0 && strtab_index != table.shstrndx && s.name != ".dynstr")
        .and_then(bytes_of)
        .context("its sh_link does not name a .strtab of its own")?;
    Ok(Some(ExistingSymtab {
        index,
        strtab_index,
        symbols,
        strings,
        first_global,
    }))
}

/// Write `.symtab`/`.strtab` naming `symbols` at the end of `out`, and make the
/// section header table describe them: the executable's own pair is repointed
/// at the rebuilt copies, which keep all of its entries, or a fresh pair is
/// added to `shdrs` when it had none — which is the usual case, as a stripped
/// executable keeps its section headers but not its symbols. Neither is
/// mapped. Returns how many headers were added.
fn write_symbol_table(
    out: &mut Vec<u8>,
    shdrs: &mut Vec<u8>,
    names: &mut Vec<u8>,
    table: &SectionTable,
    symbols: &[MergedSymbol],
) -> Result<usize> {
    use crate::elf_reader::SH_INFO;
    use object::elf::{SHT_STRTAB, SHT_SYMTAB};
    const SH_LINK: usize = 40;

    if symbols.is_empty() {
        return Ok(0);
    }
    // A broken table of the executable's own is left exactly as it was: better
    // the merged code unnamed than the executable's symbols dropped.
    let existing = match existing_symbol_table(out, shdrs, table) {
        Ok(existing) => existing,
        Err(e) => {
            tracing::warn!(
                "not naming the merged code: the executable's .symtab is unusable: {e:#}"
            );
            return Ok(0);
        }
    };
    let built = build_symbol_table(
        existing
            .as_ref()
            .map(|old| (old.symbols, old.strings, old.first_global)),
        symbols,
    );

    let mut added = 0;
    let header_count = shdrs.len() / SHDR_SIZE;
    let (symtab_index, strtab_index) = match existing {
        Some(old) => (old.index, old.strtab_index),
        None => {
            // Two fresh headers at the end; only the fields a header of each
            // kind needs beyond the zeroes are filled in below.
            for name in [".symtab", ".strtab"] {
                let mut shdr = [0u8; SHDR_SIZE];
                let name_off = names.len() as u32;
                names.extend_from_slice(name.as_bytes());
                names.push(0);
                write_u32_le(&mut shdr, SH_NAME, name_off);
                shdrs.extend_from_slice(&shdr);
                added += 1;
            }
            (header_count, header_count + 1)
        }
    };

    pad_to(out, 8);
    let symtab_offset = out.len() as u64;
    out.extend_from_slice(&built.symbols);
    let strtab_offset = out.len() as u64;
    out.extend_from_slice(&built.strings);

    let sym = symtab_index * SHDR_SIZE;
    write_u32_le(shdrs, sym + SH_TYPE, SHT_SYMTAB.0);
    write_u64_le(shdrs, sym + SH_OFFSET, symtab_offset);
    write_u64_le(shdrs, sym + SH_SIZE, built.symbols.len() as u64);
    write_u32_le(shdrs, sym + SH_LINK, strtab_index as u32);
    write_u32_le(shdrs, sym + SH_INFO, built.first_global);
    write_u64_le(shdrs, sym + SH_ADDRALIGN, 8);
    write_u64_le(shdrs, sym + SH_ENTSIZE, SYM_ENTRY_SIZE as u64);

    let str_ = strtab_index * SHDR_SIZE;
    write_u32_le(shdrs, str_ + SH_TYPE, SHT_STRTAB.0);
    write_u64_le(shdrs, str_ + SH_OFFSET, strtab_offset);
    write_u64_le(shdrs, str_ + SH_SIZE, built.strings.len() as u64);
    write_u64_le(shdrs, str_ + SH_ADDRALIGN, 1);
    Ok(added)
}

/// Fail before writing anything if a slot the dynamic loader has to write at
/// startup landed outside the writable run of the merged region.
///
/// Only one of the merged region's mappings is writable, so a layout that puts
/// an `R_X86_64_RELATIVE` target or a `GLOB_DAT` GOT slot among the code or
/// among the read-only constants would make ld.so fault while relocating.
/// Refusing to emit such a binary beats shipping one that cannot start.
///
/// `plan.load_address` sits past the end of every original `PT_LOAD`, so any
/// target at or above it belongs to the merged region; the ones below it are
/// slots in the executable's own GOT, which keep whatever permissions the
/// executable already gave them.
fn check_runtime_writes_are_writable(plan: &MergePlan) -> Result<()> {
    let writable = plan.load_address + plan.rodata_end..plan.load_address + plan.writable_end;
    let misplaced = |vaddr: u64| vaddr >= plan.load_address && !writable.contains(&vaddr);

    let slots = plan
        .relative_relocs
        .iter()
        .map(|r| ("R_X86_64_RELATIVE target", r.vaddr, String::new()))
        .chain(
            plan.got_imports
                .iter()
                .map(|g| ("GOT slot", g.got_vaddr, format!(" for '{}'", g.name))),
        )
        .chain(
            plan.tls
                .iter()
                .flat_map(|tls| &tls.relocs)
                .map(|r| ("copied TLS slot", r.vaddr, String::new())),
        );
    for (what, vaddr, which) in slots {
        if misplaced(vaddr) {
            bail!(
                "{what}{which} at 0x{vaddr:x} falls outside the writable part of the \
                 merged segment (0x{:x}..0x{:x}); ld.so cannot write it",
                writable.start,
                writable.end
            );
        }
    }

    Ok(())
}

fn write_u64_le(buf: &mut [u8], offset: usize, val: u64) {
    buf[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
}

fn write_u32_le(buf: &mut [u8], offset: usize, val: u32) {
    buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u16_le(buf: &mut [u8], offset: usize, val: u16) {
    buf[offset..offset + 2].copy_from_slice(&val.to_le_bytes());
}

/// Name of `.dynsym` entry `index`, resolved through `.dynstr`. `None` for an
/// entry whose `st_name` is out of range or names the empty string, neither of
/// which identifies a symbol.
fn symbol_name<'s>(dynsym: &[u8], dynstr: &'s [u8], index: usize) -> Option<&'s str> {
    let at = index * SYM_ENTRY_SIZE;
    let st_name = u32::from_le_bytes(dynsym.get(at..at + 4)?.try_into().expect("4 bytes"));
    crate::elf_reader::cstr_at(dynstr, st_name as usize).filter(|name| !name.is_empty())
}

/// Size of an Elf64_Rela entry
const RELA_ENTRY_SIZE: usize = 24;

/// What `build_extended_segment` rebuilt in the merged segment, as the
/// `.dynamic` edits that make the loader read the new copies.
#[derive(Debug)]
struct ExtensionInfo {
    /// VA the merged segment is loaded at, i.e. the base every offset handed
    /// to [`ExtensionInfo::rebuilt`] is relative to.
    load_address: u64,
    /// `(d_tag, new d_val)` per entry to repoint. An entry the executable does
    /// not have is skipped: there is nothing pointing at the old table either,
    /// so nothing to redirect.
    dyn_updates: Vec<(u64, u64)>,
    /// Offset into the rebuilt `.dynstr` of each `plan.add_needed` soname, in
    /// the same order, for the `DT_NEEDED` entries that reference them.
    needed_name_offsets: Vec<u32>,
    /// `(section name, vaddr, size)` for each section rebuilt in the merged
    /// region, so `rewrite_section_headers` can repoint its section header at
    /// the copy the loader will actually read.
    rebuilt_sections: Vec<(&'static str, u64, u64)>,
}

impl ExtensionInfo {
    fn new(load_address: u64) -> Self {
        Self {
            load_address,
            dyn_updates: Vec::new(),
            needed_name_offsets: Vec::new(),
            rebuilt_sections: Vec::new(),
        }
    }

    /// Record a table of `size` bytes the merge rebuilt at `offset_in_seg`:
    /// repoint the `DT_*` tag the loader reaches it through, the tag giving its
    /// size where there is one, and the section header that claims to describe
    /// it.
    ///
    /// The loader's view and the tools' view have to name the same bytes —
    /// that is the whole point of `rewrite_section_headers` — so each rebuilt
    /// table states both here, rather than adding itself to two parallel lists
    /// it can fall out of one of.
    ///
    /// `size_tag` is `None` for `.dynsym` and `.gnu.version`, neither of which
    /// has one: `DT_SYMENT` gives only the per-entry width, and there is no
    /// `DT_SYMSZ` or `DT_VERSYMSZ` at all (see `read_dynsym_tables`).
    fn rebuilt(
        &mut self,
        section: &'static str,
        addr_tag: u64,
        size_tag: Option<u64>,
        offset_in_seg: usize,
        size: usize,
    ) {
        let vaddr = self.load_address + offset_in_seg as u64;
        self.dyn_updates.push((addr_tag, vaddr));
        if let Some(size_tag) = size_tag {
            self.dyn_updates.push((size_tag, size as u64));
        }
        self.rebuilt_sections.push((section, vaddr, size as u64));
    }
}

/// Size of an Elf64_Sym entry.
const SYM_ENTRY_SIZE: usize = 24;
/// STB_GLOBAL | STT_FUNC — for the new undefined function symbols we inject.
const ST_INFO_GLOBAL_FUNC: u8 = (1 << 4) | 2;
/// STB_WEAK | STT_FUNC — for injected symbols that may legitimately stay
/// unresolved (their GOT slots then hold 0, which the code null-checks).
const ST_INFO_WEAK_FUNC: u8 = (2 << 4) | 2;

/// Build the merged segment with any extended sections appended. The result
/// always covers the existing PIE-rela extension; when `plan.got_imports` names
/// a symbol the executable's `.dynsym` lacks it also rebuilds `.dynstr`, `.dynsym`, and `.gnu.version` (placed
/// in the merged segment) and stitches new GLOB_DAT relocs into the rebuilt
/// `.rela.dyn`.
///
/// The original `.rela.dyn` layout requires that R_X86_64_RELATIVE entries come
/// first (DT_RELACOUNT bytes' worth), followed by everything else. We preserve
/// that ordering: existing RELATIVE → new RELATIVE → existing non-RELATIVE →
/// new GLOB_DAT.
fn build_extended_segment(
    patched_exe: &[u8],
    merged_seg: &[u8],
    plan: &MergePlan,
    dynamic: &DynamicTable,
    exe: &object::read::elf::ElfFile64<'_, object::Endianness>,
) -> Result<(Vec<u8>, ExtensionInfo)> {
    use goblin::elf::dynamic::{
        DT_RELA, DT_RELACOUNT, DT_RELASZ, DT_STRSZ, DT_STRTAB, DT_SYMTAB, DT_VERSYM,
    };

    let mut extended = Vec::from(merged_seg);
    let mut info = ExtensionInfo::new(plan.load_address);

    // ---- 1. Inject new external symbols (extends .dynstr / .dynsym / .gnu.version)
    //
    // We do this first so we know the final symbol indices before writing the
    // GLOB_DAT relocations into the rebuilt .rela.dyn. The new sections are
    // placed back-to-back at the end of the segment; existing strings/syms
    // are copied verbatim so that all pre-existing offsets and indices stay
    // valid for unchanged consumers (hash tables, verneed entries, etc.).

    let mut new_sym_idx_base: usize = 0;
    // Existing .dynsym name → index, for GLOB_DATs against already-present symbols.
    let mut existing_sym_idx: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    // Symbols to inject: (name, weak), one per got_imports symbol not in the
    // exe's .dynsym. A name is weak only when every slot for it is: one
    // library importing it strong is enough for ld.so to have insisted on it.
    let mut injects: Vec<(String, bool)> = Vec::new();

    if !plan.got_imports.is_empty() || !plan.add_needed.is_empty() {
        let (old_dynstr, old_dynsym, old_versym) = read_dynsym_tables(patched_exe, exe, dynamic)?;
        let old_num_syms = old_dynsym.len() / SYM_ENTRY_SIZE;
        new_sym_idx_base = old_num_syms;

        for i in 0..old_num_syms {
            if let Some(name) = symbol_name(&old_dynsym, &old_dynstr, i) {
                existing_sym_idx.entry(name.to_owned()).or_insert(i);
            }
        }

        for gi in &plan.got_imports {
            if existing_sym_idx.contains_key(&gi.name) {
                continue;
            }
            match injects.iter_mut().find(|(n, _)| n == &gi.name) {
                Some((_, weak)) => *weak &= gi.weak,
                None => injects.push((gi.name.clone(), gi.weak)),
            }
        }

        if !injects.is_empty() || !plan.add_needed.is_empty() {
            // .dynstr: copy existing bytes (preserves all existing offsets), then
            // append a NUL-terminated name per new symbol, and one per inherited
            // soname. Track the byte offset each name lands at so we can wire
            // st_name and the new DT_NEEDED values correctly.
            pad_to(&mut extended, 8);
            let dynstr_at = extended.len();
            extended.extend_from_slice(&old_dynstr);
            let append_string = |extended: &mut Vec<u8>, s: &str| -> u32 {
                let offset = extended.len() as u32 - dynstr_at as u32;
                extended.extend_from_slice(s.as_bytes());
                extended.push(0);
                offset
            };
            let mut new_name_offsets: Vec<u32> = Vec::with_capacity(injects.len());
            for (name, _) in &injects {
                new_name_offsets.push(append_string(&mut extended, name));
            }
            for soname in &plan.add_needed {
                let offset = append_string(&mut extended, soname);
                info.needed_name_offsets.push(offset);
            }
            let dynstr_size = extended.len() - dynstr_at;

            // .dynsym: copy existing entries (preserves all existing indices), then
            // append one undefined function entry per new symbol.
            pad_to(&mut extended, 8);
            let dynsym_at = extended.len();
            extended.extend_from_slice(&old_dynsym);
            for (name_off, (_, weak)) in new_name_offsets.iter().zip(&injects) {
                let mut sym = [0u8; SYM_ENTRY_SIZE];
                sym[0..4].copy_from_slice(&name_off.to_le_bytes()); // st_name
                sym[4] = if *weak {
                    ST_INFO_WEAK_FUNC
                } else {
                    ST_INFO_GLOBAL_FUNC
                }; // st_info
                sym[5] = 0; // st_other = STV_DEFAULT
                sym[6..8].copy_from_slice(&0u16.to_le_bytes()); // st_shndx = SHN_UNDEF
                // st_value (8 bytes) and st_size (8 bytes) stay zero
                extended.extend_from_slice(&sym);
            }

            // .gnu.version: copy existing u16-per-symbol array, then append one
            // VER_NDX_GLOBAL entry per new symbol. This array must stay parallel
            // to .dynsym, so its length tracks the new symbol count.
            pad_to(&mut extended, 2);
            let versym_at = extended.len();
            extended.extend_from_slice(&old_versym);
            for _ in &injects {
                extended.extend_from_slice(&VER_NDX_GLOBAL.to_le_bytes());
            }

            let dynsym_size = old_dynsym.len() + injects.len() * SYM_ENTRY_SIZE;
            let versym_size = old_versym.len() + injects.len() * 2;

            info.rebuilt(".dynstr", DT_STRTAB, Some(DT_STRSZ), dynstr_at, dynstr_size);
            info.rebuilt(".dynsym", DT_SYMTAB, None, dynsym_at, dynsym_size);
            info.rebuilt(".gnu.version", DT_VERSYM, None, versym_at, versym_size);
        }
    }

    // Final symbol index for `name`, whether pre-existing or injected.
    let sym_index_of = |name: &str| -> Option<usize> {
        existing_sym_idx.get(name).copied().or_else(|| {
            injects
                .iter()
                .position(|(n, _)| n == name)
                .map(|i| new_sym_idx_base + i)
        })
    };

    // ---- 2. Rebuild .rela.dyn (always when there's anything new to write).

    let tls_relocs = plan.tls.as_ref().map_or(&[][..], |tls| &tls.relocs);
    if !plan.relative_relocs.is_empty() || !plan.got_imports.is_empty() || !tls_relocs.is_empty() {
        let (existing_relative, existing_non_relative, old_relacount) =
            read_existing_rela_dyn(patched_exe, exe, dynamic)?;

        // New RELATIVE entries for PIE (trampolines, GOT patches, init/fini).
        let mut new_relative = Vec::with_capacity(plan.relative_relocs.len() * RELA_ENTRY_SIZE);
        for reloc in &plan.relative_relocs {
            let mut entry = [0u8; RELA_ENTRY_SIZE];
            entry[0..8].copy_from_slice(&reloc.vaddr.to_le_bytes());
            entry[8..16].copy_from_slice(&u64::from(plan.arch.reloc.relative).to_le_bytes());
            entry[16..24].copy_from_slice(&reloc.addend.to_le_bytes());
            new_relative.extend_from_slice(&entry);
        }

        // New GLOB_DAT entries: one per GOT slot in the merged segment that
        // ld.so must resolve. r_info packs the symbol index and the relocation
        // type.
        let mut new_glob_dat = Vec::new();
        for gi in &plan.got_imports {
            let sym_idx = sym_index_of(&gi.name)
                .with_context(|| format!("no .dynsym index for GLOB_DAT symbol '{}'", gi.name))?;
            let r_info: u64 = ((sym_idx as u64) << 32) | u64::from(plan.arch.reloc.glob_dat);
            let mut entry = [0u8; RELA_ENTRY_SIZE];
            entry[0..8].copy_from_slice(&gi.got_vaddr.to_le_bytes());
            entry[8..16].copy_from_slice(&r_info.to_le_bytes());
            // r_addend stays zero
            new_glob_dat.extend_from_slice(&entry);
        }

        // One TLS relocation per copied TLS slot, against the executable's own
        // module: symbol 0, so r_info is the type alone.
        let mut new_tls = Vec::with_capacity(tls_relocs.len() * RELA_ENTRY_SIZE);
        for reloc in tls_relocs {
            let mut entry = [0u8; RELA_ENTRY_SIZE];
            entry[0..8].copy_from_slice(&reloc.vaddr.to_le_bytes());
            entry[8..16].copy_from_slice(&u64::from(reloc.r_type).to_le_bytes());
            entry[16..24].copy_from_slice(&reloc.addend.to_le_bytes());
            new_tls.extend_from_slice(&entry);
        }

        pad_to(&mut extended, 8);
        let rela_at = extended.len();
        extended.extend_from_slice(&existing_relative);
        extended.extend_from_slice(&new_relative);
        extended.extend_from_slice(&existing_non_relative);
        extended.extend_from_slice(&new_glob_dat);
        extended.extend_from_slice(&new_tls);

        let total_size = existing_relative.len()
            + new_relative.len()
            + existing_non_relative.len()
            + new_glob_dat.len()
            + new_tls.len();
        let new_count = old_relacount + (plan.relative_relocs.len() as u64);

        info.rebuilt(".rela.dyn", DT_RELA, Some(DT_RELASZ), rela_at, total_size);
        // DT_RELACOUNT has no counterpart on the other tables: it is the
        // length of the RELATIVE prefix laid out above, which ld.so takes as
        // the entries needing no symbol lookup.
        info.dyn_updates.push((DT_RELACOUNT, new_count));
    }

    Ok((extended, info))
}

/// Read .dynstr, .dynsym, and .gnu.version contents from the patched exe.
/// The DT_STRTAB/DT_SYMTAB/DT_VERSYM VAs are resolved to file offsets via the
/// existing PT_LOAD segments, so this works for both ET_EXEC and PIE.
fn read_dynsym_tables(
    patched_exe: &[u8],
    exe: &object::read::elf::ElfFile64<'_, object::Endianness>,
    dynamic: &DynamicTable,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    use goblin::elf::dynamic::{DT_STRSZ, DT_STRTAB, DT_SYMTAB, DT_VERSYM};

    let strtab_va = dynamic
        .value_of(DT_STRTAB)
        .context("executable missing DT_STRTAB")?;
    let strsz = dynamic
        .value_of(DT_STRSZ)
        .context("executable missing DT_STRSZ")?;
    let symtab_va = dynamic
        .value_of(DT_SYMTAB)
        .context("executable missing DT_SYMTAB")?;
    let versym_va = dynamic
        .value_of(DT_VERSYM)
        .context("executable missing DT_VERSYM")?;

    // The .dynsym and .gnu.version sizes have to come from their section
    // headers — DT_SYMENT only gives the per-entry width, and there is no
    // DT_SYMSZ or DT_VERSYMSZ at all.
    let sections = SectionTable::parse(patched_exe)?.context(
        "executable has no usable section header table, which is the only place the \
                  .dynsym and .gnu.version sizes are recorded",
    )?;
    let size_of = |name: &str| -> Result<u64> {
        Ok(sections
            .by_name(name)
            .with_context(|| format!("{name} section header not found"))?
            .size)
    };
    let table = |what: &str, va: u64, size: u64| -> Result<Vec<u8>> {
        Ok(dynamic_table_bytes(exe, patched_exe, what, va, size)?
            .1
            .to_vec())
    };

    Ok((
        table(".dynstr (DT_STRTAB)", strtab_va, strsz)?,
        table(".dynsym (DT_SYMTAB)", symtab_va, size_of(".dynsym")?)?,
        table(
            ".gnu.version (DT_VERSYM)",
            versym_va,
            size_of(".gnu.version")?,
        )?,
    ))
}

/// Slice the existing .rela.dyn into its RELATIVE prefix and everything else,
/// returning the two halves plus the original RELATIVE count.
fn read_existing_rela_dyn(
    patched_exe: &[u8],
    exe: &object::read::elf::ElfFile64<'_, object::Endianness>,
    dynamic: &DynamicTable,
) -> Result<(Vec<u8>, Vec<u8>, u64)> {
    use goblin::elf::dynamic::{DT_RELA, DT_RELACOUNT, DT_RELASZ};

    let rela_va = dynamic
        .value_of(DT_RELA)
        .context("executable missing DT_RELA")?;
    let relasz = dynamic
        .value_of(DT_RELASZ)
        .context("executable missing DT_RELASZ")?;
    let relacount = dynamic.value_of(DT_RELACOUNT).unwrap_or(0);

    let (_, rela) = dynamic_table_bytes(exe, patched_exe, ".rela.dyn (DT_RELA)", rela_va, relasz)?;
    let (relative, rest) = usize::try_from(relacount)
        .ok()
        .and_then(|count| count.checked_mul(RELA_ENTRY_SIZE))
        .and_then(|len| rela.split_at_checked(len))
        .with_context(|| {
            format!(
                "DT_RELACOUNT ({relacount}) implies more bytes than DT_RELASZ ({relasz}) — \
                 corrupted .rela.dyn"
            )
        })?;
    Ok((relative.to_vec(), rest.to_vec(), relacount))
}

fn pad_to(buf: &mut Vec<u8>, alignment: usize) {
    while !buf.len().is_multiple_of(alignment) {
        buf.push(0);
    }
}

/// Write any updated DT_* d_val fields back into the in-memory .dynamic image.
fn apply_extension_info(out: &mut [u8], dynamic: &DynamicTable, ext: &ExtensionInfo) {
    for &(tag, val) in &ext.dyn_updates {
        dynamic.set_value(out, tag, val);
    }
}

/// Rewrite the `.dynamic` entries that the merge changes:
///   * `DT_PREINIT_ARRAY`/`DT_FINI_ARRAY` (and their sizes) to point at the
///     combined init/fini arrays in the merged segment, and
///   * one `DT_NEEDED` per soname inherited from a merged-away library.
///
/// Both kinds of update share a single cursor over the spare `.dynamic` slots,
/// since a tag that the executable does not already have can only be added by
/// pushing the `DT_NULL` terminator down.
fn update_dynamic_entries(
    out: &mut [u8],
    plan: &MergePlan,
    dynamic: &mut DynamicTable,
    ext: &ExtensionInfo,
) -> Result<()> {
    use goblin::elf::dynamic::DT_NEEDED;

    // Point each rebuilt array's DT_* pair at the merged copy, creating the
    // pair if the executable did not have one (a binary with no constructors
    // of its own has no DT_PREINIT_ARRAY to update).
    if let Some(init_fini) = &plan.init_fini {
        for (kind, array) in init_fini.arrays() {
            if array.entries.is_empty() {
                continue;
            }
            let (array_tag, size_tag) = kind.dynamic_tags();
            dynamic.set_or_append(out, array_tag, array.vaddr)?;
            dynamic.set_or_append(out, size_tag, array.size())?;
        }
    }

    // One fresh DT_NEEDED per inherited soname. These always append — an
    // existing entry would mean the executable already linked the library, in
    // which case `inherited_needed` would not have returned it.
    if !plan.add_needed.is_empty() {
        if ext.needed_name_offsets.len() != plan.add_needed.len() {
            bail!(
                "{} sonames to add to DT_NEEDED but {} were written to .dynstr — internal error",
                plan.add_needed.len(),
                ext.needed_name_offsets.len()
            );
        }
        for (soname, &name_offset) in plan.add_needed.iter().zip(&ext.needed_name_offsets) {
            dynamic
                .append(out, DT_NEEDED, name_offset as u64)
                .with_context(|| {
                    format!("adding DT_NEEDED '{soname}' inherited from a merged library")
                })?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod runtime_write_tests {
    use super::*;
    use crate::types::GotSlotImport;

    const LOAD: u64 = 0x10_0000;
    const EXEC_END: u64 = LOAD + 0x1000;
    const RODATA_END: u64 = LOAD + 0x2000;
    const WRITABLE_END: u64 = LOAD + 0x3000;

    /// An otherwise empty plan whose merged region has all three runs:
    /// read-execute, read-only and read-write, one page each.
    fn plan() -> MergePlan {
        MergePlan {
            arch: &crate::arch::X86_64,
            is_pie: true,
            page_size: crate::elf_reader::MIN_PAGE_SIZE,
            load_address: LOAD,
            exec_size: EXEC_END - LOAD,
            rodata_end: RODATA_END - LOAD,
            writable_end: WRITABLE_END - LOAD,
            units: Vec::new(),
            trampoline_stubs: Vec::new(),
            got_patches: Vec::new(),
            neutralized_relocs: Vec::new(),
            remove_needed: Vec::new(),
            add_needed: Vec::new(),
            relative_relocs: Vec::new(),
            got_imports: Vec::new(),
            init_fini: None,
            tls: None,
        }
    }

    #[test]
    fn a_rebased_pointer_in_the_writable_run_is_accepted() {
        let mut plan = plan();
        plan.relative_relocs.push(RelativeReloc {
            vaddr: RODATA_END,
            addend: 0,
        });
        plan.got_imports.push(GotSlotImport {
            got_vaddr: WRITABLE_END - 8,
            name: "memcpy".to_owned(),
            weak: false,
        });
        check_runtime_writes_are_writable(&plan).expect("the writable run is writable");
    }

    #[test]
    fn a_rebased_pointer_in_the_read_only_run_is_rejected() {
        let mut plan = plan();
        plan.relative_relocs.push(RelativeReloc {
            vaddr: RODATA_END - 8,
            addend: 0,
        });
        let err = check_runtime_writes_are_writable(&plan)
            .expect_err("ld.so would fault writing a read-only page");
        assert!(
            format!("{err}").contains("R_X86_64_RELATIVE"),
            "unhelpful error: {err}"
        );
    }

    #[test]
    fn a_got_slot_among_the_code_is_rejected() {
        let mut plan = plan();
        plan.got_imports.push(GotSlotImport {
            got_vaddr: EXEC_END - 8,
            name: "solder_absent_symbol".to_owned(),
            weak: false,
        });
        let err = check_runtime_writes_are_writable(&plan)
            .expect_err("ld.so would fault writing an executable page");
        assert!(
            format!("{err}").contains("solder_absent_symbol"),
            "unhelpful error: {err}"
        );
    }

    /// The patcher records a RELATIVE relocation for every GOT slot it
    /// pre-fills in the executable itself. Those sit below the merged region
    /// entirely, under whatever permissions the executable already had, and are
    /// none of this check's business.
    #[test]
    fn a_rebased_pointer_in_the_executable_itself_is_accepted() {
        let mut plan = plan();
        plan.relative_relocs.push(RelativeReloc {
            vaddr: LOAD - 0x100,
            addend: 0,
        });
        check_runtime_writes_are_writable(&plan).expect("the executable's own GOT is writable");
    }
}

#[cfg(test)]
mod trampoline_tests {
    use super::*;
    use crate::types::TrampolineStub;

    const LOAD: u64 = 0x40_0000;
    /// A GOT slot in the executable, below the merged region.
    const SLOT: u64 = 0x3f_ff08;

    /// A plan for `arch` whose only content is a trampoline at the start of
    /// the merged region, jumping through `slot`.
    fn plan(arch: &'static crate::arch::Arch, slot: u64) -> MergePlan {
        MergePlan {
            arch,
            is_pie: true,
            page_size: arch.max_page_size,
            load_address: LOAD,
            exec_size: arch.max_page_size,
            rodata_end: arch.max_page_size,
            writable_end: arch.max_page_size,
            units: Vec::new(),
            trampoline_stubs: vec![TrampolineStub {
                symbol_name: "memcpy".to_owned(),
                vaddr: LOAD,
                target_got_vaddr: slot,
            }],
            got_patches: Vec::new(),
            neutralized_relocs: Vec::new(),
            remove_needed: Vec::new(),
            add_needed: Vec::new(),
            relative_relocs: Vec::new(),
            got_imports: Vec::new(),
            init_fini: None,
            tls: None,
        }
    }

    /// `jmp qword ptr [rip + disp32]`, with the displacement measured from the
    /// end of the six-byte instruction.
    #[test]
    fn an_x86_64_trampoline_jumps_through_its_slot() {
        let mut plan = plan(&crate::arch::X86_64, SLOT);
        let seg = build_merged_segment(&mut plan).expect("build the segment");
        let disp = (SLOT as i64 - (LOAD + 6) as i64) as i32;
        assert_eq!(seg[..2], [0xff, 0x25]);
        assert_eq!(seg[2..6], disp.to_le_bytes());
        assert_eq!(seg[6..14], [0; 8]);
        assert!(plan.relative_relocs.is_empty(), "nothing in it is absolute");
    }

    /// An aarch64 plan gets aarch64 code. It used to get the x86-64 bytes
    /// above, which decode as an undefined instruction.
    #[test]
    fn an_aarch64_trampoline_is_aarch64_code() {
        let mut plan = plan(&crate::arch::AARCH64, SLOT);
        let seg = build_merged_segment(&mut plan).expect("build the segment");
        let expected = crate::arch::aarch64::trampoline(LOAD, SLOT).expect("encode");
        assert_eq!(seg[..crate::arch::aarch64::TRAMPOLINE_LEN], expected);
        assert!(plan.relative_relocs.is_empty(), "nothing in it is absolute");
    }

    /// A slot the stub cannot address is an error naming the symbol, not a
    /// stub that jumps through some other address.
    #[test]
    fn a_slot_out_of_reach_is_refused() {
        for arch in [&crate::arch::X86_64, &crate::arch::AARCH64] {
            let mut plan = plan(arch, LOAD + 0x1_0000_0000);
            let err = build_merged_segment(&mut plan).expect_err(arch.name);
            let err = format!("{err:#}");
            assert!(err.contains("memcpy"), "{}: {err}", arch.name);
        }
    }
}

#[cfg(test)]
mod section_header_tests {
    use super::*;
    use crate::elf_reader::MappedElf;
    use crate::layout::plan_layout;
    use crate::types::{
        ExtractedReloc, ExtractedUnit, InitFiniArrays, RelocTarget, SectionKind, UnitId,
    };
    use std::path::{Path, PathBuf};

    const GREP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/test/grep");

    fn unit(
        id: u32,
        name: &str,
        kind: SectionKind,
        len: usize,
        externals: &[&str],
    ) -> ExtractedUnit {
        ExtractedUnit {
            id: UnitId(id),
            name: name.to_owned(),
            source_lib: PathBuf::from("/nonexistent/libtest.so.1"),
            bytes: vec![0x90; len],
            section_kind: kind,
            alignment: 16,
            relocations: externals
                .iter()
                .enumerate()
                .map(|(i, sym)| ExtractedReloc {
                    offset_within_unit: (i * 8) as u64,
                    site: crate::arch::Site::Word(crate::arch::Word::Pc32),
                    addend: -4,
                    target: RelocTarget::External((*sym).to_owned()),
                })
                .collect(),
        }
    }

    /// Merge a code, a read-only and a data unit into a copy of `test/grep` and
    /// return the plan alongside the bytes that were written.
    ///
    /// `solder_absent_symbol` is not in the executable's `.dynsym`, so the
    /// writer has to rebuild `.dynstr`/`.dynsym`/`.gnu.version` to inject it —
    /// which is what moves those tables out of the sections that described them.
    fn merged_grep() -> (MergePlan, Vec<u8>) {
        let out = tempfile::NamedTempFile::new().expect("temp output");
        std::fs::copy(GREP, out.path()).expect("seed the output with the fixture");
        let plan = merge_grep_over(out.path());
        let bytes = std::fs::read(out.path()).expect("read the merged output back");
        (plan, bytes)
    }

    /// Merge the same three units over whatever copy of `test/grep` already
    /// sits at `dest`, writing the result back over it.
    fn merge_grep_over(dest: &Path) -> MergePlan {
        merge_grep_over_with(dest, InitFiniArrays::default(), &[])
    }

    /// The same merge, with the merged libraries' constructors and destructors
    /// the caller names — which is what makes the writer rebuild the init/fini
    /// arrays in the merged segment.
    fn merge_grep_over_with(
        dest: &Path,
        init_fini: InitFiniArrays,
        lib_order: &[PathBuf],
    ) -> MergePlan {
        let mapped = MappedElf::open(Path::new(GREP)).expect("open test/grep");
        merge_into(
            mapped.bytes(),
            &crate::arch::X86_64,
            &over(dest),
            init_fini,
            lib_order,
        )
    }

    /// Merge a code, a read-only and a data unit into the executable `exe`,
    /// writing the result to `dest`.
    fn merge_into(
        exe: &[u8],
        arch: &'static crate::arch::Arch,
        dest: &Destination,
        init_fini: InitFiniArrays,
        lib_order: &[PathBuf],
    ) -> MergePlan {
        let elf = object::read::elf::ElfFile64::<object::Endianness>::parse(exe)
            .expect("parse the executable");
        let units = vec![
            unit(
                0,
                "fn_a",
                SectionKind::Text,
                64,
                &["memcpy", "solder_absent_symbol"],
            ),
            unit(1, "ro_a", SectionKind::ReadOnlyData, 32, &[]),
            unit(2, "data_a", SectionKind::Data, 48, &[]),
        ];
        let rela = crate::symbol_analysis::RelaTables::read(&elf, arch).expect("the .rela tables");
        let mut plan = plan_layout(
            units,
            &elf,
            &[],
            &rela.got_slot_vas(),
            &std::collections::HashSet::new(),
            arch,
            true,
            init_fini,
            lib_order,
            Vec::new(),
            Vec::new(),
            &std::collections::HashMap::new(),
        )
        .expect("plan layout");

        let seg = build_merged_segment(&mut plan).expect("build merged segment");
        write_output(exe, &plan, &seg, dest).expect("write output");
        plan
    }

    /// Whether `solder_absent_symbol`, called from merged code through a
    /// trampoline, comes out of a merge into `test/grep` as a weak `.dynsym`
    /// entry. `weak_call` says whether every library calling it imported it
    /// weak; `strong_slot` adds a copied GOT slot some other library holds
    /// for it strong.
    fn absent_symbol_is_weak(weak_call: bool, strong_slot: bool) -> bool {
        use object::{Object, ObjectSymbol};

        let mapped = MappedElf::open(Path::new(GREP)).expect("open test/grep");
        let exe = mapped.bytes();
        let elf = object::read::elf::ElfFile64::<object::Endianness>::parse(exe)
            .expect("parse the executable");
        let arch = &crate::arch::X86_64;
        let rela = crate::symbol_analysis::RelaTables::read(&elf, arch).expect("the .rela tables");
        let weak_externals: std::collections::HashSet<String> = if weak_call {
            ["solder_absent_symbol".to_owned()].into()
        } else {
            Default::default()
        };
        let mut plan = plan_layout(
            vec![unit(
                0,
                "fn_a",
                SectionKind::Text,
                64,
                &["memcpy", "solder_absent_symbol"],
            )],
            &elf,
            &[],
            &rela.got_slot_vas(),
            &weak_externals,
            arch,
            true,
            InitFiniArrays::default(),
            &[],
            Vec::new(),
            Vec::new(),
            &std::collections::HashMap::new(),
        )
        .expect("plan layout");
        let slot = plan
            .got_imports
            .iter()
            .find(|gi| gi.name == "solder_absent_symbol")
            .expect("a fresh slot behind the trampoline")
            .clone();
        assert_eq!(slot.weak, weak_call);
        if strong_slot {
            plan.got_imports.push(crate::types::GotSlotImport {
                weak: false,
                ..slot
            });
        }

        let out = tempfile::NamedTempFile::new().expect("temp output");
        let seg = build_merged_segment(&mut plan).expect("build merged segment");
        write_output(exe, &plan, &seg, &over(out.path())).expect("write output");
        let bytes = std::fs::read(out.path()).expect("read the merged output back");
        let merged = object::read::elf::ElfFile64::<object::Endianness>::parse(&*bytes)
            .expect("parse the merged output");
        let syms: Vec<_> = merged
            .dynamic_symbols()
            .filter(|s| s.name() == Ok("solder_absent_symbol"))
            .collect();
        assert_eq!(syms.len(), 1, "one injected entry");
        assert!(syms[0].is_undefined());
        syms[0].is_weak()
    }

    /// A library guards a call to a symbol it imports weak with a null check
    /// of its own (zstd's `ZSTD_trace_*` hooks), and ld.so starts it without
    /// one. The slot behind the merged call's trampoline has to be just as
    /// optional, or the merged binary fails to start with "undefined symbol".
    #[test]
    fn a_trampoline_for_a_weak_import_injects_a_weak_symbol() {
        assert!(absent_symbol_is_weak(true, false));
        assert!(!absent_symbol_is_weak(false, false));
    }

    /// One library importing a symbol strong is enough for ld.so to have
    /// insisted on it, whichever slot happens to be listed first.
    #[test]
    fn a_symbol_any_slot_needs_strong_is_injected_strong() {
        assert!(!absent_symbol_is_weak(true, true));
    }

    /// Write the merge over `path`, taking its mode from what was there.
    fn over(path: &Path) -> Destination<'_> {
        Destination {
            input: path,
            output: path,
            verify: false,
        }
    }

    /// A merged library's TLS block becomes the executable's `PT_TLS` — a new
    /// one, since `test/grep` has none — with its template among the merged
    /// constants, and each copied TLS slot gets a relocation against the
    /// executable's own module: no symbol, the variable's offset in the merged
    /// block as the addend.
    #[test]
    fn a_merged_tls_block_becomes_the_executables_pt_tls() {
        use crate::arch::TlsSlot;
        use crate::types::TlsSlotFixup;
        use object::Object;
        use object::read::elf::ProgramHeader;

        let lib = PathBuf::from("/nonexistent/libtest.so.1");
        let block = crate::tls::TlsBlock {
            image: vec![1, 2, 3, 4, 5, 6],
            memsz: 0x20,
            align: 16,
        };
        let fixups = vec![TlsSlotFixup {
            unit: UnitId(2),
            offset: 8,
            lib: lib.clone(),
            slot: TlsSlot::ThreadPointer,
            offset_in_block: 0x10,
            module_base: false,
        }];
        let out = tempfile::NamedTempFile::new().expect("temp output");
        let mapped = MappedElf::open(Path::new(GREP)).expect("open test/grep");
        let elf = mapped.parse().expect("parse test/grep");
        let arch = &crate::arch::X86_64;
        let rela = crate::symbol_analysis::RelaTables::read(&elf, arch).expect("the .rela tables");
        let mut plan = plan_layout(
            vec![
                unit(0, "fn_a", SectionKind::Text, 64, &[]),
                unit(2, "data_a", SectionKind::Data, 48, &[]),
            ],
            &elf,
            &[],
            &rela.got_slot_vas(),
            &std::collections::HashSet::new(),
            arch,
            true,
            InitFiniArrays::default(),
            std::slice::from_ref(&lib),
            Vec::new(),
            fixups,
            &std::collections::HashMap::from([(lib.clone(), block)]),
        )
        .expect("plan layout");
        let seg = build_merged_segment(&mut plan).expect("build merged segment");
        write_output(mapped.bytes(), &plan, &seg, &over(out.path())).expect("write output");
        let bytes = std::fs::read(out.path()).expect("read the merged output back");

        let merged = object::read::elf::ElfFile64::<object::Endianness>::parse(&*bytes)
            .expect("parse the output");
        let endian = merged.endian();
        let tls: Vec<_> = merged
            .elf_program_headers()
            .iter()
            .filter(|p| p.p_type(endian) == object::elf::PT_TLS)
            .collect();
        assert_eq!(tls.len(), 1, "one PT_TLS");
        let tls = tls[0];
        let vaddr = tls.p_vaddr(endian);
        assert!(
            (plan.load_address + plan.exec_size..plan.load_address + plan.rodata_end)
                .contains(&vaddr),
            "the template at {vaddr:#x} is not among the merged constants"
        );
        assert_eq!(
            (
                tls.p_filesz(endian),
                tls.p_memsz(endian),
                tls.p_align(endian)
            ),
            (6, 0x20, 16)
        );
        assert_eq!(vaddr % 16, 0);
        assert_eq!(
            tls.data(endian, &*bytes).expect("the template"),
            [1, 2, 3, 4, 5, 6]
        );

        let data_a = plan
            .units
            .iter()
            .find(|u| u.unit.name == "data_a")
            .expect("data_a placed")
            .assigned_vaddr;
        let tpoff = merged
            .dynamic_relocations()
            .into_iter()
            .flatten()
            .find(|(at, _)| *at == data_a + 8)
            .map(|(_, r)| r)
            .expect("a relocation for the copied TLS slot");
        assert_eq!(
            tpoff.flags(),
            object::RelocationFlags::Elf {
                r_type: object::elf::R_X86_64_TPOFF64
            }
        );
        assert_eq!(tpoff.target(), object::RelocationTarget::Absolute);
        assert_eq!(tpoff.addend(), 0x10);
    }

    fn section_table(bytes: &[u8]) -> SectionTable {
        SectionTable::parse(bytes)
            .expect("read the output's section headers")
            .expect("the output has no section headers")
    }

    fn section<'t>(table: &'t SectionTable, name: &str) -> &'t crate::elf_reader::SectionHeader {
        table
            .by_name(name)
            .unwrap_or_else(|| panic!("the merged output has no '{name}' section"))
    }

    /// The tables the loader reads and the sections that claim to describe them
    /// have to be the same bytes. They were not: the merge rebuilt the tables in
    /// the merged region and repointed `DT_*` at them while the section headers
    /// kept describing the pre-merge copies, so every section-header-based tool
    /// reported the executable as it was before the merge.
    #[test]
    fn the_rebuilt_dynamic_tables_and_their_section_headers_agree() {
        use goblin::elf::dynamic::{DT_RELA, DT_RELASZ, DT_STRSZ, DT_STRTAB, DT_SYMTAB, DT_VERSYM};

        let (_, bytes) = merged_grep();
        let table = section_table(&bytes);
        let dynamic = DynamicTable::parse(&bytes).expect("parse .dynamic of the merged output");

        for (tag, name) in [
            (DT_STRTAB, ".dynstr"),
            (DT_SYMTAB, ".dynsym"),
            (DT_VERSYM, ".gnu.version"),
            (DT_RELA, ".rela.dyn"),
        ] {
            let va = dynamic.value_of(tag).expect("dynamic tag");
            let addr = section(&table, name).addr;
            assert_eq!(
                addr, va,
                "'{name}' describes {addr:#x} but the loader reads {va:#x}"
            );
        }

        for (tag, name) in [(DT_STRSZ, ".dynstr"), (DT_RELASZ, ".rela.dyn")] {
            let size = dynamic.value_of(tag).expect("dynamic size tag");
            assert_eq!(
                section(&table, name).size,
                size,
                "'{name}' is the wrong size"
            );
        }

        // `.gnu.version` is one u16 per `.dynsym` entry, and the injected
        // symbols have to be covered by both or ld.so reads a version index
        // from past the end of the array.
        assert_eq!(
            section(&table, ".dynsym").size / SYM_ENTRY_SIZE as u64 * 2,
            section(&table, ".gnu.version").size,
            ".gnu.version is not parallel to .dynsym"
        );
    }

    /// `.fini_array` is the section that described the executable's own
    /// destructor list, and the merge rebuilds that list in the merged region
    /// so the merged libraries' destructors run too. Left pointing where the
    /// linker had put it, the header claimed `test/grep`'s single pre-merge
    /// entry at 0x30f58 — still inside `PT_GNU_RELRO` — while `DT_FINI_ARRAY`
    /// named a two-entry array out in the merged segment. So `readelf -x
    /// .fini_array` printed the destructor list the merge had replaced, and
    /// nothing in the section table named the one the loader would run.
    #[test]
    fn the_rebuilt_fini_array_and_its_section_header_agree() {
        use crate::types::InitFiniEntry;
        use goblin::elf::dynamic::{DT_FINI_ARRAY, DT_FINI_ARRAYSZ};

        let out = tempfile::NamedTempFile::new().expect("temp output");
        std::fs::copy(GREP, out.path()).expect("seed the output with the fixture");
        // `fn_a` is the code unit the shared helper merges; naming it here is
        // what makes it a destructor of the library it came from.
        let lib = PathBuf::from("/nonexistent/libtest.so.1");
        let plan = merge_grep_over_with(
            out.path(),
            InitFiniArrays {
                init_entries: Vec::new(),
                fini_entries: vec![InitFiniEntry {
                    source_lib: lib.clone(),
                    unit_name: "fn_a".to_owned(),
                }],
            },
            std::slice::from_ref(&lib),
        );
        let bytes = std::fs::read(out.path()).expect("read the merged output back");

        let fini = &plan.init_fini.as_ref().expect("a rebuilt fini array").fini;
        assert_eq!(
            fini.entries.len(),
            2,
            "the merged destructor and the executable's own"
        );

        let dynamic = DynamicTable::parse(&bytes).expect("parse .dynamic of the merged output");
        let va = dynamic.value_of(DT_FINI_ARRAY).expect("DT_FINI_ARRAY");
        let size = dynamic.value_of(DT_FINI_ARRAYSZ).expect("DT_FINI_ARRAYSZ");
        let table = section_table(&bytes);
        let header = section(&table, ".fini_array");
        assert_eq!(
            header.addr, va,
            "'.fini_array' describes {:#x} but the loader reads {va:#x}",
            header.addr
        );
        assert_eq!(header.size, size, "'.fini_array' is the wrong size");

        // The header's own file offset has to reach those same bytes: the
        // address is what the loader uses, but `readelf -x` and `objcopy` read
        // the section through its offset.
        let at = header.offset as usize;
        let described: Vec<u64> = bytes[at..at + header.size as usize]
            .chunks_exact(8)
            .map(|word| u64::from_le_bytes(word.try_into().expect("8 bytes")))
            .collect();
        assert_eq!(
            described, fini.entries,
            "'.fini_array' at offset {at:#x} names the wrong bytes"
        );
    }

    /// The merged libraries' constructors go into a `DT_PREINIT_ARRAY` the
    /// executable did not have, so — unlike every other table the merge
    /// rebuilds — there is no header to repoint and one has to be added.
    /// Without it the merged binary named the constructors in `.dynamic` and
    /// nowhere else: `readelf -x .preinit_array` reported no such section, and
    /// the only header covering those bytes was `.solder.data`, which calls
    /// them untyped `SHT_PROGBITS`.
    #[test]
    fn the_rebuilt_preinit_array_gets_a_section_header_of_its_own() {
        use crate::elf_reader::{SH_ENTSIZE, SH_TYPE};
        use crate::types::InitFiniEntry;
        use goblin::elf::dynamic::{DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ};

        // The fixture is an ordinary linker output, so the premise holds: no
        // header to repoint, which is what makes this a header to add.
        let original = std::fs::read(GREP).expect("read the fixture");
        assert!(
            section_table(&original).by_name(".preinit_array").is_none(),
            "test/grep already has a .preinit_array; the test proves nothing"
        );

        let out = tempfile::NamedTempFile::new().expect("temp output");
        std::fs::copy(GREP, out.path()).expect("seed the output with the fixture");
        let lib = PathBuf::from("/nonexistent/libtest.so.1");
        let plan = merge_grep_over_with(
            out.path(),
            InitFiniArrays {
                init_entries: vec![InitFiniEntry {
                    source_lib: lib.clone(),
                    unit_name: "fn_a".to_owned(),
                }],
                fini_entries: Vec::new(),
            },
            std::slice::from_ref(&lib),
        );
        let bytes = std::fs::read(out.path()).expect("read the merged output back");

        let preinit = &plan
            .init_fini
            .as_ref()
            .expect("a rebuilt preinit array")
            .preinit;
        assert_eq!(
            preinit.entries.len(),
            1,
            "the merged constructor, test/grep having none of its own"
        );

        let dynamic = DynamicTable::parse(&bytes).expect("parse .dynamic of the merged output");
        let va = dynamic
            .value_of(DT_PREINIT_ARRAY)
            .expect("DT_PREINIT_ARRAY");
        let size = dynamic
            .value_of(DT_PREINIT_ARRAYSZ)
            .expect("DT_PREINIT_ARRAYSZ");
        let table = section_table(&bytes);
        let header = section(&table, ".preinit_array");
        assert_eq!(
            header.addr, va,
            "'.preinit_array' describes {:#x} but the loader reads {va:#x}",
            header.addr
        );
        assert_eq!(header.size, size, "'.preinit_array' is the wrong size");

        // A reader that goes by `sh_type` has to see a list of initializers
        // rather than bytes, and `sh_entsize` is how it knows how many.
        let raw = table.offset + header.index * SHDR_SIZE;
        assert_eq!(
            u32::from_le_bytes(bytes[raw + SH_TYPE..raw + SH_TYPE + 4].try_into().unwrap()),
            object::elf::SHT_PREINIT_ARRAY.0,
            "'.preinit_array' is not typed as a preinit array"
        );
        assert_eq!(
            u64::from_le_bytes(
                bytes[raw + SH_ENTSIZE..raw + SH_ENTSIZE + 8]
                    .try_into()
                    .unwrap()
            ),
            ARRAY_ENTRY_SIZE,
            "'.preinit_array' entries are 8-byte function pointers"
        );

        // And the header's file offset has to reach the same words the loader
        // will call: `readelf -x` and `objcopy` read a section through that.
        let at = header.offset as usize;
        let described: Vec<u64> = bytes[at..at + header.size as usize]
            .chunks_exact(8)
            .map(|word| u64::from_le_bytes(word.try_into().expect("8 bytes")))
            .collect();
        assert_eq!(
            described, preinit.entries,
            "'.preinit_array' at offset {at:#x} names the wrong bytes"
        );
    }

    /// `read_dynsym_tables` has to take the `.dynsym` and `.gnu.version` sizes
    /// from their section headers — `.dynamic` carries no tag for either. So a
    /// second merge over an already-merged executable reads back exactly what
    /// the first one recorded: with stale headers it copied only the symbols the
    /// first merge *started* with, silently dropping the ones it injected while
    /// the `GLOB_DAT` relocations still referred to them by index.
    #[test]
    fn a_second_merge_sees_the_symbols_the_first_one_injected() {
        let (_, bytes) = merged_grep();
        let exe = object::read::elf::ElfFile64::<object::Endianness>::parse(&*bytes)
            .expect("parse the merged output");
        let dynamic = DynamicTable::parse(&bytes).expect("parse .dynamic of the merged output");

        let (dynstr, dynsym, versym) =
            read_dynsym_tables(&bytes, &exe, &dynamic).expect("re-read the merged symbol tables");

        let count = dynsym.len() / SYM_ENTRY_SIZE;
        assert_eq!(versym.len(), count * 2, ".gnu.version is short of .dynsym");

        let names: Vec<&str> = (0..count)
            .filter_map(|i| symbol_name(&dynsym, &dynstr, i))
            .collect();
        assert!(
            names.contains(&"solder_absent_symbol"),
            "the injected symbol is missing from the re-read .dynsym ({count} symbols)"
        );
    }

    /// The `.symtab` entries of `bytes` as `(name, address, size, kind, local,
    /// section name)`, read with `object` the way a tool would.
    fn symtab_entries(bytes: &[u8]) -> Vec<(String, u64, u64, object::SymbolKind, bool, String)> {
        use object::{Object, ObjectSection, ObjectSymbol};

        let elf = object::read::elf::ElfFile64::<object::Endianness>::parse(bytes)
            .expect("parse the merged output");
        elf.symbols()
            .map(|sym| {
                let section = sym
                    .section_index()
                    .and_then(|i| elf.section_by_index(i).ok())
                    .and_then(|s| s.name().ok().map(str::to_owned))
                    .unwrap_or_default();
                (
                    sym.name().expect("a symbol name").to_owned(),
                    sym.address(),
                    sym.size(),
                    sym.kind(),
                    sym.is_local(),
                    section,
                )
            })
            .collect()
    }

    /// `sh_info` and `sh_link` of the output's `.symtab`.
    fn symtab_info_and_link(bytes: &[u8]) -> (u32, u32) {
        use crate::elf_reader::SH_INFO;
        let table = section_table(bytes);
        let at = table.offset + section(&table, ".symtab").index * SHDR_SIZE;
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        (u32_at(at + SH_INFO), u32_at(at + 40))
    }

    /// Every unit the merge placed is named in `.symtab` at the address layout
    /// gave it, inside the `.solder.*` section of its own kind, as a local:
    /// before, the merged code carried no symbols at all, so `gdb` showed
    /// `?? ()` for every merged frame and `perf` filed every sample in it under
    /// one unknown range. `test/grep` is stripped, so the table is a new one.
    #[test]
    fn the_merged_units_and_trampolines_are_named_in_symtab() {
        use object::SymbolKind;

        let original = std::fs::read(GREP).expect("read the fixture");
        assert!(
            section_table(&original).by_name(".symtab").is_none(),
            "test/grep has a .symtab; this test is about adding one"
        );

        let (plan, bytes) = merged_grep();
        let symbols = symtab_entries(&bytes);
        let find = |name: &str| {
            symbols
                .iter()
                .find(|s| s.0 == name)
                .unwrap_or_else(|| panic!("no '{name}' in the merged .symtab: {symbols:?}"))
        };

        for (name, kind, section) in [
            ("fn_a", SymbolKind::Text, ".solder.text"),
            ("ro_a", SymbolKind::Data, ".solder.rodata"),
            ("data_a", SymbolKind::Data, ".solder.data"),
        ] {
            let unit = plan
                .units
                .iter()
                .find(|u| u.unit.name == name)
                .expect("the unit was placed");
            let sym = find(name);
            assert_eq!(sym.1, unit.assigned_vaddr, "'{name}' is misplaced");
            assert_eq!(
                sym.2,
                unit.unit.bytes.len() as u64,
                "'{name}' is the wrong size"
            );
            assert_eq!(sym.3, kind, "'{name}' is the wrong kind");
            assert!(sym.4, "'{name}' must stay local, not become an export");
            assert_eq!(sym.5, section, "'{name}' is in the wrong section");
        }

        // The units are grouped under the library they came from, which is
        // what lets `nm` and `gdb` say where a merged function came from.
        let file = symbols
            .iter()
            .position(|s| s.3 == SymbolKind::File && s.0 == "libtest.so.1")
            .expect("an STT_FILE for the merged library");
        let fn_a = symbols.iter().position(|s| s.0 == "fn_a").unwrap();
        assert!(file < fn_a, "the library's STT_FILE comes after its units");

        // Each trampoline is named after what it forwards to.
        assert!(!plan.trampoline_stubs.is_empty());
        for stub in &plan.trampoline_stubs {
            let sym = find(&format!("{}@solder.plt", stub.symbol_name));
            assert_eq!(sym.1, stub.vaddr);
            assert_eq!(sym.2, plan.arch.trampoline.len);
            assert_eq!(sym.3, SymbolKind::Text);
            assert!(sym.4);
            assert_eq!(sym.5, ".solder.text");
        }

        // Nothing but locals, so the first global is past the end; and the
        // names resolve through the `.strtab` the table links to.
        let (info, link) = symtab_info_and_link(&bytes);
        assert_eq!(
            info as usize,
            symbols.len() + 1,
            "sh_info counts the null symbol too"
        );
        let table = section_table(&bytes);
        assert_eq!(table.sections[link as usize].name, ".strtab");
    }

    /// A second merge over an already-merged executable finds the `.symtab`
    /// the first one wrote and has to extend it, not replace it: the first
    /// merge's names describe code that is still there.
    #[test]
    fn a_second_merge_keeps_the_symbols_the_first_one_wrote() {
        let out = tempfile::NamedTempFile::new().expect("temp output");
        std::fs::copy(GREP, out.path()).expect("seed the output with the fixture");
        let first = merge_grep_over(out.path());
        let once = std::fs::read(out.path()).expect("read the first merge back");
        let second = merge_into(
            &once,
            &crate::arch::X86_64,
            &over(out.path()),
            InitFiniArrays::default(),
            &[],
        );
        let twice = std::fs::read(out.path()).expect("read the second merge back");

        let fn_a_at = |plan: &MergePlan| {
            plan.units
                .iter()
                .find(|u| u.unit.name == "fn_a")
                .unwrap()
                .assigned_vaddr
        };
        assert_ne!(fn_a_at(&first), fn_a_at(&second));

        let symbols = symtab_entries(&twice);
        let mut fn_a: Vec<u64> = symbols
            .iter()
            .filter(|s| s.0 == "fn_a")
            .map(|s| s.1)
            .collect();
        fn_a.sort_unstable();
        let mut expected = vec![fn_a_at(&first), fn_a_at(&second)];
        expected.sort_unstable();
        assert_eq!(fn_a, expected, "one 'fn_a' per merge");

        // Everything the first merge named survives with its address.
        for sym in symtab_entries(&once) {
            assert!(
                symbols.iter().any(|s| s.0 == sym.0 && s.1 == sym.1),
                "the second merge dropped '{}' at {:#x}",
                sym.0,
                sym.1
            );
        }
        let (info, _) = symtab_info_and_link(&twice);
        assert_eq!(info as usize, symbols.len() + 1);
    }

    /// Tools that rebuild a file from its sections (`strip`, `objcopy`) drop
    /// anything no section claims, which was all of the merged code and data.
    #[test]
    fn each_mapping_of_the_merged_region_has_a_section() {
        let (plan, bytes) = merged_grep();
        let table = section_table(&bytes);

        for (name, start, end) in [
            (".solder.text", 0, plan.exec_size),
            (".solder.rodata", plan.exec_size, plan.rodata_end),
            (".solder.data", plan.rodata_end, plan.writable_end),
        ] {
            let header = section(&table, name);
            assert_eq!(
                header.addr,
                plan.load_address + start,
                "'{name}' is misplaced"
            );
            assert_eq!(header.size, end - start, "'{name}' is the wrong size");
        }
    }

    /// The merge rebuilds the program header table inside the merged region, so
    /// `PT_PHDR` takes on that region's `p_vaddr - p_offset`. A linker only ever
    /// puts that table in the first `PT_LOAD`, and `patchelf` relies on it:
    /// rewriting the table, it moves it to file offset `sizeof(Elf64_Ehdr)` and
    /// claims `(PT_PHDR.p_vaddr - PT_PHDR.p_offset) + sizeof(Elf64_Ehdr)` as its
    /// address. With the merged region at the end of the memory image but its
    /// bytes at the end of the file, those differed by the size of the
    /// executable's `.bss` — so `patchelf --set-rpath` over a merged binary
    /// produced a `PT_PHDR` that much too high, and glibc, which takes the main
    /// map's load address to be `AT_PHDR - PT_PHDR.p_vaddr`, relocated the whole
    /// executable by the error and crashed before `main`.
    #[test]
    fn the_rebuilt_program_header_table_keeps_the_executables_address_to_offset_difference() {
        use object::read::elf::ProgramHeader;

        let (plan, bytes) = merged_grep();
        let out = object::read::elf::ElfFile64::<object::Endianness>::parse(&*bytes)
            .expect("parse the merged output");
        let endian = out.endian();

        // The input and the output agree on it: the merge appends mappings
        // rather than touching the one that starts the image.
        let expected = crate::elf_reader::image_base_delta(&out, plan.page_size);
        let mapped = MappedElf::open(Path::new(GREP)).expect("open test/grep");
        assert_eq!(
            expected,
            crate::elf_reader::image_base_delta(
                &mapped.parse().expect("parse test/grep"),
                plan.page_size
            ),
            "the merge moved the mapping that starts the image"
        );

        let phdr = out
            .elf_program_headers()
            .iter()
            .find(|seg| seg.p_type(endian) == object::elf::PT_PHDR)
            .expect("the merged output has no PT_PHDR");
        assert_eq!(
            phdr.p_vaddr(endian) - phdr.p_offset(endian),
            expected,
            "PT_PHDR at {:#x} maps file offset {:#x}",
            phdr.p_vaddr(endian),
            phdr.p_offset(endian)
        );

        // PT_PHDR inherits it from the merged region, so the region's own
        // mappings carry it too — including the executable one, which is where
        // `load_address` is.
        for seg in out.elf_program_headers() {
            let vaddr = seg.p_vaddr(endian);
            if seg.p_type(endian) != object::elf::PT_LOAD || vaddr < plan.load_address {
                continue;
            }
            assert_eq!(
                vaddr - seg.p_offset(endian),
                expected,
                "a merged mapping at {vaddr:#x} maps file offset {:#x}",
                seg.p_offset(endian)
            );
        }
    }

    /// An executable linked for 64 KiB pages gets its merged mappings 64 KiB
    /// apart. At the 4 KiB the layout used to hard-code, a 64K kernel mapped
    /// the merged code, the constants after it and the data the loader writes
    /// as one page with one set of permissions — and since the mappings also
    /// overlapped in that page, whichever came last decided what the others
    /// got.
    #[test]
    fn the_merged_mappings_are_aligned_to_the_executables_page_size() {
        use object::read::elf::ProgramHeader;
        const PAGE: u64 = 0x10000;

        // An architecture whose kernels run 64 KiB pages, and an executable
        // linked to load on one.
        let arch: &'static crate::arch::Arch = Box::leak(Box::new(crate::arch::Arch {
            max_page_size: PAGE,
            ..crate::arch::X86_64.clone()
        }));
        let mut exe = std::fs::read(GREP).expect("read test/grep");
        crate::elf_reader::set_load_alignment(&mut exe, PAGE);

        let out = tempfile::NamedTempFile::new().expect("temp output");
        let plan = merge_into(
            &exe,
            arch,
            &over(out.path()),
            InitFiniArrays::default(),
            &[],
        );
        assert_eq!(plan.page_size, PAGE);
        for boundary in [
            plan.load_address,
            plan.exec_size,
            plan.rodata_end,
            plan.writable_end,
        ] {
            assert_eq!(boundary % PAGE, 0, "{boundary:#x} is not on a 64 KiB page");
        }

        let bytes = std::fs::read(out.path()).expect("read the merged output back");
        let elf = object::read::elf::ElfFile64::<object::Endianness>::parse(&*bytes)
            .expect("parse the merged output");
        let endian = elf.endian();
        let merged: Vec<_> = elf
            .elf_program_headers()
            .iter()
            .filter(|seg| {
                seg.p_type(endian) == object::elf::PT_LOAD
                    && seg.p_vaddr(endian) >= plan.load_address
            })
            .collect();
        assert_eq!(merged.len(), 4, "code, constants, data and tables");
        for seg in &merged {
            let (vaddr, offset) = (seg.p_vaddr(endian), seg.p_offset(endian));
            assert_eq!(seg.p_align(endian), PAGE);
            assert_eq!(
                vaddr % PAGE,
                0,
                "a merged mapping starts mid-page at {vaddr:#x}"
            );
            assert_eq!(
                vaddr % PAGE,
                offset % PAGE,
                "the mapping at {vaddr:#x} is not congruent with file offset {offset:#x}"
            );
        }
        // No two mappings share a page: each ends at or before the page the
        // next one starts on.
        for pair in merged.windows(2) {
            let end = pair[0].p_vaddr(endian) + pair[0].p_memsz(endian);
            assert!(
                end <= pair[1].p_vaddr(endian),
                "{end:#x} runs into the next mapping"
            );
        }
    }

    /// Repointing a section header is only an improvement if the range it names
    /// is actually in the file — including `.shstrtab` and the section header
    /// table itself, which the merge moves to the end.
    #[test]
    fn every_section_stays_inside_the_file() {
        let (_, bytes) = merged_grep();
        for header in section_table(&bytes).sections {
            // `.bss` is SHT_NOBITS: it occupies no file bytes, and its
            // sh_offset is only a hint at where it would have started.
            if header.name == ".bss" {
                continue;
            }
            let end = header.offset + header.size;
            assert!(
                end <= bytes.len() as u64,
                "'{}' runs to {end:#x}, past the {:#x}-byte file",
                header.name,
                bytes.len()
            );
        }
    }

    /// The merge rewrites the executable it was handed and keeps no backup of
    /// it, so the bytes of the input must never be the thing being written: a
    /// write that stops partway — a full disk, an exceeded file size limit —
    /// would leave the user with neither the input nor the output. Merging
    /// `test/grep` under `ulimit -f 500` did exactly that, replacing the 198K
    /// fixture with 500K of garbage that no longer parsed as ELF.
    ///
    /// A hard link to the input pins the inode the input lives in, so this
    /// pins the guarantee: the merged output has to arrive as a *different*
    /// file, leaving the one the input was in untouched.
    #[test]
    fn the_merge_never_writes_over_the_input_it_was_handed() {
        let dir = tempfile::tempdir().expect("temp dir");
        let exe = dir.path().join("grep");
        std::fs::copy(GREP, &exe).expect("seed the input");
        let pinned = dir.path().join("grep.pinned");
        std::fs::hard_link(&exe, &pinned).expect("hard link the input");

        merge_grep_over(&exe);

        let fixture = std::fs::read(GREP).expect("read the fixture");
        assert_eq!(
            std::fs::read(&pinned).expect("read the pinned input"),
            fixture,
            "the merge wrote over the inode the input was in"
        );
        assert_ne!(
            std::fs::read(&exe).expect("read the merged output").len(),
            fixture.len(),
            "the output is not the merged binary"
        );
    }

    /// The merge must not change who may read or run the executable. Writing
    /// the output as a fresh file beside the input makes that a live risk: a
    /// newly created file is 0o600, so without carrying the mode over, merging
    /// a 0o755 binary would leave it runnable only by its owner.
    #[cfg(unix)]
    #[test]
    fn the_input_mode_survives_the_merge() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        for mode in [0o755, 0o700, 0o4755] {
            let exe = dir.path().join(format!("grep.{mode:o}"));
            std::fs::copy(GREP, &exe).expect("seed the input");
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(mode))
                .expect("set the input mode");

            merge_grep_over(&exe);

            let got = std::fs::metadata(&exe)
                .expect("stat the merged output")
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(got, mode, "mode {mode:o} became {got:o}");
        }
    }

    /// Written to a path of its own, the merge leaves the input byte for byte
    /// as it was, and the new file is runnable by exactly who could run the
    /// input — a fresh file would otherwise be 0o600, or 0o755 if the mode
    /// were made up rather than taken from the input.
    #[cfg(unix)]
    #[test]
    fn a_merge_to_a_new_file_leaves_the_input_alone_and_takes_its_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let input = dir.path().join("grep");
        std::fs::copy(GREP, &input).expect("seed the input");
        std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o710))
            .expect("set the input mode");
        let output = dir.path().join("grep.merged");

        let exe = std::fs::read(&input).expect("read the input");
        merge_into(
            &exe,
            &crate::arch::X86_64,
            &Destination {
                input: &input,
                output: &output,
                verify: false,
            },
            InitFiniArrays::default(),
            &[],
        );

        assert_eq!(
            std::fs::read(&input).expect("read the input back"),
            std::fs::read(GREP).expect("read the fixture"),
            "the input was written to"
        );
        let merged = std::fs::read(&output).expect("read the output");
        object::read::elf::ElfFile64::<object::Endianness>::parse(&*merged)
            .expect("the output is an ELF file");
        assert_ne!(merged.len(), exe.len(), "the output is not the merge");
        let mode = std::fs::metadata(&output)
            .expect("stat the output")
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o710, "the output was given mode {mode:o}");
    }

    /// The temporary file the merge is written into holds the whole merged
    /// binary until the rename, so it must not be created readable by anyone
    /// the input was not readable by. At the default creation mode
    /// (0o666 & ~umask, so 0o644 under the usual umask) merging a 0o700 binary
    /// published its bytes to every user on the machine for the duration of the
    /// write.
    #[cfg(unix)]
    #[test]
    fn the_output_is_written_through_a_file_only_its_owner_can_read() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        let (temp, _file) =
            create_temp_beside(dir.path(), &dir.path().join("grep")).expect("create the temp file");

        let mode = std::fs::metadata(&temp)
            .expect("stat the temp file")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "{} is group/world accessible at mode {:o}",
            temp.display(),
            mode & 0o7777
        );
    }

    /// A symlink names the executable; the file it points at is the executable.
    /// Replacing the link instead would leave the binary everything else on the
    /// system reaches through its real name unmerged.
    #[cfg(unix)]
    #[test]
    fn merging_through_a_symlink_replaces_the_file_it_points_at() {
        let dir = tempfile::tempdir().expect("temp dir");
        let exe = dir.path().join("grep");
        std::fs::copy(GREP, &exe).expect("seed the input");
        let link = dir.path().join("grep-link");
        std::os::unix::fs::symlink(&exe, &link).expect("symlink the input");

        merge_grep_over(&link);

        assert!(
            std::fs::symlink_metadata(&link)
                .expect("stat the link")
                .file_type()
                .is_symlink(),
            "the merge replaced the symlink with a regular file"
        );
        let fixture_len = std::fs::metadata(GREP).expect("stat the fixture").len();
        assert_ne!(
            std::fs::metadata(&exe).expect("stat the target").len(),
            fixture_len,
            "the file the link points at was not merged"
        );
    }
}

#[cfg(test)]
mod symbol_table_tests {
    use super::*;

    fn entry(name: u32, info: u8, value: u64) -> [u8; SYM_ENTRY_SIZE] {
        let mut e = [0u8; SYM_ENTRY_SIZE];
        write_u32_le(&mut e, 0, name);
        e[4] = info;
        write_u64_le(&mut e, 8, value);
        e
    }

    fn name_of<'s>(symbols: &[u8], strings: &'s [u8], index: usize) -> &'s str {
        let st_name = u32::from_le_bytes(
            symbols[index * SYM_ENTRY_SIZE..][..4]
                .try_into()
                .expect("4 bytes"),
        );
        crate::elf_reader::cstr_at(strings, st_name as usize).expect("a name")
    }

    /// An unstripped executable's `.symtab` has globals after its locals, and
    /// ELF wants every local first with `sh_info` the first global's index. The
    /// merged symbols are all local, so they go between the two, the globals
    /// move up past them, and every old name still resolves.
    #[test]
    fn merged_locals_go_between_the_old_locals_and_the_old_globals() {
        let strings = b"\0local_fn\0main\0".to_vec();
        let mut symbols = Vec::new();
        symbols.extend_from_slice(&[0u8; SYM_ENTRY_SIZE]);
        symbols.extend_from_slice(&entry(1, (STB_LOCAL << 4) | STT_FUNC, 0x1000));
        symbols.extend_from_slice(&entry(10, (1 << 4) | STT_FUNC, 0x2000));

        let new = [MergedSymbol {
            name: "pcre2_match_8".to_owned(),
            info: (STB_LOCAL << 4) | STT_FUNC,
            shndx: 29,
            value: 0x43000,
            size: 64,
        }];
        let built = build_symbol_table(Some((&symbols, &strings, 2)), &new);

        assert_eq!(built.symbols.len(), 4 * SYM_ENTRY_SIZE);
        assert_eq!(built.first_global, 3);
        let names: Vec<&str> = (1..4)
            .map(|i| name_of(&built.symbols, &built.strings, i))
            .collect();
        assert_eq!(names, ["local_fn", "pcre2_match_8", "main"]);
        // The old strings are kept where they were, so the moved global's
        // entry is byte for byte what it was.
        assert_eq!(built.strings[..strings.len()], strings[..]);
        assert_eq!(
            built.symbols[3 * SYM_ENTRY_SIZE..],
            symbols[2 * SYM_ENTRY_SIZE..]
        );

        let merged = &built.symbols[2 * SYM_ENTRY_SIZE..3 * SYM_ENTRY_SIZE];
        assert_eq!(merged[4], (STB_LOCAL << 4) | STT_FUNC);
        assert_eq!(u16::from_le_bytes([merged[6], merged[7]]), 29);
        assert_eq!(
            u64::from_le_bytes(merged[8..16].try_into().unwrap()),
            0x43000
        );
        assert_eq!(u64::from_le_bytes(merged[16..24].try_into().unwrap()), 64);
    }

    /// With no table to extend, the new one starts with the null symbol and an
    /// empty first string, as every `.symtab`/`.strtab` must.
    #[test]
    fn a_fresh_table_starts_with_the_null_symbol() {
        let new = [MergedSymbol {
            name: "f".to_owned(),
            info: (STB_LOCAL << 4) | STT_FUNC,
            shndx: 1,
            value: 0x10,
            size: 1,
        }];
        let built = build_symbol_table(None, &new);
        assert_eq!(built.symbols[..SYM_ENTRY_SIZE], [0u8; SYM_ENTRY_SIZE]);
        assert_eq!(built.strings, b"\0f\0");
        assert_eq!(built.first_global, 2);
        assert_eq!(name_of(&built.symbols, &built.strings, 1), "f");
    }
}
