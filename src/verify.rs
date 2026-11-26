//! `--verify`: ask the executable's own dynamic loader whether the merged
//! binary would start, before it is installed at the output path.
//!
//! Every other check `solder` makes is against its own model of the link — the
//! search path it built, its reading of `ld.so.cache`, symbols matched by bare
//! name. Where that model and the loader disagree, the merged binary fails to
//! start, and without this the user finds out only by running it. glibc's
//! loader in trace mode (`LD_TRACE_LOADED_OBJECTS`, the check `ldd -r` makes)
//! maps and relocates every dependency without running a constructor or a line
//! of the program, so it can be pointed at a merge nobody has vetted yet.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use object::read::elf::{ElfFile64, FileHeader, ProgramHeader};

/// Have the interpreter `elf` names resolve every symbol and dependency of the
/// file at `binary`, whose bytes `elf` is; an error listing what it could not.
///
/// `shown_as` is what to call the file in that error: `binary` is the hidden
/// temporary file the output is written through, which means nothing to the
/// user.
pub fn check(binary: &Path, shown_as: &Path, elf: &[u8]) -> Result<()> {
    let parsed =
        ElfFile64::<object::Endianness>::parse(elf).context("parsing the merged output")?;
    let endian = parsed.endian();

    let machine = parsed.elf_header().e_machine(endian).0;
    if Some(machine) != host_machine() {
        bail!(
            "--verify runs the executable's own loader, and this host cannot run one \
             for e_machine {machine} (the host is {})",
            std::env::consts::ARCH
        );
    }

    let interp = parsed
        .elf_program_headers()
        .iter()
        .find_map(|phdr| phdr.interpreter(endian, elf).transpose())
        .transpose()
        .context("reading PT_INTERP")?
        .context(
            "--verify needs a PT_INTERP naming the loader to ask, and the executable has none",
        )?;
    let interp = Path::new(std::str::from_utf8(interp).context("PT_INTERP is not UTF-8")?);

    // Trace mode is glibc's. musl's loader ignores `LD_TRACE_LOADED_OBJECTS`
    // and would *run* the program instead, so the loader has to say what it
    // is first. Asked for its version, glibc's prints it; musl's prints usage
    // — neither runs anything.
    let version = Command::new(interp)
        .arg("--version")
        .output()
        .with_context(|| format!("running {} to verify the merge", interp.display()))?;
    if !String::from_utf8_lossy(&version.stdout).contains("GNU libc") {
        bail!(
            "--verify relies on glibc's loader, and {} does not identify as one",
            interp.display()
        );
    }

    let traced = Command::new(interp)
        .arg(binary)
        // What the merged binary itself will see at startup, minus anything
        // that would load code the binary does not ask for.
        .env_remove("LD_PRELOAD")
        .env_remove("LD_AUDIT")
        .env("LD_TRACE_LOADED_OBJECTS", "1")
        .env("LD_BIND_NOW", "1")
        .env("LD_WARN", "1")
        .output()
        .with_context(|| format!("running {} to verify the merge", interp.display()))?;

    let shown = shown_as.display().to_string();
    let name =
        |text: &[u8]| String::from_utf8_lossy(text).replace(&*binary.to_string_lossy(), &shown);
    let stdout = name(&traced.stdout);
    let stderr = name(&traced.stderr);

    // The loader exits 0 with symbols missing: only its output says so.
    // A loader that failed outright says why on stderr, all of it worth
    // passing on.
    let mut problems = unresolved(&stdout);
    if traced.status.success() {
        problems.extend(unresolved(&stderr));
    } else {
        problems.extend(stderr.lines().map(str::to_owned));
        problems.push(format!(
            "{} exited with {}",
            interp.display(),
            traced.status
        ));
    }
    if !problems.is_empty() {
        bail!(
            "{shown} would not start: {} reports\n  {}",
            interp.display(),
            problems.join("\n  ")
        );
    }
    Ok(())
}

/// The lines of a trace-mode loader's output that report something it could
/// not resolve: a symbol, a symbol version, or a whole dependency.
fn unresolved(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.starts_with("undefined symbol:")
                || line.contains("=> not found")
                || (line.contains("version `") && line.contains("' not found"))
        })
        .map(str::to_owned)
        .collect()
}

/// The `e_machine` of the executables this host runs natively.
fn host_machine() -> Option<u16> {
    match std::env::consts::ARCH {
        "x86_64" => Some(object::elf::EM_X86_64.0),
        "aarch64" => Some(object::elf::EM_AARCH64.0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What glibc 2.42's loader printed for an executable whose `liba.so.1`
    /// had lost `bar`, one dependency missing and one version too new: each
    /// kind of failure is a line, and the lines that load fine are not.
    #[test]
    fn every_kind_of_miss_is_picked_out_of_a_trace() {
        let trace = "\tlinux-vdso.so.1 (0x0000ffff8a1b0000)\n\
                     \tliba.so.1 => ./liba.so.1 (0x0000ffff8a160000)\n\
                     \tlibz.so.1 => not found\n\
                     \tlibc.so.6 => /lib/libc.so.6 (0x0000ffff89f90000)\n\
                     undefined symbol: bar\t(./m)\n\
                     ./m: /lib/libc.so.6: version `GLIBC_2.99' not found (required by ./m)\n";
        assert_eq!(
            unresolved(trace),
            [
                "libz.so.1 => not found",
                "undefined symbol: bar\t(./m)",
                "./m: /lib/libc.so.6: version `GLIBC_2.99' not found (required by ./m)",
            ]
        );
    }

    #[test]
    fn a_clean_trace_has_nothing_unresolved() {
        let trace = "\tlinux-vdso.so.1 (0x0000ffff8a1b0000)\n\
                     \tlibc.so.6 => /lib/libc.so.6 (0x0000ffff89f90000)\n\
                     \t/lib/ld-linux-aarch64.so.1 (0x0000ffff8a170000)\n";
        assert!(unresolved(trace).is_empty());
    }
}
