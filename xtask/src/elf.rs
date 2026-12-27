//! Checks that a program is a static ELF file for one architecture.

/// Architecture numbers of the ELF header (`e_machine`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Machine {
    /// AMD and Intel, 64 bits.
    X86_64 = 62,
    /// ARM, 64 bits.
    Aarch64 = 183,
}

const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
/// Size of a program header in a 64-bit file.
const PROGRAM_HEADER: usize = 56;

/// Returns why `file` is not a static program for `machine`.
///
/// Reads 64-bit little-endian files only, which both supported architectures use.
pub fn check_static(file: &[u8], machine: Machine) -> Result<(), String> {
    if !file.starts_with(b"\x7fELF\x02\x01") {
        return Err("not an ELF file with 64 bits, little-endian".into());
    }
    let found = u16::from_le_bytes(read(file, 18)?);
    if found != machine as u16 {
        return Err(format!("built for architecture {found}, expected {machine:?}"));
    }
    let table = to_usize(u64::from_le_bytes(read(file, 32)?))?;
    let size = u16::from_le_bytes(read(file, 54)?);
    let count = u16::from_le_bytes(read(file, 56)?);
    if count == 0 || usize::from(size) != PROGRAM_HEADER {
        return Err(format!("{count} program headers of {size} bytes: not a program"));
    }
    let headers = slice(file, table, usize::from(count) * PROGRAM_HEADER)?;
    for header in headers.as_chunks::<PROGRAM_HEADER>().0 {
        let offset = to_usize(u64::from_le_bytes(read(header, 8)?))?;
        let length = to_usize(u64::from_le_bytes(read(header, 32)?))?;
        let content = slice(file, offset, length)?;
        match u32::from_le_bytes(read(header, 0)?) {
            PT_INTERP => return Err("needs an interpreter, so it is linked dynamically".into()),
            PT_DYNAMIC => check_dynamic(content)?,
            _ => {}
        }
    }
    Ok(())
}

fn check_dynamic(section: &[u8]) -> Result<(), String> {
    for entry in section.as_chunks::<16>().0 {
        match u64::from_le_bytes(read(entry, 0)?) {
            DT_NULL => break,
            DT_NEEDED => return Err("needs a shared library".into()),
            _ => {}
        }
    }
    Ok(())
}

fn slice(bytes: &[u8], at: usize, length: usize) -> Result<&[u8], String> {
    at.checked_add(length).and_then(|end| bytes.get(at..end)).ok_or_else(|| "the file is cut off".into())
}

fn read<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], String> {
    slice(bytes, at, N)?.try_into().map_err(|_| "the file is cut off".into())
}

fn to_usize(value: u64) -> Result<usize, String> {
    value.try_into().map_err(|_| "an offset is too large".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: usize = 64;
    const ENTRY: usize = 56;

    /// An ELF header and one program header per (type, content), followed by the contents.
    fn elf(machine: Machine, segments: &[(u32, &[u8])]) -> Vec<u8> {
        let mut file = vec![0; HEADER + ENTRY * segments.len()];
        file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        file[16..18].copy_from_slice(&3u16.to_le_bytes());
        file[18..20].copy_from_slice(&(machine as u16).to_le_bytes());
        file[32..40].copy_from_slice(&(HEADER as u64).to_le_bytes());
        file[54..56].copy_from_slice(&(ENTRY as u16).to_le_bytes());
        file[56..58].copy_from_slice(&(segments.len() as u16).to_le_bytes());
        for (index, (kind, content)) in segments.iter().enumerate() {
            let at = HEADER + index * ENTRY;
            let offset = file.len() as u64;
            file[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            file[at + 8..at + 16].copy_from_slice(&offset.to_le_bytes());
            file[at + 32..at + 40].copy_from_slice(&(content.len() as u64).to_le_bytes());
            file.extend_from_slice(content);
        }
        file
    }

    fn dynamic(tags: &[u64]) -> Vec<u8> {
        tags.iter().flat_map(|tag| [tag.to_le_bytes(), 7u64.to_le_bytes()]).flatten().collect()
    }

    fn error(file: &[u8]) -> String {
        check_static(file, Machine::X86_64).expect_err("must be refused")
    }

    #[test]
    fn a_static_program_passes() {
        for machine in [Machine::X86_64, Machine::Aarch64] {
            assert_eq!(check_static(&elf(machine, &[(1, b"code")]), machine), Ok(()));
        }
    }

    #[test]
    fn a_static_position_independent_program_passes() {
        // It has a dynamic section for its own relocations. What follows the end mark does not count.
        let file = elf(Machine::X86_64, &[(1, b"code"), (2, &dynamic(&[5, 0, 1]))]);
        assert_eq!(check_static(&file, Machine::X86_64), Ok(()));
    }

    #[test]
    fn a_program_with_an_interpreter_is_refused() {
        assert!(error(&elf(Machine::X86_64, &[(3, b"/lib/ld-musl-x86_64.so.1\0")])).contains("interpreter"));
    }

    #[test]
    fn a_program_with_a_needed_library_is_refused() {
        assert!(error(&elf(Machine::X86_64, &[(2, &dynamic(&[5, 1, 0]))])).contains("shared library"));
    }

    #[test]
    fn another_architecture_is_refused() {
        assert!(error(&elf(Machine::Aarch64, &[(1, b"code")])).contains("architecture"));
    }

    #[test]
    fn other_files_are_refused() {
        assert!(error(b"").contains("not an ELF file"));
        assert!(error(&[b'#'; 200]).contains("not an ELF file"));
        assert!(error(&elf(Machine::X86_64, &[])).contains("program header"));
    }

    #[test]
    fn a_file_cut_at_any_place_is_refused() {
        let file = elf(Machine::X86_64, &[(1, b"code"), (2, &dynamic(&[5, 0]))]);
        assert_eq!(check_static(&file, Machine::X86_64), Ok(()));
        for length in 0..file.len() {
            assert!(check_static(&file[..length], Machine::X86_64).is_err(), "cut at {length}");
        }
    }

    #[test]
    fn huge_offsets_do_not_overflow() {
        let mut header = elf(Machine::X86_64, &[(1, b"code")]);
        header[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(check_static(&header, Machine::X86_64).is_err());
        let mut segment = elf(Machine::X86_64, &[(2, &dynamic(&[0]))]);
        segment[HEADER + 8..HEADER + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(check_static(&segment, Machine::X86_64).is_err());
    }
}
