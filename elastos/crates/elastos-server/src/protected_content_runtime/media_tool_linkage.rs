//! Whether a supplied media tool is self-contained: a native executable for
//! this system that loads no shared library from outside the operating system.
//! A tool linked to a package manager's libraries stops starting when that
//! package manager upgrades, and then every media preparation fails. The tool
//! is read, never run.

#[cfg(target_os = "macos")]
use object::read::macho::{
    FatArch, LoadCommandVariant, MachHeader, MachOFatFile32, MachOFatFile64,
};
use object::FileKind;

const NOT_NATIVE: &str = "is not a native executable for this system";
const NOT_SELF_CONTAINED: &str =
    "loads a shared library from outside the operating system; supply a self-contained (static) build";
const UNREADABLE: &str = "is not a readable executable";

/// Why a tool is refused, or `None` when it is self-contained.
pub(super) fn media_tool_linkage_refusal(bytes: &[u8]) -> Option<&'static str> {
    host_linkage(bytes).err()
}

/// macOS: Mach-O, every slice of a universal binary, and every library it
/// loads under `/usr/lib/` or `/System/`.
#[cfg(target_os = "macos")]
fn host_linkage(bytes: &[u8]) -> Result<(), &'static str> {
    match FileKind::parse(bytes) {
        Ok(FileKind::MachOFat32) => {
            let fat = MachOFatFile32::parse(bytes).map_err(|_| UNREADABLE)?;
            fat_slices(bytes, fat.arches())
        }
        Ok(FileKind::MachOFat64) => {
            let fat = MachOFatFile64::parse(bytes).map_err(|_| UNREADABLE)?;
            fat_slices(bytes, fat.arches())
        }
        _ => macho_slice(bytes),
    }
}

#[cfg(target_os = "macos")]
fn fat_slices<Arch: FatArch>(bytes: &[u8], arches: &[Arch]) -> Result<(), &'static str> {
    if arches.is_empty() {
        return Err(UNREADABLE);
    }
    arches.iter().try_for_each(|arch| {
        let slice = arch.data(bytes).map_err(|_| UNREADABLE)?;
        macho_slice(slice)
    })
}

#[cfg(target_os = "macos")]
fn macho_slice(bytes: &[u8]) -> Result<(), &'static str> {
    use object::macho::{MachHeader32, MachHeader64};
    use object::Endianness;
    match FileKind::parse(bytes) {
        Ok(FileKind::MachO64) => macho_libraries::<MachHeader64<Endianness>>(bytes),
        Ok(FileKind::MachO32) => macho_libraries::<MachHeader32<Endianness>>(bytes),
        _ => Err(NOT_NATIVE),
    }
}

#[cfg(target_os = "macos")]
fn macho_libraries<Mach: MachHeader>(bytes: &[u8]) -> Result<(), &'static str> {
    let header = Mach::parse(bytes, 0).map_err(|_| UNREADABLE)?;
    let endian = header.endian().map_err(|_| UNREADABLE)?;
    if header.filetype(endian) != object::macho::MH_EXECUTE {
        return Err(NOT_NATIVE);
    }
    let mut commands = header
        .load_commands(endian, bytes, 0)
        .map_err(|_| UNREADABLE)?;
    while let Some(command) = commands.next().map_err(|_| UNREADABLE)? {
        if let LoadCommandVariant::Dylib(dylib) = command.variant().map_err(|_| UNREADABLE)? {
            let name = command
                .string(endian, dylib.dylib.name)
                .map_err(|_| UNREADABLE)?;
            if !is_system_library(name) {
                return Err(NOT_SELF_CONTAINED);
            }
        }
    }
    Ok(())
}

/// An absolute path under the system's own library roots. Relative forms
/// (`@rpath`, `@loader_path`) and any `..` step are not.
#[cfg(target_os = "macos")]
fn is_system_library(name: &[u8]) -> bool {
    (name.starts_with(b"/usr/lib/") || name.starts_with(b"/System/"))
        && !name.windows(3).any(|step| step == b"/..")
}

/// Linux: a 64-bit ELF executable with no program interpreter, so the kernel
/// loads it whole and no shared library can be resolved at all. Linux has no
/// fixed system library set to allow, so only a fully static build passes.
#[cfg(target_os = "linux")]
fn host_linkage(bytes: &[u8]) -> Result<(), &'static str> {
    use object::elf::{FileHeader64, ET_DYN, ET_EXEC, PT_INTERP};
    use object::read::elf::{FileHeader, ProgramHeader};
    use object::Endianness;
    if !matches!(FileKind::parse(bytes), Ok(FileKind::Elf64)) {
        return Err(NOT_NATIVE);
    }
    let header = FileHeader64::<Endianness>::parse(bytes).map_err(|_| UNREADABLE)?;
    let endian = header.endian().map_err(|_| UNREADABLE)?;
    if !matches!(header.e_type(endian), ET_EXEC | ET_DYN) {
        return Err(NOT_NATIVE);
    }
    let segments = header
        .program_headers(endian, bytes)
        .map_err(|_| UNREADABLE)?;
    if segments
        .iter()
        .any(|segment| segment.p_type(endian) == PT_INTERP)
    {
        return Err(NOT_SELF_CONTAINED);
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn host_linkage(bytes: &[u8]) -> Result<(), &'static str> {
    let _ = (bytes, FileKind::parse);
    Err(NOT_NATIVE)
}

/// A minimal native executable for this system, for tests that import tools:
/// it links `libraries` (on Linux, any library adds a program interpreter)
/// and ends with `tag`, so two fixtures differ byte for byte.
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn native_media_tool_for_test(tag: &[u8], libraries: &[&str]) -> Vec<u8> {
    const LC_LOAD_DYLIB: u32 = 0xc;
    let mut commands = Vec::new();
    for library in libraries {
        let mut name = library.as_bytes().to_vec();
        name.push(0);
        while (24 + name.len()) % 8 != 0 {
            name.push(0);
        }
        let size = (24 + name.len()) as u32;
        for word in [LC_LOAD_DYLIB, size, 24, 0, 0x1_0000, 0x1_0000] {
            commands.extend_from_slice(&word.to_le_bytes());
        }
        commands.extend_from_slice(&name);
    }
    let mut bytes = Vec::new();
    for word in [
        0xfeed_facf_u32, // MH_MAGIC_64
        0x0100_000c,     // CPU_TYPE_ARM64
        0,
        object::macho::MH_EXECUTE,
        libraries.len() as u32,
        commands.len() as u32,
        0,
        0,
    ] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.extend_from_slice(&commands);
    bytes.extend_from_slice(tag);
    bytes
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn native_media_tool_for_test(tag: &[u8], libraries: &[&str]) -> Vec<u8> {
    let interpreter = !libraries.is_empty();
    let phnum: u16 = u16::from(interpreter);
    let mut bytes = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    bytes.extend_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes()); // e_entry
    bytes.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    bytes.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    bytes.extend_from_slice(&0u32.to_le_bytes());
    for half in [64u16, 56, phnum, 64, 0, 0] {
        bytes.extend_from_slice(&half.to_le_bytes());
    }
    if interpreter {
        let path = b"/lib64/ld-linux-x86-64.so.2\0";
        let offset = 64u64 + 56;
        bytes.extend_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        bytes.extend_from_slice(&4u32.to_le_bytes());
        for value in [offset, 0, 0, path.len() as u64, path.len() as u64, 1] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(path);
    }
    bytes.extend_from_slice(tag);
    bytes
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn a_tool_that_loads_only_system_libraries_is_accepted() {
        assert_eq!(
            media_tool_linkage_refusal(&native_media_tool_for_test(b"x", &[])),
            None
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            media_tool_linkage_refusal(&native_media_tool_for_test(
                b"x",
                &[
                    "/usr/lib/libSystem.B.dylib",
                    "/System/Library/Frameworks/VideoToolbox.framework/Versions/A/VideoToolbox"
                ],
            )),
            None
        );
    }

    #[test]
    fn a_tool_that_loads_an_outside_library_is_refused() {
        let outside: &[&str] = if cfg!(target_os = "macos") {
            &[
                "/opt/homebrew/Cellar/ffmpeg/7.1.1_3/lib/libavdevice.61.dylib",
                "@rpath/libavcodec.dylib",
                "/usr/lib/../../opt/homebrew/lib/libx264.dylib",
            ]
        } else {
            &["libavcodec.so.61"]
        };
        for library in outside {
            assert_eq!(
                media_tool_linkage_refusal(&native_media_tool_for_test(b"x", &[library])),
                Some(NOT_SELF_CONTAINED),
                "{library}"
            );
        }
    }

    #[test]
    fn a_script_or_other_file_is_not_a_native_tool() {
        for bytes in [
            b"#!/bin/sh\nexec /opt/homebrew/bin/ffmpeg \"$@\"\n".as_slice(),
            b"ffmpeg".as_slice(),
            b"".as_slice(),
        ] {
            assert!(media_tool_linkage_refusal(bytes).is_some());
        }
    }

    /// Every slice of a universal binary is checked, not only the first.
    #[cfg(target_os = "macos")]
    #[test]
    fn every_slice_of_a_universal_tool_is_checked() {
        fn universal(slices: &[Vec<u8>]) -> Vec<u8> {
            const ALIGN: u32 = 12;
            let mut bytes = Vec::new();
            for word in [0xcafe_babe_u32, slices.len() as u32] {
                bytes.extend_from_slice(&word.to_be_bytes());
            }
            let mut offset = 1u32 << ALIGN;
            let mut placed = Vec::new();
            for slice in slices {
                for word in [0x0100_000c_u32, 0, offset, slice.len() as u32, ALIGN] {
                    bytes.extend_from_slice(&word.to_be_bytes());
                }
                placed.push(offset);
                offset += (slice.len() as u32).next_multiple_of(1 << ALIGN);
            }
            for (slice, at) in slices.iter().zip(placed) {
                bytes.resize(at as usize, 0);
                bytes.extend_from_slice(slice);
            }
            bytes
        }
        let clean = native_media_tool_for_test(b"a", &["/usr/lib/libSystem.B.dylib"]);
        let outside = native_media_tool_for_test(b"b", &["/opt/homebrew/lib/libavcodec.61.dylib"]);
        assert_eq!(
            media_tool_linkage_refusal(&universal(&[clean.clone(), clean.clone()])),
            None
        );
        assert_eq!(
            media_tool_linkage_refusal(&universal(&[clean, outside])),
            Some(NOT_SELF_CONTAINED)
        );
    }
}
