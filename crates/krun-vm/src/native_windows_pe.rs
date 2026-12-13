//! Pinned PE content identity for Windows x64 (`0x8664`) and ARM64 (`0xAA64`) PE32+ binaries.
use std::io::{Read, Seek, SeekFrom};

use crate::protocol::FastSha256;
use anyhow::{Result, ensure};

const CHECKSUM: u64 = 64;
const SECURITY_DIRECTORY: u64 = 112 + 4 * 8;
pub(crate) const SECURITY_DIRECTORY_END: usize = SECURITY_DIRECTORY as usize + 8;

/// COFF `IMAGE_FILE_MACHINE_AMD64` (`x86_64`).
pub(crate) const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
/// COFF `IMAGE_FILE_MACHINE_ARM64` (`aarch64`).
pub(crate) const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

/// Native PE COFF machine type for the active Windows architecture.
#[cfg(target_arch = "aarch64")]
pub(crate) const NATIVE_PE_MACHINE: u16 = IMAGE_FILE_MACHINE_ARM64;
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const NATIVE_PE_MACHINE: u16 = IMAGE_FILE_MACHINE_AMD64;

/// Validated PE32+ Authenticode signing-content layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeLayout {
    pub(crate) machine: u16,
    pub(crate) checksum_offset: u64,
    pub(crate) security_dir_offset: u64,
    pub(crate) body_size: u64,
    pub(crate) pad_bytes: usize,
}

/// Pure, bounds- and overflow-checked PE32+ Authenticode header layout parser.
pub(crate) fn parse_pe_layout(
    pe_offset: u64,
    coff: &[u8; 24],
    optional: &[u8; SECURITY_DIRECTORY_END],
    file_size: u64,
    expect_dll: bool,
    expected_machine: u16,
) -> std::result::Result<PeLayout, &'static str> {
    if pe_offset < 64 {
        return Err("invalid PE offset");
    }
    let machine = u16::from_le_bytes([coff[4], coff[5]]);
    let is_dll = u16::from_le_bytes([coff[22], coff[23]]) & 0x2000 != 0;
    if !(coff[..4] == *b"PE\0\0" && machine == expected_machine && is_dll == expect_dll) {
        return Err(if expect_dll {
            match expected_machine {
                IMAGE_FILE_MACHINE_ARM64 => "expected a Windows ARM64 PE DLL",
                _ => "expected a Windows x64 PE DLL",
            }
        } else {
            match expected_machine {
                IMAGE_FILE_MACHINE_ARM64 => "expected a Windows ARM64 PE executable",
                _ => "expected a Windows x64 PE executable",
            }
        });
    }
    let optional_start = pe_offset
        .checked_add(24)
        .ok_or("PE optional header offset overflow")?;
    let optional_size = u64::from(u16::from_le_bytes([coff[20], coff[21]]));
    let optional_end = optional_start
        .checked_add(optional_size)
        .ok_or("PE optional header end overflow")?;
    if !(optional_size >= SECURITY_DIRECTORY_END as u64 && optional_end <= file_size) {
        return Err("invalid DLL optional header size");
    }
    if !(u16::from_le_bytes([optional[0], optional[1]]) == 0x20b
        && u32::from_le_bytes([optional[108], optional[109], optional[110], optional[111]]) >= 5)
    {
        return Err("invalid DLL security directory");
    }
    let sec = SECURITY_DIRECTORY as usize;
    let certificate = u64::from(u32::from_le_bytes([
        optional[sec],
        optional[sec + 1],
        optional[sec + 2],
        optional[sec + 3],
    ]));
    let certificate_size = u64::from(u32::from_le_bytes([
        optional[sec + 4],
        optional[sec + 5],
        optional[sec + 6],
        optional[sec + 7],
    ]));
    let body_size = match (certificate, certificate_size) {
        (0, 0) => file_size,
        (offset, length) => {
            let end = offset
                .checked_add(length)
                .ok_or("DLL certificate range overflow")?;
            if offset >= optional_end && offset % 8 == 0 && length >= 8 && end == file_size {
                offset
            } else {
                return Err("invalid DLL certificate range");
            }
        }
    };
    let checksum_offset = optional_start
        .checked_add(CHECKSUM)
        .ok_or("PE checksum offset overflow")?;
    let security_dir_offset = optional_start
        .checked_add(SECURITY_DIRECTORY)
        .ok_or("PE security directory offset overflow")?;
    let pad_bytes = ((8 - (body_size % 8)) % 8) as usize;
    Ok(PeLayout {
        machine,
        checksum_offset,
        security_dir_offset,
        body_size,
        pad_bytes,
    })
}

/// Inspect the COFF machine field of a PE DLL (returns `0x8664` for x64 or `0xAA64` for ARM64).
#[allow(dead_code)]
pub(crate) fn detect_pe_dll_machine(source: &mut (impl Read + Seek)) -> Result<u16> {
    let file_size = source.seek(SeekFrom::End(0))?;
    ensure!(file_size >= 64 + 24, "PE file too small");
    source.rewind()?;
    let mut dos = [0u8; 64];
    source.read_exact(&mut dos)?;
    let pe_offset = u64::from(u32::from_le_bytes(dos[60..64].try_into()?));
    ensure!(
        dos[..2] == *b"MZ" && pe_offset >= 64 && pe_offset.saturating_add(24) <= file_size,
        "invalid PE header"
    );
    source.seek(SeekFrom::Start(pe_offset))?;
    let mut coff = [0u8; 24];
    source.read_exact(&mut coff)?;
    ensure!(coff[..4] == *b"PE\0\0", "invalid PE signature");
    let is_dll = u16::from_le_bytes([coff[22], coff[23]]) & 0x2000 != 0;
    ensure!(is_dll, "expected a PE DLL");
    Ok(u16::from_le_bytes([coff[4], coff[5]]))
}

#[allow(dead_code)]
pub(crate) fn dll_signing_content(source: &mut (impl Read + Seek)) -> Result<String> {
    pe_signing_content_for_machine(source, true, NATIVE_PE_MACHINE)
}

#[allow(dead_code)]
pub(crate) fn dll_signing_content_for_machine(
    source: &mut (impl Read + Seek),
    expected_machine: u16,
) -> Result<String> {
    pe_signing_content_for_machine(source, true, expected_machine)
}

#[allow(dead_code)]
pub(crate) fn exe_signing_content(source: &mut (impl Read + Seek)) -> Result<String> {
    pe_signing_content_for_machine(source, false, NATIVE_PE_MACHINE)
}

fn pe_signing_content_for_machine(
    source: &mut (impl Read + Seek),
    expect_dll: bool,
    expected_machine: u16,
) -> Result<String> {
    let file_size = source.seek(SeekFrom::End(0))?;
    source.rewind()?;
    let mut dos = [0; 64];
    source.read_exact(&mut dos)?;
    let pe_offset = u64::from(u32::from_le_bytes(dos[60..64].try_into()?));
    ensure!(dos[..2] == *b"MZ" && pe_offset >= 64, "invalid PE header");

    source.seek(SeekFrom::Start(pe_offset))?;
    let mut coff = [0; 24];
    source.read_exact(&mut coff)?;
    let mut optional = [0; SECURITY_DIRECTORY_END];
    source.read_exact(&mut optional)?;
    let layout = parse_pe_layout(
        pe_offset,
        &coff,
        &optional,
        file_size,
        expect_dll,
        expected_machine,
    )
    .map_err(anyhow::Error::msg)?;

    let mut hash = FastSha256::new();
    let mut buffer = vec![0u8; 256 * 1024];
    source.rewind()?;
    let mut append = |end: u64, masked_size: usize| -> Result<()> {
        let mut remaining = end - source.stream_position()?;
        while remaining > 0 {
            let count = remaining.min(buffer.len() as u64) as usize;
            source.read_exact(&mut buffer[..count])?;
            hash.update(&buffer[..count]);
            remaining -= count as u64;
        }
        source.seek(SeekFrom::Current(masked_size as i64))?;
        hash.update(&[0; 8][..masked_size]);
        Ok(())
    };
    append(layout.checksum_offset, 4)?;
    append(layout.security_dir_offset, 8)?;
    append(layout.body_size, 0)?;
    hash.update(&[0; 8][..layout.pad_bytes]);
    Ok(hash.finalize_hex())
}

#[cfg(test)]
mod tests {
    use super::{
        IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, detect_pe_dll_machine,
        dll_signing_content_for_machine, pe_signing_content_for_machine,
    };
    use std::io::Cursor;

    fn fixture_for(signed: bool, machine: u16) -> Vec<u8> {
        let mut bytes = vec![0; if signed { 536 } else { 511 }];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64_u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&machine.to_le_bytes());
        bytes[84..86].copy_from_slice(&240_u16.to_le_bytes());
        bytes[86..88].copy_from_slice(&0x2000_u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[196..200].copy_from_slice(&16_u32.to_le_bytes());
        bytes[400] = 42;
        if signed {
            bytes[152..156].copy_from_slice(&100_u32.to_le_bytes());
            bytes[232..236].copy_from_slice(&512_u32.to_le_bytes());
            bytes[236..240].copy_from_slice(&24_u32.to_le_bytes());
            bytes[512..].fill(9);
        }
        bytes
    }

    #[test]
    fn signing_preserves_dll_identity_for_x64_and_arm64() {
        for machine in [IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64] {
            let unsigned = fixture_for(false, machine);
            assert_eq!(
                detect_pe_dll_machine(&mut Cursor::new(&unsigned)).unwrap(),
                machine
            );
            let original =
                dll_signing_content_for_machine(&mut Cursor::new(&unsigned), machine).unwrap();
            let mut signed = fixture_for(true, machine);
            assert_eq!(
                dll_signing_content_for_machine(&mut Cursor::new(&signed), machine).unwrap(),
                original
            );
            signed[400] += 1;
            assert_ne!(
                dll_signing_content_for_machine(&mut Cursor::new(&signed), machine).unwrap(),
                original
            );
        }
    }

    #[test]
    fn rejects_cross_architecture_and_bad_certificate_spans() {
        let arm64 = fixture_for(false, IMAGE_FILE_MACHINE_ARM64);
        let x64 = fixture_for(false, IMAGE_FILE_MACHINE_AMD64);
        assert!(
            dll_signing_content_for_machine(&mut Cursor::new(&arm64), IMAGE_FILE_MACHINE_AMD64)
                .is_err()
        );
        assert!(
            dll_signing_content_for_machine(&mut Cursor::new(&x64), IMAGE_FILE_MACHINE_ARM64)
                .is_err()
        );

        for (field, value) in [(232, 0_u32), (232, 120), (232, 511), (236, 16)] {
            let mut bytes = fixture_for(true, IMAGE_FILE_MACHINE_ARM64);
            bytes[field..field + 4].copy_from_slice(&value.to_le_bytes());
            assert!(
                dll_signing_content_for_machine(&mut Cursor::new(bytes), IMAGE_FILE_MACHINE_ARM64)
                    .is_err()
            );
        }
        assert!(
            dll_signing_content_for_machine(&mut Cursor::new(vec![0; 23]), IMAGE_FILE_MACHINE_AMD64)
                .is_err()
        );
    }

    #[test]
    fn signing_preserves_exe_identity_and_rejects_dll_mismatch() {
        for machine in [IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64] {
            let mut unsigned = fixture_for(false, machine);
            unsigned[64 + 22..64 + 24].copy_from_slice(&0x0002u16.to_le_bytes());
            let mut signed = fixture_for(true, machine);
            signed[64 + 22..64 + 24].copy_from_slice(&0x0002u16.to_le_bytes());

            let expected =
                pe_signing_content_for_machine(&mut Cursor::new(&unsigned), false, machine)
                    .unwrap();
            assert_eq!(
                pe_signing_content_for_machine(&mut Cursor::new(&signed), false, machine).unwrap(),
                expected
            );
            assert!(
                dll_signing_content_for_machine(&mut Cursor::new(&unsigned), machine).is_err()
            );
            assert!(
                pe_signing_content_for_machine(&mut Cursor::new(fixture_for(false, machine)), false, machine)
                    .is_err()
            );
        }
    }
}

#[cfg(kani)]
mod bmc_proofs {
    use super::*;

    /// Rule R11a (verification/bmc-rules.md): `parse_pe_layout` never panics, overflows, or
    /// indexes out of bounds across all symbolic PE headers (`pe_offset`, `file_size`, `coff`,
    /// `optional`) for both `IMAGE_FILE_MACHINE_AMD64` (`0x8664`) and
    /// `IMAGE_FILE_MACHINE_ARM64` (`0xAA64`), and every accepted layout yields strictly ordered,
    /// in-bounds Authenticode hashing offsets and 8-byte-aligned body padding.
    #[kani::proof]
    fn pe_layout_parser_wire_safety_x64_and_arm64() {
        let pe_offset: u64 = kani::any(); // bound: none, full u64 range
        let file_size: u64 = kani::any(); // bound: none, full u64 range
        let coff: [u8; 24] = kani::any(); // bound: exact 24-byte PE+COFF header
        let mut optional = [0u8; SECURITY_DIRECTORY_END];
        // Populate all fields read by parse_pe_layout symbolically (Magic, NumberOfRvaAndSizes,
        // Security Directory offset & size); remaining optional-header bytes are unread.
        let magic: [u8; 2] = kani::any();
        let num_rvas: [u8; 4] = kani::any();
        let sec_dir: [u8; 8] = kani::any();
        optional[0..2].copy_from_slice(&magic);
        optional[108..112].copy_from_slice(&num_rvas);
        let sec = SECURITY_DIRECTORY as usize;
        optional[sec..sec + 8].copy_from_slice(&sec_dir);
        let expect_dll: bool = kani::any();
        let expected_machine = if kani::any::<bool>() {
            IMAGE_FILE_MACHINE_AMD64
        } else {
            IMAGE_FILE_MACHINE_ARM64
        };

        let res = parse_pe_layout(
            pe_offset,
            &coff,
            &optional,
            file_size,
            expect_dll,
            expected_machine,
        );
        kani::cover!(res.is_err(), "invalid PE rejected");
        kani::cover!(
            matches!(res, Ok(l) if l.machine == IMAGE_FILE_MACHINE_AMD64 && expect_dll && l.body_size == file_size),
            "unsigned x64 DLL accepted"
        );
        kani::cover!(
            matches!(res, Ok(l) if l.machine == IMAGE_FILE_MACHINE_AMD64 && expect_dll && l.body_size < file_size),
            "signed x64 DLL accepted"
        );
        kani::cover!(
            matches!(res, Ok(l) if l.machine == IMAGE_FILE_MACHINE_ARM64 && expect_dll && l.body_size == file_size),
            "unsigned ARM64 DLL accepted"
        );
        kani::cover!(
            matches!(res, Ok(l) if l.machine == IMAGE_FILE_MACHINE_ARM64 && expect_dll && l.body_size < file_size),
            "signed ARM64 DLL accepted"
        );
        kani::cover!(
            matches!(res, Ok(l) if l.machine == IMAGE_FILE_MACHINE_ARM64 && !expect_dll),
            "ARM64 EXE accepted"
        );

        if let Ok(layout) = res {
            assert_eq!(layout.machine, expected_machine);
            assert!(layout.checksum_offset >= 64 + 24 + CHECKSUM);
            assert!(layout.checksum_offset.checked_add(4).unwrap() <= layout.security_dir_offset);
            assert!(layout.security_dir_offset.checked_add(8).unwrap() <= layout.body_size);
            assert!(layout.body_size <= file_size);
            assert!(layout.pad_bytes < 8);
            assert_eq!(
                layout.body_size.wrapping_add(layout.pad_bytes as u64) % 8,
                0
            );
            let cert_off = u64::from(u32::from_le_bytes([sec_dir[0], sec_dir[1], sec_dir[2], sec_dir[3]]));
            let cert_len = u64::from(u32::from_le_bytes([sec_dir[4], sec_dir[5], sec_dir[6], sec_dir[7]]));
            if cert_off != 0 || cert_len != 0 {
                assert!(layout.body_size < file_size);
                assert_eq!(layout.body_size % 8, 0);
                assert_eq!(layout.pad_bytes, 0);
            }
        }
    }

    /// Rule R11b (verification/bmc-rules.md): `parse_pe_layout` strictly rejects cross-architecture
    /// substitution (x64 vs ARM64), EXE/DLL type confusion, and malformed Authenticode certificate
    /// spans that do not end at exact EOF or overlap the optional header.
    #[kani::proof]
    fn pe_layout_rejects_cross_arch_and_type_confusion() {
        let pe_offset: u64 = kani::any();
        let file_size: u64 = kani::any();
        let coff: [u8; 24] = kani::any();
        let mut optional = [0u8; SECURITY_DIRECTORY_END];
        let magic: [u8; 2] = kani::any();
        let num_rvas: [u8; 4] = kani::any();
        let sec_dir: [u8; 8] = kani::any();
        optional[0..2].copy_from_slice(&magic);
        optional[108..112].copy_from_slice(&num_rvas);
        let sec = SECURITY_DIRECTORY as usize;
        optional[sec..sec + 8].copy_from_slice(&sec_dir);
        let expect_dll: bool = kani::any();
        let expected_machine = if kani::any::<bool>() {
            IMAGE_FILE_MACHINE_AMD64
        } else {
            IMAGE_FILE_MACHINE_ARM64
        };

        let machine_in_hdr = u16::from_le_bytes([coff[4], coff[5]]);
        let is_dll_in_hdr = u16::from_le_bytes([coff[22], coff[23]]) & 0x2000 != 0;
        let cert_off = u64::from(u32::from_le_bytes([sec_dir[0], sec_dir[1], sec_dir[2], sec_dir[3]]));
        let cert_len = u64::from(u32::from_le_bytes([sec_dir[4], sec_dir[5], sec_dir[6], sec_dir[7]]));

        let res = parse_pe_layout(
            pe_offset,
            &coff,
            &optional,
            file_size,
            expect_dll,
            expected_machine,
        );

        let cross_arch = (machine_in_hdr == IMAGE_FILE_MACHINE_AMD64
            && expected_machine == IMAGE_FILE_MACHINE_ARM64)
            || (machine_in_hdr == IMAGE_FILE_MACHINE_ARM64
                && expected_machine == IMAGE_FILE_MACHINE_AMD64);
        let type_mismatch = is_dll_in_hdr != expect_dll;
        let trailing_garbage_cert =
            (cert_off != 0 || cert_len != 0) && cert_off.checked_add(cert_len) != Some(file_size);

        kani::cover!(cross_arch && res.is_err(), "cross-arch rejected");
        kani::cover!(type_mismatch && res.is_err(), "DLL/EXE confusion rejected");
        kani::cover!(trailing_garbage_cert && res.is_err(), "malformed cert span rejected");

        if cross_arch || type_mismatch || trailing_garbage_cert {
            assert!(res.is_err());
        }
    }
}
