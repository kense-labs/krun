//! Pinned PE content identity, matching Web's `peSigningContent` for x64 DLLs.
use std::io::{Read, Seek, SeekFrom};

use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};

const CHECKSUM: u64 = 64;
const SECURITY_DIRECTORY: u64 = 112 + 4 * 8;
const SECURITY_DIRECTORY_END: usize = SECURITY_DIRECTORY as usize + 8;

pub(crate) fn dll_signing_content(source: &mut (impl Read + Seek)) -> Result<String> {
    pe_signing_content(source, true)
}

#[cfg_attr(not(any(test, all(windows, target_arch = "x86_64"))), allow(dead_code))]
#[allow(dead_code)]
pub(crate) fn exe_signing_content(source: &mut (impl Read + Seek)) -> Result<String> {
    pe_signing_content(source, false)
}

fn pe_signing_content(source: &mut (impl Read + Seek), expect_dll: bool) -> Result<String> {
    let file_size = source.seek(SeekFrom::End(0))?;
    source.rewind()?;
    let mut dos = [0; 64];
    source.read_exact(&mut dos)?;
    let pe_offset = u64::from(u32::from_le_bytes(dos[60..64].try_into()?));
    ensure!(dos[..2] == *b"MZ" && pe_offset >= 64, "invalid PE header");

    source.seek(SeekFrom::Start(pe_offset))?;
    let mut coff = [0; 24];
    source.read_exact(&mut coff)?;
    let is_dll = u16::from_le_bytes(coff[22..24].try_into()?) & 0x2000 != 0;
    ensure!(
        coff[..4] == *b"PE\0\0"
            && u16::from_le_bytes(coff[4..6].try_into()?) == 0x8664
            && is_dll == expect_dll,
        if expect_dll {
            "expected a Windows x64 PE DLL"
        } else {
            "expected a Windows x64 PE executable"
        }
    );
    let optional_start = pe_offset + 24;
    let optional_size = usize::from(u16::from_le_bytes(coff[20..22].try_into()?));
    let optional_end = optional_start + optional_size as u64;
    ensure!(
        optional_size >= SECURITY_DIRECTORY_END && optional_end <= file_size,
        "invalid DLL optional header size"
    );
    let mut optional = [0; SECURITY_DIRECTORY_END];
    source.read_exact(&mut optional)?;
    ensure!(
        u16::from_le_bytes(optional[..2].try_into()?) == 0x20b
            && u32::from_le_bytes(optional[108..112].try_into()?) >= 5,
        "invalid DLL security directory"
    );
    let security = &optional[SECURITY_DIRECTORY as usize..];
    let certificate = u64::from(u32::from_le_bytes(security[..4].try_into()?));
    let certificate_size = u64::from(u32::from_le_bytes(security[4..].try_into()?));
    let body_size = match (certificate, certificate_size) {
        (0, 0) => file_size,
        (offset, length)
            if offset >= optional_end
                && offset % 8 == 0
                && length >= 8
                && offset + length == file_size =>
        {
            offset
        }
        _ => anyhow::bail!("invalid DLL certificate range"),
    };

    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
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
    append(optional_start + CHECKSUM, 4)?;
    append(optional_start + SECURITY_DIRECTORY, 8)?;
    append(body_size, 0)?;
    hash.update(&[0; 8][..((8 - body_size % 8) % 8) as usize]);
    Ok(format!("{:x}", hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::dll_signing_content;
    use std::io::Cursor;

    fn fixture(signed: bool) -> Vec<u8> {
        let mut bytes = vec![0; if signed { 536 } else { 511 }];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64_u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664_u16.to_le_bytes());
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
    fn signing_preserves_dll_identity_and_code_changes_do_not() {
        let original = dll_signing_content(&mut Cursor::new(fixture(false))).unwrap();
        let mut signed = fixture(true);
        assert_eq!(
            dll_signing_content(&mut Cursor::new(&signed)).unwrap(),
            original
        );
        signed[400] += 1;
        assert_ne!(
            dll_signing_content(&mut Cursor::new(&signed)).unwrap(),
            original
        );
    }

    #[test]
    fn rejects_bad_certificate_spans_and_pe_layouts() {
        for (field, value) in [(232, 0_u32), (232, 120), (232, 511), (236, 16)] {
            let mut bytes = fixture(true);
            bytes[field..field + 4].copy_from_slice(&value.to_le_bytes());
            assert!(dll_signing_content(&mut Cursor::new(bytes)).is_err());
        }
        let mut wrong_machine = fixture(false);
        wrong_machine[68] = 0x4c;
        assert!(dll_signing_content(&mut Cursor::new(wrong_machine)).is_err());
        assert!(dll_signing_content(&mut Cursor::new(vec![0; 23])).is_err());
    }

    #[test]
    fn signing_preserves_exe_identity_and_rejects_dll_mismatch() {
        let mut unsigned = fixture(false);
        unsigned[64 + 22..64 + 24].copy_from_slice(&0x0002u16.to_le_bytes());
        let mut signed = fixture(true);
        signed[64 + 22..64 + 24].copy_from_slice(&0x0002u16.to_le_bytes());

        let expected = super::exe_signing_content(&mut Cursor::new(&unsigned)).unwrap();
        assert_eq!(
            super::exe_signing_content(&mut Cursor::new(&signed)).unwrap(),
            expected
        );
        assert!(dll_signing_content(&mut Cursor::new(&unsigned)).is_err());
        assert!(super::exe_signing_content(&mut Cursor::new(&fixture(false))).is_err());
    }
}
