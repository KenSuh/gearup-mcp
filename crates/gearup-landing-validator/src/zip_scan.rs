use crate::{
    policy::{entry_limit, safe_path, FILE_LIMIT, RELEASE_LIMIT, UPLOAD_LIMIT_ZIP},
    LandingValidatorError as Error,
};
use std::{
    collections::{BTreeMap, HashMap},
    io::{Cursor, Read},
};
use zip::{unstable::read::ZipIterable, CompressionMethod};

pub type Files = BTreeMap<String, Vec<u8>>;

fn exact_zip_envelope(bytes: &[u8]) -> bool {
    const EOCD_SIZE: usize = 22;
    if !bytes.starts_with(b"PK\x03\x04") {
        return false;
    }
    let suffix = &bytes[bytes.len().saturating_sub(EOCD_SIZE + u16::MAX as usize)..];
    let Some(pos) = suffix
        .windows(EOCD_SIZE)
        .rposition(|w| w.starts_with(b"PK\x05\x06"))
    else {
        return false;
    };
    let comment = u16::from_le_bytes([suffix[pos + 20], suffix[pos + 21]]);
    let offset = bytes.len() - suffix.len() + pos;
    let directory_size = u32::from_le_bytes(suffix[pos + 12..pos + 16].try_into().unwrap());
    let directory_start = u32::from_le_bytes(suffix[pos + 16..pos + 20].try_into().unwrap());
    let zip64 = bytes[..offset]
        .get(offset.saturating_sub(20)..)
        .is_some_and(|s| s.starts_with(b"PK\x06\x07"));
    pos + EOCD_SIZE + usize::from(comment) == suffix.len()
        && (zip64 || u64::from(directory_start) + u64::from(directory_size) == offset as u64)
}

pub fn scan_zip(bytes: &[u8]) -> Result<Files, Error> {
    if bytes.is_empty() || bytes.len() > UPLOAD_LIMIT_ZIP {
        return Err(Error::new("UPLOAD_SIZE", ""));
    }
    if !exact_zip_envelope(bytes) {
        return Err(Error::new("INVALID_ZIP", ""));
    }
    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Default::default())?
        .enforce_header_consistency(true);
    if archive.len() > FILE_LIMIT {
        return Err(Error::new("ZIP_ENTRY_LIMIT", ""));
    }
    let mut files = Files::new();
    let mut paths = HashMap::new();
    let mut total = 0;
    let mut reader = Cursor::new(bytes);
    let mut starts_at_zero = false;
    for item in archive.files()? {
        let entry = item?;
        starts_at_zero |= entry.header_start() == 0;
        let name = entry.name()?.into_owned();
        let directory = name.ends_with('/');
        let path = name.strip_suffix('/').unwrap_or(&name);
        let err = |code| Error::new(code, path);
        if !safe_path(path)
            || name.as_bytes() != entry.name_raw()
            || paths.insert(path.to_ascii_lowercase(), directory).is_some()
        {
            return Err(err("ZIP_PATH"));
        }
        let mode = (entry.external_attributes() >> 16) & 0o170000;
        if mode != 0 && mode != if directory { 0o040000 } else { 0o100000 } {
            return Err(err("ZIP_SPECIAL_FILE"));
        }
        if entry.flags().as_u16() & 0x2041 != 0
            || !matches!(
                entry.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            )
        {
            return Err(err("ZIP_UNSUPPORTED_ENTRY"));
        }
        if directory {
            if entry.size() != 0 || (path != "assets" && !path.starts_with("assets/")) {
                return Err(err("ZIP_PATH"));
            }
            continue;
        }
        let size = entry.size();
        if size == 0 || size > entry_limit(path)?.min(RELEASE_LIMIT - total) as u64 {
            return Err(err("ZIP_EXPANDED_LIMIT"));
        }
        if size > entry.compressed_size().saturating_mul(50) {
            return Err(err("ZIP_COMPRESSION_RATIO"));
        }
        // The size is only a claim until the data has been read.
        let mut data = Vec::with_capacity((size as usize).min(64 * 1024));
        let file = entry.with_reader(&mut reader, Default::default())?;
        file.take(size + 1)
            .read_to_end(&mut data)
            .map_err(|_| err("ZIP_CHECKSUM"))?;
        if data.len() != size as usize {
            return Err(err("ZIP_CHECKSUM"));
        }
        total += data.len();
        files.insert(path.to_owned(), data);
    }
    if !starts_at_zero {
        return Err(Error::new("INVALID_ZIP", ""));
    }
    for path in paths.keys() {
        for (index, _) in path.match_indices('/') {
            if paths.get(&path[..index]) == Some(&false) {
                return Err(Error::new("ZIP_PATH", path));
            }
        }
    }
    Ok(files)
}
