//! Streaming tar inspection, with no extraction or interpretation of scripts.
use super::{
    Result,
    io::{err, hex},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

#[derive(Clone, Debug)]
pub(super) struct Member {
    pub digest: String,
    pub bytes: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}
fn number(raw: &[u8]) -> Result<u64> {
    let s = std::str::from_utf8(raw)
        .map_err(|_| err("archive_number_invalid"))?
        .trim_matches(['\0', ' ']);
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| err("archive_number_invalid"))
}
fn text(raw: &[u8]) -> Result<String> {
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    if raw[end..].iter().any(|b| *b != 0) {
        return Err(err("archive_name_invalid"));
    }
    std::str::from_utf8(&raw[..end])
        .map(str::to_owned)
        .map_err(|_| err("archive_name_invalid"))
}
fn name(s: &str) -> Result<String> {
    let s = s.strip_prefix("./").unwrap_or(s).trim_end_matches('/');
    if s == "." || s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > 4096
        || s.starts_with('/')
        || s.chars().any(char::is_control)
        || s.split('/').any(|p| p.is_empty() || p == ".." || p == ".")
    {
        return Err(err("archive_path_refused"));
    }
    Ok(s.into())
}
fn pax(raw: &[u8]) -> Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    let mut cursor = 0;
    while cursor < raw.len() {
        let space = raw[cursor..]
            .iter()
            .position(|b| *b == b' ')
            .ok_or(err("archive_pax_invalid"))?
            + cursor;
        let length = std::str::from_utf8(&raw[cursor..space])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or(err("archive_pax_invalid"))?;
        let end = cursor
            .checked_add(length)
            .filter(|e| *e <= raw.len() && *e > space + 1)
            .ok_or(err("archive_pax_invalid"))?;
        if raw[end - 1] != b'\n' {
            return Err(err("archive_pax_invalid"));
        }
        let field = std::str::from_utf8(&raw[space + 1..end - 1])
            .map_err(|_| err("archive_pax_invalid"))?;
        let (key, value) = field.split_once('=').ok_or(err("archive_pax_invalid"))?;
        if key.is_empty()
            || key.starts_with("GNU.sparse")
            || key == "size"
            || result.insert(key.into(), value.into()).is_some()
        {
            return Err(err("archive_pax_unsupported"));
        }
        cursor = end;
    }
    Ok(result)
}
fn small<R: Read>(reader: &mut R, size: u64) -> Result<Vec<u8>> {
    if size > 65536 {
        return Err(err("archive_metadata_exceeded"));
    }
    let mut data = vec![0; size as usize];
    reader
        .read_exact(&mut data)
        .map_err(|_| err("archive_truncated"))?;
    Ok(data)
}

/// Inspect all headers, including those after a match. Duplicate selected names
/// and links cannot be hidden behind a first-match extraction shortcut.
pub(super) fn inspect(path: &Path, target: &str, pacman: bool) -> Result<(Member, Option<String>)> {
    let mut input = std::fs::File::open(path).map_err(|_| err("archive_unavailable"))?;
    let length = input
        .metadata()
        .map_err(|_| err("archive_unavailable"))?
        .len();
    if length > 512 * 1024 * 1024 {
        return Err(err("archive_decoded_size_exceeded"));
    }
    let mut matched = None;
    let mut info = None;
    let mut next_name = None;
    let mut global = BTreeMap::new();
    let mut local = BTreeMap::new();
    let mut terminated = false;
    for _ in 0..200000 {
        let mut header = [0u8; 512];
        input
            .read_exact(&mut header)
            .map_err(|_| err("archive_truncated"))?;
        if header.iter().all(|b| *b == 0) {
            let mut second = [0u8; 512];
            input
                .read_exact(&mut second)
                .map_err(|_| err("archive_truncated"))?;
            if second.iter().any(|b| *b != 0) {
                return Err(err("archive_termination_invalid"));
            }
            let mut tail = [0u8; 8192];
            loop {
                let n = input
                    .read(&mut tail)
                    .map_err(|_| err("archive_truncated"))?;
                if n == 0 {
                    break;
                }
                if tail[..n].iter().any(|b| *b != 0) {
                    return Err(err("archive_trailing_data"));
                }
            }
            terminated = true;
            break;
        }
        let sum: u64 = header
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        if number(&header[148..156])? != sum {
            return Err(err("archive_checksum_invalid"));
        }
        // GNU and POSIX tar headers; older/unknown dialects have no inferred meaning.
        if &header[257..263] != b"ustar\0" && &header[257..263] != b"ustar " {
            return Err(err("archive_format_unsupported"));
        }
        let mut path = text(&header[..100])?;
        if &header[257..263] == b"ustar\0" {
            let prefix = text(&header[345..500])?;
            if !prefix.is_empty() {
                path = format!("{prefix}/{path}");
            }
        }
        let size = number(&header[124..136])?;
        let data_start = input
            .stream_position()
            .map_err(|_| err("archive_read_failed"))?;
        let end = data_start
            .checked_add(size)
            .and_then(|n| n.checked_add((512 - size % 512) % 512))
            .filter(|n| *n <= length)
            .ok_or(err("archive_truncated"))?;
        let kind = header[156];
        if matches!(kind, b'x' | b'g' | b'L' | b'K') {
            let data = small(&mut input, size)?;
            match kind {
                b'x' => {
                    if !local.is_empty() {
                        return Err(err("archive_pax_invalid"));
                    }
                    local = pax(&data)?;
                }
                b'g' => {
                    for (key, value) in pax(&data)? {
                        global.insert(key, value);
                    }
                    if global.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > 65536 {
                        return Err(err("archive_metadata_exceeded"));
                    }
                }
                b'L' => {
                    if next_name.is_some() {
                        return Err(err("archive_name_invalid"));
                    }
                    next_name = Some(text(&data)?);
                }
                b'K' => {
                    return Err(err("archive_long_link_unsupported"));
                }
                _ => {}
            }
            input
                .seek(SeekFrom::Start(end))
                .map_err(|_| err("archive_read_failed"))?;
            continue;
        }
        let mut extended = global.clone();
        extended.extend(local.clone());
        if let Some(long) = next_name.take() {
            if extended.contains_key("path") {
                return Err(err("archive_name_ambiguous"));
            }
            path = long;
        }
        if let Some(value) = extended.get("path") {
            path = value.clone();
        }
        if kind != b'5' && path.ends_with('/') {
            return Err(err("archive_path_refused"));
        }
        let path = name(&path)?;
        if path == target || (pacman && path == ".PKGINFO") {
            if kind != 0 && kind != b'0' {
                return Err(err("archive_member_not_regular"));
            }
            if size > 32 * 1024 * 1024 {
                return Err(err("archive_member_size_exceeded"));
            }
            let mode = number(&header[100..108])?;
            if mode > 0o7777 {
                return Err(err("archive_member_metadata_unsupported"));
            }
            if extended
                .keys()
                .any(|k| matches!(k.as_str(), "uid" | "gid" | "mode" | "linkpath"))
            {
                return Err(err("archive_member_metadata_unsupported"));
            }
            let mut hash = Sha256::new();
            let mut remaining = size;
            let mut bytes = [0u8; 65536];
            let mut text = Vec::new();
            if path == ".PKGINFO" && size > 65536 {
                return Err(err("archive_metadata_exceeded"));
            }
            while remaining > 0 {
                let n = (remaining as usize).min(bytes.len());
                input
                    .read_exact(&mut bytes[..n])
                    .map_err(|_| err("archive_truncated"))?;
                hash.update(&bytes[..n]);
                if path == ".PKGINFO" {
                    text.extend_from_slice(&bytes[..n]);
                }
                remaining -= n as u64;
            }
            if path == target {
                if matched.is_some() {
                    return Err(err("archive_member_ambiguous"));
                }
                matched = Some(Member {
                    digest: hex(&hash.finalize()),
                    bytes: size,
                    mode: mode as u32,
                    uid: u32::try_from(number(&header[108..116])?)
                        .map_err(|_| err("archive_number_invalid"))?,
                    gid: u32::try_from(number(&header[116..124])?)
                        .map_err(|_| err("archive_number_invalid"))?,
                });
            }
            if path == ".PKGINFO" && pacman {
                if info.is_some() {
                    return Err(err("archive_member_ambiguous"));
                }
                info = Some(String::from_utf8(text).map_err(|_| err("package_metadata_invalid"))?);
            }
        }
        local.clear();
        input
            .seek(SeekFrom::Start(end))
            .map_err(|_| err("archive_read_failed"))?;
    }
    if !terminated || !local.is_empty() || next_name.is_some() {
        return Err(err("archive_incomplete"));
    }
    Ok((matched.ok_or(err("archive_member_missing"))?, info))
}
