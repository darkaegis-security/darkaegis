//! Refuse incompatible hook ABIs before an optional observer is attached.
#[derive(Clone, Copy)]
struct Entry {
    name: usize,
    kind: u32,
    value: u32,
    extra: usize,
    count: usize,
}
pub(super) fn validate(bytes: &[u8]) -> Result<(), String> {
    let bad = || "unsupported notification actor kernel contract".to_owned();
    let word = |p: usize| -> Result<u32, String> {
        Ok(u32::from_le_bytes(
            bytes
                .get(p..p + 4)
                .ok_or_else(bad)?
                .try_into()
                .map_err(|_| bad())?,
        ))
    };
    if bytes.len() > 32 * 1024 * 1024 || bytes.get(..4) != Some(&[0x9f, 0xeb, 1, 0]) {
        return Err(bad());
    }
    let header = word(4)? as usize;
    let start = header.checked_add(word(8)? as usize).ok_or_else(bad)?;
    let end = start.checked_add(word(12)? as usize).ok_or_else(bad)?;
    let strings = header.checked_add(word(16)? as usize).ok_or_else(bad)?;
    let strings_end = strings.checked_add(word(20)? as usize).ok_or_else(bad)?;
    if header < 24 || end > bytes.len() || strings_end > bytes.len() {
        return Err(bad());
    }
    let name = |offset: usize| -> Result<&str, String> {
        let b = bytes.get(strings + offset..strings_end).ok_or_else(bad)?;
        let n = b.iter().position(|v| *v == 0).ok_or_else(bad)?;
        std::str::from_utf8(&b[..n]).map_err(|_| bad())
    };
    let mut entries = vec![Entry {
        name: 0,
        kind: 0,
        value: 0,
        extra: 0,
        count: 0,
    }];
    let mut p = start;
    while p < end {
        let info = word(p + 4)?;
        let kind = (info >> 24) & 31;
        let count = (info & 65535) as usize;
        let extra = p + 12;
        let size = match kind {
            1 | 14 | 17 => 4,
            2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => 0,
            3 => 12,
            4 | 5 | 15 | 19 => 12 * count,
            6 | 13 => 8 * count,
            _ => return Err(bad()),
        };
        entries.push(Entry {
            name: word(p)? as usize,
            kind,
            value: word(p + 8)?,
            extra,
            count,
        });
        p = extra.checked_add(size).ok_or_else(bad)?;
        if p > end {
            return Err(bad());
        }
    }
    let resolve = |mut id: u32| -> Result<Entry, String> {
        for _ in 0..16 {
            let e = *entries.get(id as usize).ok_or_else(bad)?;
            if matches!(e.kind, 8 | 9 | 10 | 11 | 18) {
                id = e.value;
            } else {
                return Ok(e);
            }
        }
        Err(bad())
    };
    let pointer = |id: u32, label: &str| -> Result<bool, String> {
        let e = resolve(id)?;
        if e.kind != 2 {
            return Ok(false);
        }
        let target = resolve(e.value)?;
        Ok(target.kind == 4 && name(target.name)? == label)
    };
    for (label, count) in [("fanotify_read", 4), ("fsnotify_destroy_event", 2)] {
        let mut found = None;
        for e in &entries {
            if e.kind == 12 && name(e.name)? == label {
                if found.replace(*e).is_some() {
                    return Err(bad());
                }
            }
        }
        let function = found.ok_or_else(bad)?;
        let proto = *entries.get(function.value as usize).ok_or_else(bad)?;
        if proto.kind != 13 || proto.count != count {
            return Err(bad());
        }
        let argument = |index: usize| word(proto.extra + 8 * index + 4);
        if label == "fanotify_read" {
            let result = resolve(proto.value)?;
            if !pointer(argument(0)?, "file")?
                || result.kind != 1
                || result.value != 8
                || word(result.extra)? & 255 != 64
                || word(result.extra)? >> 24 & 1 != 1
            {
                return Err(bad());
            }
        } else if proto.value != 0
            || !pointer(argument(0)?, "fsnotify_group")?
            || !pointer(argument(1)?, "fsnotify_event")?
        {
            return Err(bad());
        }
    }
    Ok(())
}
