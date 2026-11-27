//! Validate the running kernel signature before loading a typed hook.
#[derive(Clone)]
struct Type {
    kind: u32,
    name: String,
    id: u32,
    extra: Vec<u32>,
}
fn word(data: &[u8], at: usize) -> Result<u32, String> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| "truncated BTF".into())
}
pub(super) fn check(
    data: &[u8],
    name: &str,
    arguments: usize,
    first: &str,
    return_bytes: u32,
) -> Result<(), String> {
    if data.get(..4) != Some(&[0x9f, 0xeb, 1, 0]) {
        return Err("unsupported BTF format".into());
    }
    let header = word(data, 4)? as usize;
    let begin = header + word(data, 8)? as usize;
    let end = begin + word(data, 12)? as usize;
    let strings_begin = header + word(data, 16)? as usize;
    let strings_end = strings_begin + word(data, 20)? as usize;
    if header < 24
        || begin < header
        || begin > end
        || end > data.len()
        || strings_begin < end
        || strings_end > data.len()
    {
        return Err("invalid BTF section bounds".into());
    }
    let strings = data
        .get(strings_begin..strings_end)
        .ok_or("BTF string range")?;
    let text = |offset: u32| -> Result<String, String> {
        let tail = strings.get(offset as usize..).ok_or("BTF name offset")?;
        let len = tail
            .iter()
            .position(|b| *b == 0)
            .ok_or("unterminated BTF name")?;
        String::from_utf8(tail[..len].to_vec()).map_err(|_| "non-UTF8 BTF identifier".into())
    };
    let mut types = vec![Type {
        kind: 0,
        name: String::new(),
        id: 0,
        extra: vec![],
    }];
    let mut at = begin;
    while at < end {
        let info = word(data, at + 4)?;
        let kind = (info >> 24) & 31;
        let count = (info & 0xffff) as usize;
        let bytes = match kind {
            1 | 14 | 17 => 4,
            3 => 12,
            4 | 5 | 15 | 19 => count * 12,
            6 | 13 => count * 8,
            0 | 2 | 7..=12 | 16 | 18 => 0,
            _ => return Err("unknown BTF type".into()),
        };
        let next = at + 12 + bytes;
        if next > end {
            return Err("BTF type range".into());
        }
        let extra = (0..bytes / 4)
            .map(|n| word(data, at + 12 + n * 4))
            .collect::<Result<Vec<_>, _>>()?;
        types.push(Type {
            kind,
            name: text(word(data, at)?)?,
            id: word(data, at + 8)?,
            extra,
        });
        at = next;
    }
    let resolve = |mut id: u32| -> Result<&Type, String> {
        for _ in 0..64 {
            let value = types.get(id as usize).ok_or("BTF type ID")?;
            if matches!(value.kind, 8..=11 | 18) {
                id = value.id
            } else {
                return Ok(value);
            }
        }
        Err("cyclic BTF type".into())
    };
    let matches: Vec<_> = types
        .iter()
        .filter(|t| t.kind == 12 && t.name == name)
        .collect();
    if matches.len() != 1 {
        return Err(format!("missing/ambiguous hook {name}"));
    }
    let signature = resolve(matches[0].id)?;
    if arguments == 0 || signature.kind != 13 || signature.extra.len() != arguments * 2 {
        return Err(format!("unqualified {name} parameter count"));
    }
    for parameter in signature.extra.chunks_exact(2) {
        let value = resolve(parameter[1])?;
        if value.kind != 2 && !(value.kind == 1 && (1..=8).contains(&value.id)) {
            return Err(format!("unqualified {name} argument slot"));
        }
    }
    let ret = resolve(signature.id)?;
    let return_matches = if return_bytes == 0 {
        signature.id == 0
    } else {
        ret.kind == 1
            && ret.id == return_bytes
            && ret.extra.first() == Some(&(1 << 24 | return_bytes * 8))
    };
    if !return_matches {
        return Err(format!("unqualified {name} return"));
    }
    let pointer = resolve(signature.extra[1])?;
    let pointee = resolve(pointer.id)?;
    if pointer.kind != 2 || pointee.kind != 4 || pointee.name != first {
        return Err(format!("unqualified {name} first argument"));
    }
    let pointer_to = |slot: usize, name: &str| -> Result<bool, String> {
        let p = resolve(signature.extra[slot * 2 + 1])?;
        if p.kind != 2 {
            return Ok(false);
        }
        let t = resolve(p.id)?;
        Ok(t.kind == 4 && t.name == name)
    };
    let integer = |slot: usize, bytes: u32, signed: bool| -> Result<bool, String> {
        let t = resolve(signature.extra[slot * 2 + 1])?;
        Ok(t.kind == 1
            && t.id == bytes
            && t.extra.first() == Some(&((if signed { 1 << 24 } else { 0 }) | bytes * 8)))
    };
    let slots_match = match name {
        "taskstats_exit" => {
            arguments == 2 && integer(1, 4, true)? && text(signature.extra[2])? == "group_dead"
        }
        "do_truncate" => {
            arguments == 5
                && pointer_to(1, "dentry")?
                && integer(2, 8, true)?
                && integer(3, 4, false)?
                && pointer_to(4, "file")?
        }
        "vfs_unlink" => {
            arguments == 4
                && pointer_to(1, "inode")?
                && pointer_to(2, "dentry")?
                && resolve(signature.extra[7])?.kind == 2
        }
        _ => true,
    };
    if !slots_match {
        return Err(format!("unqualified {name} observed argument types"));
    }
    Ok(())
}
