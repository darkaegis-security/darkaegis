//! The LSM trampoline appends the previous verdict after the kernel parameters.
//! Refuse an unfamiliar signature before any program is attached, even in Audit.
use super::Result;

pub(super) const HOOKS: &[(&str, &str, u16)] = &[
    ("da_file_write", "file_permission", 2),
    ("da_path_trunc", "path_truncate", 1),
    ("da_file_trunc", "file_truncate", 1),
    ("da_rename", "inode_rename", 4),
    ("da_unlink", "inode_unlink", 2),
    ("da_mmap", "mmap_file", 4),
    ("da_mprotect", "file_mprotect", 3),
];

fn word(bytes: &[u8], offset: usize) -> Option<usize> {
    Some(u32::from_ne_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?) as usize)
}

pub(super) fn verify(bytes: &[u8], hooks: &[(&str, &str, u16)]) -> Result<()> {
    if bytes.get(..2) != Some(&0xeb9f_u16.to_ne_bytes()) || bytes.get(2) != Some(&1) {
        return Err("unsupported Linux BTF format".into());
    }
    let header = word(bytes, 4).ok_or("missing BTF header")?;
    let payload = bytes.get(header..).ok_or("invalid BTF header")?;
    let section = |offset| -> Option<&[u8]> {
        let start = word(bytes, offset)?;
        payload.get(start..start.checked_add(word(bytes, offset + 4)?)?)
    };
    let mut types = section(8).ok_or("invalid BTF types")?;
    let strings = section(16).ok_or("invalid BTF strings")?;
    let mut prototypes = vec![None]; // Type zero denotes void.
    let names = hooks
        .iter()
        .map(|(_, hook, _)| format!("bpf_lsm_{hook}"))
        .collect::<Vec<_>>();
    let mut functions = vec![None; hooks.len()];
    while !types.is_empty() {
        let info = word(types, 4).ok_or("short BTF type")?;
        let kind = (info >> 24) & 31;
        let count = info & 0xffff;
        if kind == 12 {
            let offset = word(types, 0).ok_or("short BTF function")?;
            let tail = strings.get(offset..).ok_or("invalid BTF name")?;
            if tail.starts_with(b"bpf_lsm_") {
                let len = tail
                    .iter()
                    .position(|c| *c == 0)
                    .ok_or("unterminated BTF name")?;
                if let Some(i) = names
                    .iter()
                    .position(|name| name.as_bytes() == &tail[..len])
                {
                    functions[i] = word(types, 8);
                }
            }
        }
        prototypes.push((kind == 13).then_some(count as u16));
        // Payload widths from the Linux UAPI linux/btf.h.
        let extra = match kind {
            1 | 14 | 17 => 4,
            3 => 12,
            4 | 5 | 15 | 19 => 12 * count,
            6 | 13 => 8 * count,
            0 | 2 | 7..=12 | 16 | 18 => 0,
            _ => return Err("unknown kernel BTF type".into()),
        };
        types = types.get(12 + extra..).ok_or("truncated BTF record")?;
    }
    for (i, (_, name, count)) in hooks.iter().enumerate() {
        if functions[i]
            .and_then(|id| prototypes.get(id))
            .copied()
            .flatten()
            != Some(*count)
        {
            return Err(format!("missing or incompatible {name} kernel hook").into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_running_kernel_btf_when_exposed() {
        if let Ok(bytes) = std::fs::read("/sys/kernel/btf/vmlinux") {
            verify(&bytes, &[]).expect("running kernel BTF");
        }
    }
    #[test]
    fn changed_parameter_count_and_missing_hooks_refuse_attachment() {
        let mut types = Vec::new();
        for word in [0u32, (13 << 24) | 1, 0, 0, 0, 1, 12 << 24, 1] {
            types.extend(word.to_ne_bytes());
        }
        let names = b"\0bpf_lsm_probe\0";
        let mut blob = Vec::from(0xeb9fu16.to_ne_bytes());
        blob.extend([1, 0]);
        for n in [
            24u32,
            0,
            types.len() as u32,
            types.len() as u32,
            names.len() as u32,
        ] {
            blob.extend(n.to_ne_bytes());
        }
        blob.extend(types);
        blob.extend(names);
        assert!(verify(&blob, &[("", "probe", 1)]).is_ok());
        assert!(verify(&blob, &[("", "probe", 2)]).is_err());
        assert!(verify(&blob, &[("", "absent", 1)]).is_err());
        assert!(verify(&blob[..20], HOOKS).is_err());
    }
}
