//! Linux file operations. Keep directory descriptors open across validation,
//! staging and commit. Never unlink a name in an operator-selected directory.
use super::*;
use rustix::fs::{self as sys, AtFlags, Mode, OFlags, RenameFlags, ResolveFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub(super) const MAX_BYTES: u64 = 16 * 1024 * 1024;
const STAGE: &str = ".darkaegis-hold";
fn inode(m: &fs::Metadata) -> String {
    format!("{}:{}", m.dev(), m.ino())
}
fn version(m: &fs::Metadata) -> String {
    format!("{}:{}", m.ctime(), m.ctime_nsec())
}
fn directory(base: &File, name: &str) -> Result<File> {
    Ok(sys::openat2(
        base,
        name,
        OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::RDONLY,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?
    .into())
}
fn check_dir(file: &File, private: bool) -> Result<()> {
    let m = file.metadata()?;
    if m.uid() != rustix::process::geteuid().as_raw()
        || (private && m.mode() & 0o7777 != 0o700)
        || (!private && m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
    {
        return Err("unsafe directory ownership or permissions".into());
    }
    Ok(())
}
fn stage(parent: &File) -> Result<File> {
    match sys::mkdirat(parent, STAGE, Mode::RWXU) {
        Ok(()) => parent.sync_all()?,
        Err(Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }
    let dir = directory(parent, STAGE)?;
    check_dir(&dir, true)?;
    Ok(dir)
}

pub(super) fn scope_ok(s: &str) -> bool {
    matches!(s, "/tmp" | "/var/tmp")
        || (s.starts_with("/srv/")
            && s.len() <= 240
            && s[5..].split('/').all(|part| {
                !part.is_empty()
                    && !part.starts_with('.')
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            }))
}

pub(super) struct Target {
    parent: File,
    name: String,
    path: String,
}
impl Target {
    pub(super) fn open(path: &str, policy: &Policy) -> Result<Self> {
        let (base, name) = path.rsplit_once('/').ok_or("absolute path required")?;
        if path.len() > 512
            || name.is_empty()
            || matches!(name, "." | ".." | STAGE)
            || path.chars().any(|c| {
                c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
            || !policy.directories.iter().any(|d| d == base)
        {
            return Err("outside approved directories or invalid filename".into());
        }
        // No caller-supplied system paths. Only the explicitly configured
        // immediate directory is in scope, never a prefix or recursive walk.
        if !scope_ok(base) && !cfg!(test) {
            return Err("unsupported directory".into());
        }
        let anchor = if base.starts_with("/srv/") {
            "/srv"
        } else {
            base
        };
        let mut parent: File = sys::openat2(
            sys::CWD,
            anchor,
            OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::RDONLY,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?
        .into();
        check_dir(&parent, false)?;
        if anchor != base {
            for part in base[anchor.len() + 1..].split('/') {
                parent = directory(&parent, part)?;
                check_dir(&parent, false)?;
            }
        }
        // No device nodes, network, procfs or userspace filesystems.
        if !matches!(
            sys::fstatfs(&parent)?.f_type as u64,
            0xef53 | 0x58465342 | 0x9123683e | 0x01021994 | 0x794c7630 | 0xf2f52010
        ) {
            return Err("unsupported local filesystem".into());
        }
        Ok(Self {
            parent,
            name: name.into(),
            path: path.into(),
        })
    }
    pub(super) fn absent(&self) -> Result<()> {
        match sys::statat(&self.parent, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => Ok(()),
            Ok(_) => Err("destination occupied".into()),
            Err(e) => Err(e.into()),
        }
    }
    pub(super) fn parent_matches(&self, i: &Identity) -> Result<()> {
        if inode(&self.parent.metadata()?) != i.parent {
            return Err("original directory changed".into());
        }
        Ok(())
    }
    fn read(&self, dir: &File, name: &str) -> Result<(Identity, Vec<u8>)> {
        let pin: File = sys::openat2(
            dir,
            name,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )?
        .into();
        let m = pin.metadata()?;
        if !m.is_file() || m.nlink() != 1 || m.mode() & 0o7000 != 0 || m.len() > MAX_BYTES {
            return Err(
                "requires a single-link regular file without special mode bits, up to 16 MiB"
                    .into(),
            );
        }
        // Pin and check the type before acquiring read access, even on a racing replacement.
        let file = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
        if sys::flistxattr(&file, &mut [])? != 0 {
            return Err("extended attributes or ACLs require manual handling".into());
        }
        let mut data = Vec::with_capacity(m.len() as usize);
        (&file).take(MAX_BYTES + 1).read_to_end(&mut data)?;
        let end = file.metadata()?;
        if data.len() as u64 != m.len()
            || inode(&m) != inode(&end)
            || version(&m) != version(&end)
            || end.nlink() != 1
        {
            return Err("file changed during inspection".into());
        }
        Ok((
            Identity {
                path: self.path.clone(),
                parent: inode(&self.parent.metadata()?),
                file: inode(&m),
                version: version(&m),
                sha256: hash(&data),
                size: m.len(),
                mode: m.mode() & 0o777,
                uid: m.uid(),
                gid: m.gid(),
                mtime: m.mtime(),
                nanos: m.mtime_nsec() as u32,
            },
            data,
        ))
    }
    pub(super) fn snapshot(&self) -> Result<(Identity, Vec<u8>)> {
        self.read(&self.parent, &self.name)
    }

    pub(super) fn hold(&self, item: &Item) -> Result<()> {
        let dir = stage(&self.parent)?;
        sys::renameat_with(
            &self.parent,
            &self.name,
            &dir,
            &item.id,
            RenameFlags::NOREPLACE,
        )?;
        // renameat2 has no compare-inode option. Re-open in a protected
        // directory and roll a racing object back without replacing anything.
        let result = self.read(&dir, &item.id);
        if !result.is_ok_and(|(mut got, _)| {
            got.version.clone_from(&item.original.version);
            got == item.original
        }) {
            sys::renameat_with(
                &dir,
                &item.id,
                &self.parent,
                &self.name,
                RenameFlags::NOREPLACE,
            )
            .map_err(|_| "identity mismatch and occupied destination, inspect protected staging")?;
            return Err("identity changed while moving, returned object".into());
        }
        // The independent copy is already committed in the private database.
        // Open descriptors held elsewhere cannot change the retained bytes.
        sys::unlinkat(&dir, &item.id, AtFlags::empty())?;
        dir.sync_all()?;
        self.parent.sync_all()?;
        self.absent()
    }
    pub(super) fn restore(&self, item: &Item, data: &[u8], published: &mut bool) -> Result<String> {
        let i = &item.original;
        self.parent_matches(i)?;
        self.absent()?;
        let dir = stage(&self.parent)?;
        let mut tmp: File = sys::openat(
            &dir,
            &item.id,
            OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::WRONLY,
            Mode::RUSR | Mode::WUSR,
        )?
        .into();
        let result = (|| -> Result<String> {
            tmp.write_all(data)?;
            use nix::unistd::{Gid, Uid, fchown};
            if tmp.metadata()?.uid() != i.uid || tmp.metadata()?.gid() != i.gid {
                fchown(&tmp, Some(Uid::from_raw(i.uid)), Some(Gid::from_raw(i.gid)))?;
            }
            tmp.set_permissions(fs::Permissions::from_mode(i.mode))?;
            let stamp = UNIX_EPOCH
                .checked_add(Duration::from_secs(i.mtime.unsigned_abs()))
                .ok_or("mtime out of range")?;
            let stamp = if i.mtime < 0 {
                UNIX_EPOCH
                    .checked_sub(Duration::from_secs(i.mtime.unsigned_abs()))
                    .ok_or("mtime out of range")?
            } else {
                stamp
            };
            tmp.set_modified(stamp + Duration::from_nanos(i.nanos.into()))?;
            tmp.sync_all()?;
            let (got, _) = self.read(&dir, &item.id)?;
            if !same(&got, i) {
                return Err("staged metadata or digest mismatch".into());
            }
            sys::renameat_with(
                &dir,
                &item.id,
                &self.parent,
                &self.name,
                RenameFlags::NOREPLACE,
            )?;
            Ok(got.file)
        })();
        if result.is_err() {
            let _ = sys::unlinkat(&dir, &item.id, AtFlags::empty());
        }
        let expected = result?;
        *published = true;
        self.parent.sync_all()?;
        dir.sync_all()?;
        let (live, _) = self.snapshot()?;
        if live.file != expected || !same(&live, i) {
            return Err("restored identity could not be confirmed".into());
        }
        Ok(expected)
    }
}

pub(super) fn hash(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
pub(super) fn same(current: &Identity, original: &Identity) -> bool {
    let mut copy = current.clone();
    copy.version.clone_from(&original.version);
    copy.file.clone_from(&original.file);
    copy == *original
}
