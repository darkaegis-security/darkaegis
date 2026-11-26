//! Bounded inspection of a held runtime image. Observation alone grants no trust.
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

type Stamp = (u64, u64, u64, i64, i64, i64, i64, u32, u32, u32);
fn stamp(m: &Metadata) -> Stamp {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
        m.mode(),
        m.uid(),
        m.gid(),
    )
}

/// Stable refusal reason. Never expose arguments, content or arbitrary OS errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImageError(pub &'static str);
impl std::fmt::Display for ImageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ImageError {}

/// One owner-controlled native ELF descriptor, captured with a bounded digest.
pub struct HeldRuntimeImage {
    file: File,
    path: PathBuf,
    requested: PathBuf,
    stamp: Stamp,
    digest: [u8; 32],
}
impl HeldRuntimeImage {
    /// Resolve aliases before holding a final non-symlink descriptor. Caller
    /// must independently approve the digest; basename and owner are insufficient.
    pub fn open(path: &Path, owner_uid: u32) -> Result<Self, ImageError> {
        let requested = path.to_path_buf();
        let path = fs::canonicalize(path).map_err(|_| ImageError("runtime_image_unavailable"))?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|_| ImageError("runtime_image_unavailable"))?;
        let metadata = file
            .metadata()
            .map_err(|_| ImageError("runtime_image_unavailable"))?;
        if !metadata.is_file()
            || metadata.mode() & 0o022 != 0
            || metadata.mode() & 0o111 == 0
            || ![0, owner_uid].contains(&metadata.uid())
        {
            return Err(ImageError("runtime_image_unprotected"));
        }
        if metadata.len() > 32 * 1024 * 1024 {
            return Err(ImageError("runtime_image_too_large"));
        }
        let mut header = [0u8; 20];
        file.read_exact_at(&mut header, 0)
            .map_err(|_| ImageError("runtime_image_abi_unsupported"))?;
        if header[..6] != [0x7f, b'E', b'L', b'F', 2, 1]
            || u16::from_le_bytes([header[18], header[19]]) != 62
        {
            return Err(ImageError("runtime_image_abi_unsupported"));
        }
        let expected = stamp(&metadata);
        let digest = hash(&file, metadata.len())?;
        if stamp(
            &file
                .metadata()
                .map_err(|_| ImageError("runtime_image_changed"))?,
        ) != expected
        {
            return Err(ImageError("runtime_image_changed"));
        }
        Ok(Self {
            file,
            path,
            requested,
            stamp: expected,
            digest,
        })
    }
    /// Digest of the inspected bytes, not an approval or package assertion.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    /// Full lowercase digest for an authorized local/configuration review.
    pub fn sha256(&self) -> String {
        self.digest.iter().map(|b| format!("{b:02x}")).collect()
    }
    /// Resolved image selected by the held descriptor.
    pub fn path(&self) -> &Path {
        &self.path
    }
    /// Original object metadata, for exact native proof and review binding.
    pub fn metadata(&self) -> Result<Metadata, ImageError> {
        self.file
            .metadata()
            .map_err(|_| ImageError("runtime_image_changed"))
    }
    /// Cheap replacement/in-place-mutation guard. No periodic content hashing.
    /// Positive read evidence still performs the full descriptor revalidation.
    pub fn selection_current(&self) -> bool {
        fs::canonicalize(&self.requested).is_ok_and(|path| path == self.path)
            && self.metadata().is_ok_and(|m| stamp(&m) == self.stamp)
            && fs::symlink_metadata(&self.path).is_ok_and(|m| stamp(&m) == self.stamp)
    }
    /// Revalidate original bytes and metadata. A replacement path cannot make
    /// this descriptor trust a different object.
    pub fn revalidate(&self) -> Result<(), ImageError> {
        if stamp(&self.metadata()?) != self.stamp
            || hash(&self.file, self.stamp.2)? != self.digest
            || stamp(&self.metadata()?) != self.stamp
        {
            return Err(ImageError("runtime_image_changed"));
        }
        Ok(())
    }
    /// Applying a reviewed selection also requires the pathname to still bind
    /// the exact reviewed object, rather than a later replacement with that name.
    pub fn path_current(&self) -> Result<(), ImageError> {
        self.revalidate()?;
        if stamp(
            &fs::symlink_metadata(&self.path).map_err(|_| ImageError("runtime_image_changed"))?,
        ) != self.stamp
        {
            return Err(ImageError("runtime_image_changed"));
        }
        Ok(())
    }
}
fn hash(file: &File, size: u64) -> Result<[u8; 32], ImageError> {
    let mut hash = Sha256::new();
    let mut offset = 0;
    let mut buffer = [0u8; 16384];
    while offset < size {
        let length = ((size - offset) as usize).min(buffer.len());
        let count = file
            .read_at(&mut buffer[..length], offset)
            .map_err(|_| ImageError("runtime_image_changed"))?;
        if count == 0 {
            return Err(ImageError("runtime_image_changed"));
        }
        hash.update(&buffer[..count]);
        offset += count as u64;
    }
    Ok(hash.finalize().into())
}
