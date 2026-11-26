//! Optional bounded local package metadata. Never an authenticity assertion.
use serde::{Deserialize, Serialize};
use std::{
    io::{ErrorKind, Read},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Labels from the installed database; verify repository/archive evidence separately.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRecord {
    /// Installed database tool used.
    pub manager: String,
    /// Exact owning package, when unique.
    pub name: String,
    /// Installed version label.
    pub version: String,
    /// Explicitly local-record evidence, never authenticated provenance.
    pub verification: String,
}
fn query(tool: &str, args: &[&str]) -> Option<String> {
    let mut child = Command::new(tool)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let result = (|| {
        let mut output = child.stdout.take()?;
        let flags = rustix::fs::fcntl_getfl(&output).ok()?;
        rustix::fs::fcntl_setfl(&output, flags | rustix::fs::OFlags::NONBLOCK).ok()?;
        let until = Instant::now() + Duration::from_secs(2);
        let mut bytes = vec![];
        let mut buffer = [0u8; 1024];
        loop {
            match output.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    bytes.extend_from_slice(&buffer[..count]);
                    if bytes.len() > 4096 {
                        return None;
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(_) => return None,
            }
            if Instant::now() >= until {
                return None;
            }
            thread::sleep(Duration::from_millis(5));
        }
        loop {
            if let Some(status) = child.try_wait().ok()? {
                return status
                    .success()
                    .then(|| String::from_utf8(bytes).ok())
                    .flatten();
            }
            if Instant::now() >= until {
                return None;
            }
            thread::sleep(Duration::from_millis(5));
        }
    })();
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}
fn label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 160
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+.:_~-".contains(&b))
}
/// Query only fixed local tools; never execute the selected runtime for a version.
pub fn installed_record(path: &Path) -> Option<PackageRecord> {
    let path = path.to_str()?;
    if Path::new("/usr/bin/dpkg-query").is_file() {
        let owner = query("/usr/bin/dpkg-query", &["-S", "--", path])?;
        let line = owner.trim();
        if line.lines().count() != 1 {
            return None;
        }
        let name = line.strip_suffix(&format!(": {path}"))?;
        if !label(name) {
            return None;
        }
        let record = query(
            "/usr/bin/dpkg-query",
            &["-W", "-f=${binary:Package}\t${Version}", "--", name],
        )?;
        let mut fields = record.trim().split('\t');
        let name = fields.next()?;
        let version = fields.next()?;
        if fields.next().is_some() || !label(name) || !label(version) {
            return None;
        }
        Some(PackageRecord {
            manager: "dpkg".into(),
            name: name.into(),
            version: version.into(),
            verification: "local_records_only".into(),
        })
    } else if Path::new("/usr/bin/pacman").is_file() {
        let owner = query("/usr/bin/pacman", &["-Qoq", "--", path])?;
        let name = owner.trim();
        if !label(name) {
            return None;
        }
        let record = query("/usr/bin/pacman", &["-Q", "--", name])?;
        let mut fields = record.split_whitespace();
        let name = fields.next()?;
        let version = fields.next()?;
        if fields.next().is_some() || !label(name) || !label(version) {
            return None;
        }
        Some(PackageRecord {
            manager: "pacman".into(),
            name: name.into(),
            version: version.into(),
            verification: "local_records_only".into(),
        })
    } else {
        None
    }
}
