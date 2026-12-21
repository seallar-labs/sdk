//! The state directory is shared with the JVM and Node.js sandbox clients.
//! Never remove a marker, even after an I/O failure or an uncertain response.
use crate::Error;
use rustix::{fs::OFlags, process::geteuid};
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(crate) fn directory(path: &Path, private: bool) -> Result<(), Error> {
    let m = fs::symlink_metadata(path).map_err(|_| Error::Files)?;
    let forbidden = if private { 0o077 } else { 0o022 };
    if !m.is_dir() || m.uid() != geteuid().as_raw() || m.mode() & forbidden != 0 {
        return Err(Error::Files);
    }
    Ok(())
}

pub(crate) fn executable(path: &Path) -> Result<(), Error> {
    let m = fs::symlink_metadata(path).map_err(|_| Error::Files)?;
    if !m.is_file()
        || m.uid() != geteuid().as_raw()
        || m.mode() & 0o6022 != 0
        || m.mode() & 0o100 == 0
    {
        return Err(Error::Files);
    }
    Ok(())
}

pub(crate) fn read(path: &Path, limit: usize, private: bool) -> Result<String, Error> {
    let f = File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|_| Error::Files)?;
    let m = f.metadata().map_err(|_| Error::Files)?;
    if !m.is_file()
        || m.len() > limit as u64
        || (private && (m.mode() & 0o077 != 0 || m.uid() != geteuid().as_raw()))
    {
        return Err(Error::Files);
    }
    let mut text = String::new();
    f.take(limit as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|_| Error::Files)?;
    if text.len() > limit {
        return Err(Error::Files);
    }
    Ok(text)
}

pub(crate) fn line(path: &Path, limit: usize, private: bool) -> Result<String, Error> {
    let mut s = read(path, limit, private)?;
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::Files);
    }
    Ok(s)
}

fn flush(path: &Path) -> Result<(), Error> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Files)
}

pub(crate) fn mark(root: &Path, id: &str) -> Result<(), Error> {
    let mut dir = root.to_owned();
    for name in ["state", "sandbox"] {
        let child = dir.join(name);
        if let Err(e) = DirBuilder::new().mode(0o700).create(&child)
            && e.kind() != ErrorKind::AlreadyExists
        {
            return Err(Error::Files);
        }
        directory(&child, true)?;
        flush(&dir)?;
        dir = child;
    }
    let hash = hex::encode(Sha256::digest(id.as_bytes()));
    let mut f = OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(dir.join(format!("{hash}.attempt")))
        .map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => Error::AlreadySubmitted,
            _ => Error::Files,
        })?;
    f.write_all(id.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|_| Error::Files)?;
    flush(&dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn only_one_writer_across_threads_and_restarts() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::thread::scope(|s| {
            let jobs: Vec<_> = (0..8).map(|_| s.spawn(|| mark(root, "abc"))).collect();
            let mut written = 0;
            for job in jobs {
                match job.join().unwrap() {
                    Ok(()) => written += 1,
                    Err(Error::AlreadySubmitted) => (),
                    other => panic!("unexpected journal result {other:?}"),
                }
            }
            assert_eq!(written, 1);
        });
        let marker = root.join("state/sandbox/ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.attempt");
        assert_eq!(fs::read(marker).unwrap(), b"abc");
        assert!(matches!(mark(root, "abc"), Err(Error::AlreadySubmitted)));
    }

    #[test]
    fn private_file_and_directory_checks() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("secret.txt");
        fs::write(&file, "example\r\n").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(line(&file, 120, true).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(line(&file, 120, true).unwrap(), "example");
        let link = temp.path().join("linked");
        symlink(&file, &link).unwrap();
        assert!(line(&link, 120, true).is_err());
        symlink(temp.path(), temp.path().join("state")).unwrap();
        assert!(mark(temp.path(), "abc").is_err());
    }
}
