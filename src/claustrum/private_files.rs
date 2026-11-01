use super::{Error, Result};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

const MAX_PRIVATE_FILE: u64 = 16 * 1024;

#[cfg(unix)]
fn check_parent(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let parent = path.parent().ok_or(Error::Local(
        "Claustrum private file needs a parent directory",
    ))?;
    let resolved = fs::canonicalize(parent)
        .map_err(|_| Error::Local("cannot resolve Claustrum private directory"))?;
    let uid = unsafe { libc::geteuid() };
    let leaf = fs::metadata(&resolved)
        .map_err(|_| Error::Local("cannot inspect Claustrum private directory"))?;
    if leaf.uid() != uid || leaf.mode() & 0o077 != 0 {
        return Err(Error::Local(
            "Claustrum private directory must be owner-only (0700)",
        ));
    }
    let absolute = std::path::absolute(parent)
        .map_err(|_| Error::Local("cannot resolve Claustrum private directory"))?;
    // Check both spellings: a safe target does not make a replaceable symlink safe.
    for ancestor in resolved.ancestors().chain(absolute.ancestors()) {
        let meta = fs::metadata(ancestor)
            .map_err(|_| Error::Local("cannot inspect Claustrum private path"))?;
        if !meta.is_dir()
            || (meta.uid() != uid && meta.uid() != 0)
            || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
        {
            return Err(Error::Local("unsafe Claustrum private path ancestor"));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_parent(_: &Path) -> Result<()> {
    Err(Error::Local(
        "Claustrum private files are supported only on Unix",
    ))
}

#[cfg(unix)]
pub(super) fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // Refuse symlinks (including dangling ones), devices and FIFOs before reading.
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Local("cannot inspect Claustrum private file")),
        Ok(meta) if !meta.is_file() => {
            return Err(Error::Local(
                "Claustrum private file must be a regular non-symlink file",
            ));
        }
        Ok(_) => (),
    }
    check_parent(path)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Local("cannot open Claustrum private file"))?;
    let meta = file
        .metadata()
        .map_err(|_| Error::Local("cannot inspect Claustrum private file"))?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        return Err(Error::Local(
            "Claustrum private file must be owned by this user with mode 0600 and no hard links",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_PRIVATE_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Local("cannot read Claustrum private file"))?;
    if bytes.len() as u64 > MAX_PRIVATE_FILE {
        return Err(Error::Local("Claustrum private file exceeds size limit"));
    }
    Ok(Some(bytes))
}

#[cfg(not(unix))]
pub(super) fn read(_: &Path) -> Result<Option<Vec<u8>>> {
    Err(Error::Local(
        "Claustrum private files are supported only on Unix",
    ))
}

fn create_parent(parent: &Path) -> Result<()> {
    if parent.is_dir() {
        return Ok(());
    }
    let ancestor = parent
        .parent()
        .ok_or(Error::Local("cannot create Claustrum private directory"))?;
    create_parent(ancestor)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(parent)
            .map_err(|_| Error::Local("cannot create Claustrum private directory"))?;
    }
    #[cfg(not(unix))]
    return Err(Error::Local(
        "Claustrum private files are supported only on Unix",
    ));
    Ok(())
}

pub(super) fn write(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().ok_or(Error::Local(
        "Claustrum private file needs a parent directory",
    ))?;
    create_parent(parent)?;
    check_parent(path)?;
    if read(path)?.is_some() && !replace {
        return Err(Error::Local(
            "Claustrum private file already exists; refusing replacement",
        ));
    }
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .map_err(|_| Error::Local("cannot create Claustrum private file"))?;
    file.write_all(bytes)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| Error::Local("cannot save Claustrum private file"))?;
    if replace {
        file.persist(path)
            .map_err(|_| Error::Local("cannot replace Claustrum private file"))?;
    } else {
        file.persist_noclobber(path)
            .map_err(|_| Error::Local("Claustrum private file exists or cannot be saved"))?;
    }
    fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| Error::Local("cannot synchronize Claustrum private directory"))?;
    Ok(())
}
