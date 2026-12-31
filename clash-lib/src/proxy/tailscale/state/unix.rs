use std::{
    fs::{File, Metadata, Permissions},
    io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    thread::sleep,
    time::Duration,
};

use libc::geteuid;

pub(super) fn secure(file: &File) -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { geteuid() };
    secure_for(file, file.metadata()?, uid)
}

fn secure_for(file: &File, mut metadata: Metadata, uid: u32) -> io::Result<()> {
    // Without atomic no-replace rename, tempfile briefly links both names.
    // Recheck the same handle on the blocking worker before any chmod or I/O.
    for delay in [1, 2, 4] {
        if metadata.nlink() != 2 {
            break;
        }
        sleep(Duration::from_millis(delay));
        metadata = file.metadata()?;
    }
    check_identity(&metadata, uid)?;
    if metadata.mode() & 0o7777 != 0o600 {
        file.set_permissions(Permissions::from_mode(0o600))?;
        metadata = file.metadata()?;
        check_identity(&metadata, uid)?;
        if metadata.mode() & 0o7777 != 0o600 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied, "tailscale state must be private",
            ));
        }
    }
    Ok(())
}

fn check_identity(metadata: &Metadata, uid: u32) -> io::Result<()> {
    if !metadata.is_file() || metadata.uid() != uid || metadata.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe tailscale state file type, owner or link count",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::secure_for;
    use std::{
        fs::{Permissions, hard_link, remove_file},
        io::ErrorKind,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };
    use tempfile::{NamedTempFile, tempdir};

    #[test]
    fn retries_during_hard_link_publication() {
        let dir = tempdir().unwrap();
        let temp = NamedTempFile::new_in(dir.path()).unwrap();
        let path = dir.path().join("state.json");
        hard_link(temp.path(), &path).unwrap();
        let file = temp.as_file();
        let initial = file.metadata().unwrap();
        assert_eq!(initial.nlink(), 2);
        let uid = initial.uid();
        remove_file(temp.path()).unwrap();
        secure_for(file, initial, uid).unwrap();
    }

    #[test]
    fn rejects_wrong_owner_before_chmod() {
        let temp = NamedTempFile::new().unwrap();
        let file = temp.as_file();
        file.set_permissions(Permissions::from_mode(0o644)).unwrap();
        let metadata = file.metadata().unwrap();
        let other_uid = metadata.uid().wrapping_add(1);
        let err = secure_for(file, metadata, other_uid).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert_eq!(file.metadata().unwrap().mode() & 0o7777, 0o644);
    }
}
