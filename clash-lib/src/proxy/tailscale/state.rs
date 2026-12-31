#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::{from_slice, to_vec};
use tailscale::keys::PersistState;
#[cfg(not(windows))]
use tempfile::NamedTempFile;
use tokio::task::spawn_blocking;

// Keep the tailscale-rs key file format, but never reopen a checked path.
#[derive(Deserialize, Serialize)]
struct KeyFile {
    key_state: PersistState,
}

pub(super) async fn load_key_state(path: PathBuf) -> io::Result<PersistState> {
    spawn_blocking(move || {
        let mut file = match open_identity(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => publish_identity(&path)?,
            result => result?,
        };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let state: KeyFile = from_slice(&bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid tailscale key state")
        })?;
        Ok(state.key_state)
    }).await?
}

fn open_identity(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use libc::{O_NOFOLLOW, O_NONBLOCK};
        use std::os::unix::fs::OpenOptionsExt;

        // Do not block opening a FIFO before we can check the file type.
        options.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    #[cfg(windows)]
    windows::configure_open(&mut options);

    let file = options.open(path)?;
    #[cfg(unix)]
    unix::secure(&file)?;
    #[cfg(not(unix))]
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("tailscale state path is not a regular file"));
    }
    #[cfg(windows)]
    windows::secure(&file)?;
    Ok(file)
}

// Publish without truncating another initializer's identity. The winning
// handle stays open; only a losing initializer opens the winning file.
fn publish_identity(path: &Path) -> io::Result<File> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    #[cfg(windows)]
    let mut tmp = windows::private_tempfile(parent)?;
    #[cfg(not(windows))]
    let mut tmp = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    unix::secure(tmp.as_file())?;
    let state = KeyFile { key_state: PersistState::default() };
    tmp.write_all(&to_vec(&state)?)?;
    tmp.as_file().sync_all()?;
    match tmp.persist_noclobber(path) {
        Ok(mut file) => {
            use std::io::Seek;
            file.rewind()?;
            Ok(file)
        }
        Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => open_identity(path),
        Err(e) => Err(e.error),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::load_key_state;
    use std::{
        fs::{self, Permissions},
        os::unix::fs::{PermissionsExt, symlink},
    };
    use tempfile::tempdir;

    #[tokio::test]
    async fn tailscale_state_file_is_private() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        load_key_state(path.clone()).await.unwrap();
        assert_eq!(mode(), 0o600);
        let original = fs::read(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        load_key_state(path.clone()).await.unwrap();
        assert_eq!(mode(), 0o600);
        assert!(fs::read(path).unwrap() == original);
    }

    #[tokio::test]
    async fn rejects_hard_link_without_changing_target_mode() {
        use std::io::ErrorKind;

        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        fs::write(&target, b"invalid").unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
        fs::hard_link(&target, &link).unwrap();
        let err = load_key_state(link).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert_eq!(fs::metadata(target).unwrap().permissions().mode() & 0o777, 0o644);
    }

    #[tokio::test]
    async fn rejects_symlink_before_adjusting_permissions() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        fs::write(&target, b"invalid").unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
        symlink(&target, &link).unwrap();
        assert!(load_key_state(link).await.is_err());
        assert_eq!(fs::metadata(target).unwrap().permissions().mode() & 0o777, 0o644);
    }
}
