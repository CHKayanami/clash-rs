use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde_json::json;
use tailscale::keys::PersistState;
use tempfile::NamedTempFile;
use tokio::task::spawn_blocking;

pub(super) async fn prepare_key_state_file(path: &Path) -> io::Result<PathBuf> {
    let path = path.to_owned();
    spawn_blocking(move || {
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing state directory")
        })?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        fs::create_dir_all(parent)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut tmp = NamedTempFile::new_in(parent)?;
                let state = json!({ "key_state": PersistState::default() });
                tmp.write_all(&serde_json::to_vec(&state)?)?;
                tmp.as_file().sync_all()?;
                // Another initializer may have published its identity first.
                if let Err(e) = tmp.persist_noclobber(&path)
                    && e.error.kind() != io::ErrorKind::AlreadyExists
                {
                    return Err(e.error);
                }
            }
            Err(e) => return Err(e),
        }
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() {
            return Err(io::Error::other("tailscale state path is not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            if metadata.permissions().mode() & 0o777 != 0o600 {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            }
        }
        Ok(path)
    })
    .await?
}
