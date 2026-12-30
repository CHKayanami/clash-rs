use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::process::abort;
use std::thread;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum NetNsError {
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
}

pub struct DaeNs {
    dae_ns: OwnedFd,
}

impl AsFd for DaeNs {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.dae_ns.as_fd()
    }
}

impl DaeNs {
    pub fn new() -> Result<Self, NetNsError> {
        // Only the short-lived creator thread changes namespace permanently.
        let dae_ns = thread::Builder::new().spawn(|| -> io::Result<OwnedFd> {
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(File::open("/proc/thread-self/ns/net")?.into())
        })?.join().map_err(|_| io::Error::other("netns creator panicked"))??;
        Ok(Self { dae_ns })
    }

    /// Executes a synchronous closure within the isolated daens network namespace.
    pub fn with_daens<F, R>(&self, f: F) -> Result<R, NetNsError>
    where
        F: FnOnce() -> R,
    {
        let host_file = File::open("/proc/thread-self/ns/net")?;
        let current_ns: OwnedFd = host_file.into();

        unsafe {
            if libc::setns(self.dae_ns.as_raw_fd(), libc::CLONE_NEWNET) != 0 {
                return Err(NetNsError::Io(io::Error::last_os_error()));
            }
        }

        let result = catch_unwind(AssertUnwindSafe(f));

        unsafe {
            if libc::setns(current_ns.as_raw_fd(), libc::CLONE_NEWNET) != 0 {
                eprintln!(
                    "FATAL: Failed to restore host netns after with_daens call"
                );
                abort();
            }
        }

        match result {
            Ok(val) => Ok(val),
            Err(err) => resume_unwind(err),
        }
    }
}
