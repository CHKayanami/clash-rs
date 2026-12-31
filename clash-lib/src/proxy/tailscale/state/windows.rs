use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::Path,
    ptr::null_mut,
};

use tempfile::{Builder, NamedTempFile};
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL},
        Security::{
            Authorization::{
                ConvertSecurityDescriptorToStringSecurityDescriptorW,
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
            },
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
            OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
            TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW,
            FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, WRITE_DAC,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    },
    core::{BOOL, HSTRING, Owned, PWSTR},
};

pub(super) fn configure_open(options: &mut OpenOptions) {
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .access_mode((FILE_GENERIC_READ | WRITE_DAC).0);
}

// LocalAlloc-backed descriptors and strings each have exactly one owner.
struct Descriptor(Owned<HLOCAL>);

impl Descriptor {
    fn raw(&self) -> PSECURITY_DESCRIPTOR {
        PSECURITY_DESCRIPTOR(self.0.0)
    }

    fn private() -> io::Result<Self> {
        let sid = process_sid()?;
        Self::from_sddl(HSTRING::from(format!("O:{sid}D:P(A;;FA;;;{sid})")))
    }

    fn from_sddl(sddl: HSTRING) -> io::Result<Self> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: sddl lives through conversion; the self-relative result owns
        // its SID and ACL, and is freed once via LocalFree.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &sddl, SDDL_REVISION_1, &mut descriptor, None,
            )?;
            Ok(Self(Owned::new(HLOCAL(descriptor.0))))
        }
    }

    fn read(handle: HANDLE) -> io::Result<Self> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the caller keeps the file open. GetSecurityInfo allocates
        // the whole descriptor; no pointers into it escape this owner.
        unsafe {
            GetSecurityInfo(
                handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                None, None, None, None, Some(&mut descriptor),
            ).ok()?;
            Ok(Self(Owned::new(HLOCAL(descriptor.0))))
        }
    }

    fn sddl(&self, fields: OBJECT_SECURITY_INFORMATION) -> io::Result<String> {
        let mut text = PWSTR::null();
        // SAFETY: the descriptor is live, and Windows returns a NUL-terminated
        // LocalAlloc string which is copied before its owner is dropped.
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.raw(), SDDL_REVISION_1, fields, &mut text, None,
            )?;
            let _owner = Owned::new(HLOCAL(text.0.cast()));
            text.to_string().map_err(io::Error::other)
        }
    }

    fn dacl(&self) -> io::Result<String> {
        let mut acl = self.sddl(DACL_SECURITY_INFORMATION)?;
        // SetSecurityInfo can mark a protected DACL as auto-inherited.
        // Keep the protection flag and compare every ACE, including its flags.
        if acl.starts_with("D:PAI(") {
            acl.replace_range(3..5, "");
        }
        Ok(acl)
    }

    fn verify(&self, file: &File, repair: bool) -> io::Result<()> {
        let handle = HANDLE(file.as_raw_handle());
        let actual = Self::read(handle)?;
        let denied = || io::Error::new(
            io::ErrorKind::PermissionDenied, "unsafe tailscale key file owner or ACL",
        );
        let owner = self.sddl(OWNER_SECURITY_INFORMATION)?;
        if actual.sddl(OWNER_SECURITY_INFORMATION)? != owner {
            return Err(denied());
        }
        let expected = self.dacl()?;
        if actual.dacl()? == expected {
            return Ok(());
        }
        if !repair {
            return Err(denied());
        }

        let mut present = BOOL::default();
        let mut defaulted = BOOL::default();
        let mut acl = null_mut();
        // SAFETY: acl borrows the live private descriptor. Never pass a null
        // DACL (which grants unrestricted access), and only modify this handle.
        unsafe {
            GetSecurityDescriptorDacl(self.raw(), &mut present, &mut acl, &mut defaulted)?;
            if !present.as_bool() || acl.is_null() {
                return Err(denied());
            }
            SetSecurityInfo(
                handle, SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None, None, Some(acl), None,
            ).ok()?;
        }
        let repaired = Self::read(handle)?;
        if repaired.sddl(OWNER_SECURITY_INFORMATION)? != owner
            || repaired.dacl()? != expected
        {
            return Err(denied());
        }
        Ok(())
    }
}

fn process_sid() -> io::Result<String> {
    let mut token = HANDLE::default();
    let mut len = 0;
    // SAFETY: TOKEN_USER has pointer alignment. The backing words hold the
    // entire variable-sized result until its embedded SID has been copied.
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let token = Owned::new(token);
        let _ = GetTokenInformation(*token, TokenUser, None, 0, &mut len);
        if (len as usize) < size_of::<TOKEN_USER>() {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
        let ptr = buf.as_mut_ptr();
        GetTokenInformation(*token, TokenUser, Some(ptr.cast()), len, &mut len)?;
        let mut text = PWSTR::null();
        ConvertSidToStringSidW((*ptr.cast::<TOKEN_USER>()).User.Sid, &mut text)?;
        let _owner = Owned::new(HLOCAL(text.0.cast()));
        text.to_string().map_err(io::Error::other)
    }
}

pub(super) fn secure(file: &File) -> io::Result<()> {
    check_file(file)?;
    Descriptor::private()?.verify(file, true)
}

fn check_file(file: &File) -> io::Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file keeps the handle open and info is writable for the call.
    unsafe {
        GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info)?;
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || info.nNumberOfLinks != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied, "refusing linked tailscale state file",
        ));
    }
    Ok(())
}

pub(super) fn private_tempfile(parent: &Path) -> io::Result<NamedTempFile> {
    let descriptor = Descriptor::private()?;
    let tmp = create_tempfile(parent, &descriptor)?;
    // Fail closed on volumes that cannot enforce the protected DACL.
    check_file(tmp.as_file())?;
    descriptor.verify(tmp.as_file(), false)?;
    Ok(tmp)
}

fn create_tempfile(parent: &Path, descriptor: &Descriptor) -> io::Result<NamedTempFile> {
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.raw().0,
        ..Default::default()
    };
    Builder::new().make_in(parent, |path| {
        let name = HSTRING::from(path.as_os_str());
        // SAFETY: attrs and its descriptor outlive CreateFileW. CREATE_NEW
        // cannot truncate an existing file. File takes sole handle ownership.
        unsafe {
            let handle = CreateFileW(
                &name, (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                Some(&attrs), CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT, None,
            )?;
            Ok(File::from_raw_handle(handle.0))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Descriptor, configure_open, create_tempfile, private_tempfile, process_sid,
        secure,
    };
    use std::{
        fs::{File, OpenOptions},
        io::{ErrorKind, Write},
    };
    use tempfile::tempdir;
    use windows::core::HSTRING;

    #[test]
    fn rejects_hard_link_even_with_private_acl() {
        use std::fs::hard_link;

        let dir = tempdir().unwrap();
        let temp = private_tempfile(dir.path()).unwrap();
        hard_link(temp.path(), dir.path().join("link")).unwrap();
        assert_eq!(secure(temp.as_file()).unwrap_err().kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn matching_acl_does_not_override_owner_mismatch() {
        let dir = tempdir().unwrap();
        let temp = private_tempfile(dir.path()).unwrap();
        let sid = process_sid().unwrap();
        // Use a different expected owner without requiring elevated privileges.
        let other = Descriptor::from_sddl(HSTRING::from(format!(
            "O:BAD:P(A;;FA;;;{sid})"
        ))).unwrap();
        let err = other.verify(temp.as_file(), true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn acl_repair_requires_write_dac() {
        let dir = tempdir().unwrap();
        // Elevated tokens may default to the Administrators group as owner.
        let sid = process_sid().unwrap();
        let initial = Descriptor::from_sddl(HSTRING::from(format!(
            "O:{sid}D:P(A;;FA;;;{sid})(A;;FR;;;BA)"
        ))).unwrap();
        let temp = create_tempfile(dir.path(), &initial).unwrap();
        let path = temp.path();
        // The extra Administrators ACE must be removed. This handle has
        // READ_CONTROL but lacks WRITE_DAC, so repair must fail closed.
        let file = File::open(path).unwrap();
        assert!(secure(&file).is_err());
        drop(file);
        let mut options = OpenOptions::new();
        configure_open(&mut options);
        let file = options.open(path).unwrap();
        secure(&file).unwrap();
        Descriptor::private().unwrap().verify(&file, false).unwrap();
    }

    #[test]
    fn private_before_write_and_after_publication() {
        let dir = tempdir().unwrap();
        let expected = Descriptor::private().unwrap();
        let mut temp = private_tempfile(dir.path()).unwrap();
        expected.verify(temp.as_file(), false).unwrap();
        temp.write_all(b"test").unwrap();
        let path = dir.path().join("state.json");
        drop(temp.persist_noclobber(&path).unwrap());
        let mut options = OpenOptions::new();
        configure_open(&mut options);
        let file = options.open(path).unwrap();
        expected.verify(&file, false).unwrap();
        secure(&file).unwrap();
    }
}
