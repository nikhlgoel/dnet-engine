// SPDX-License-Identifier: GPL-3.0-or-later
//! T049 — writing generated configuration with a restricted ACL (CC-08, FR-035).
//!
//! The generated primary-core configuration lives under
//! `%PROGRAMDATA%\DNet Engine\run\` and must be readable only by SYSTEM and
//! Administrators. The run **directory** gets a protected, inheritable DACL *before* any
//! file is written into it, so a new file inherits the restriction from the moment it
//! exists — there is no window in which it carries a broader ACL. Each file is then
//! written to a temporary name, renamed into place, and given an explicit protected DACL.

#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;

/// Protected, inheritable: SYSTEM and Administrators full control; nothing inherited
/// from the parent, and child objects receive the same two ACEs.
pub const RUN_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Protected: SYSTEM and Administrators full control, nothing else.
pub const RUN_FILE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Where Windows keeps what every account shares. Asked of Windows, not read from the `ProgramData` variable: a
/// program run with the person's approval inherits the variables that person's other programs can set (T248).
#[cfg(windows)]
pub fn program_data() -> PathBuf {
    win::known_program_data().unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

/// Elsewhere there is no service; the variable is what the tests give.
#[cfg(not(windows))]
pub fn program_data() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

/// The run directory: `%PROGRAMDATA%\DNet Engine\run`.
pub fn default_run_dir() -> PathBuf {
    program_data().join("DNet Engine").join("run")
}

/// Refuse `dir` unless it is a real folder that only SYSTEM or Administrators own. Changes nothing.
#[cfg(windows)]
pub fn check_owned_dir(dir: &Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let refuse = |why: &str| {
        Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing {}: {why}", dir.display()),
        )
    };
    let found = std::fs::symlink_metadata(dir)?;
    if found.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(refuse("it is a link"));
    }
    if !found.is_dir() {
        return Err(refuse("it is not a directory"));
    }
    let sddl = win::read_owner_and_dacl_sddl(dir)?;
    if !(sddl.starts_with("O:SY") || sddl.starts_with("O:BA")) {
        return Err(refuse("it is not owned by SYSTEM or Administrators"));
    }
    Ok(())
}

/// Create `dir` if needed and make it a directory only SYSTEM and Administrators control, or
/// refuse it. Used for every directory a credential-bearing file is written into.
///
/// `%PROGRAMDATA%` lets any user create a subdirectory, and the owner of a directory keeps the right
/// to rewrite its DACL, so a directory someone else pre-created, or replaced with a junction or
/// symbolic link, would have a LocalSystem service write credentials where that person chose (and,
/// worse, reset the DACL of whatever the link pointed at). So, **before anything is changed**:
///
/// - an existing path that is a link, or is not a directory, is refused;
/// - an existing directory not owned by SYSTEM or Administrators is refused, untouched.
///
/// Then the directory is created, restricted (protected DACL, inheritable), and its owner checked
/// again, which also covers one that was created in the instant between the checks. Ownership of
/// the directories above `dir` is the installer's to establish (T114).
#[cfg(windows)]
pub fn prepare_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};

    let owned_by_trusted = |dir: &Path| -> std::io::Result<bool> {
        let sddl = win::read_owner_and_dacl_sddl(dir)?;
        Ok(sddl.starts_with("O:SY") || sddl.starts_with("O:BA"))
    };

    match check_owned_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::fs::create_dir_all(dir)?;
    // Restrict the directory first, so what is written into it inherits the restriction on creation.
    win::apply_protected_dacl(dir, RUN_DIR_SDDL)?;
    if !owned_by_trusted(dir)? {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing {}: it is not owned by SYSTEM or Administrators",
                dir.display()
            ),
        ));
    }
    Ok(())
}

/// Write `contents` to `dir/file_name` with the SYSTEM + Administrators ACL, returning
/// the final path. Requires the privilege to set a DACL on `dir` (LocalSystem or an
/// elevated Administrator). `dir` must pass [`prepare_private_dir`].
#[cfg(windows)]
pub fn write_restricted(dir: &Path, file_name: &str, contents: &[u8]) -> std::io::Result<PathBuf> {
    prepare_private_dir(dir)?;

    let final_path = dir.join(file_name);
    let tmp_path = dir.join(format!("{file_name}.tmp"));
    std::fs::write(&tmp_path, contents)?;
    std::fs::rename(&tmp_path, &final_path)?;
    win::apply_protected_dacl(&final_path, RUN_FILE_SDDL)?;
    Ok(final_path)
}

#[cfg(windows)]
pub mod win {
    //! Setting and reading a path's DACL from SDDL.

    use std::io;
    use std::path::Path;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, BOOL, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
        GetSecurityInfo, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID,
    };
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath, KF_FLAG_DEFAULT};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_path(path: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// The folder Windows itself names for shared program data.
    pub(super) fn known_program_data() -> Option<std::path::PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        // SAFETY: the string Windows gives is NUL-terminated, read once and freed with the call it asks for.
        unsafe {
            let found =
                SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, HANDLE::default())
                    .ok()?;
            let path = std::ffi::OsString::from_wide(found.as_wide()).into();
            CoTaskMemFree(Some(found.0.cast_const().cast()));
            Some(path)
        }
    }

    /// Replace `path`'s DACL with the one described by `sddl`, marked protected so no
    /// ACEs are inherited from the parent.
    pub fn apply_protected_dacl(path: &Path, sddl: &str) -> io::Result<()> {
        let sddl_w = wide(sddl);
        let path_w = wide_path(path);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();

        // SAFETY: `sddl_w` is NUL-terminated and outlives the call; `descriptor` is a
        // valid out-pointer, LocalAlloc'd on success and freed below on every path.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
            .map_err(|e| io::Error::other(e.to_string()))?;
        }

        let result = (|| {
            let mut present = BOOL::default();
            let mut defaulted = BOOL::default();
            let mut dacl: *mut ACL = std::ptr::null_mut();
            // SAFETY: `descriptor` is a valid self-relative descriptor from the call
            // above; `dacl` points into it and is only used while it is alive.
            unsafe {
                GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
                    .map_err(|e| io::Error::other(e.to_string()))?;
            }
            // No DACL, or a NULL one, grants everyone full access. A caller that meant to restrict a file
            // must never end up with that, so it is refused before anything is changed.
            if !present.as_bool() || dacl.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the security descriptor has no access list; applying it would give everyone access",
                ));
            }
            // SAFETY: `path_w` is NUL-terminated; `dacl` is valid for the call. Owner and
            // group are left unchanged (null PSIDs with no OWNER/GROUP info flags).
            let status = unsafe {
                SetNamedSecurityInfoW(
                    PCWSTR(path_w.as_ptr()),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    PSID::default(),
                    PSID::default(),
                    Some(dacl as *const ACL),
                    None,
                )
            };
            if status.is_err() {
                return Err(io::Error::from_raw_os_error(status.0 as i32));
            }
            Ok(())
        })();

        // SAFETY: `descriptor` was allocated by ConvertStringSecurityDescriptor... above.
        unsafe {
            let _ = LocalFree(HLOCAL(descriptor.0));
        }
        result
    }

    /// Test support: make `path` owned by the current user's own account (not the Administrators group).
    ///
    /// A directory made by an elevated process is owned by Administrators, which the code under test
    /// rightly trusts; a directory made by an ordinary user is not. The tests that stand for "someone
    /// else pre-created this" must not depend on which of the two the shell running them happens to be
    /// (GitHub's Windows runners are elevated), so they say it outright.
    #[cfg(test)]
    pub fn make_owned_by_current_user(path: &Path) -> io::Result<()> {
        use windows::Win32::Security::GetSecurityDescriptorOwner;

        // `whoami /user /fo csv /nh` prints `"DOMAIN\name","S-1-5-21-..."`.
        let out = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let sid = text
            .trim()
            .rsplit(',')
            .next()
            .map(|s| s.trim().trim_matches('"').to_owned())
            .filter(|s| s.starts_with("S-1-"))
            .ok_or_else(|| io::Error::other("could not read the current user's SID"))?;

        let sddl_w = wide(&format!("O:{sid}"));
        let path_w = wide_path(path);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl_w` is NUL-terminated and outlives the call; `descriptor` is a valid out-pointer,
        // LocalAlloc'd on success and freed below on every path.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
            .map_err(|e| io::Error::other(e.to_string()))?;
        }
        let result = (|| {
            let mut owner = PSID::default();
            let mut defaulted = BOOL::default();
            // SAFETY: `descriptor` is valid from the call above; `owner` points into it and is only used
            // while it is alive.
            unsafe {
                GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted)
                    .map_err(|e| io::Error::other(e.to_string()))?;
            }
            // SAFETY: `path_w` is NUL-terminated; only the owner is set.
            let status = unsafe {
                SetNamedSecurityInfoW(
                    PCWSTR(path_w.as_ptr()),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    owner,
                    PSID::default(),
                    None,
                    None,
                )
            };
            if status.is_err() {
                return Err(io::Error::from_raw_os_error(status.0 as i32));
            }
            Ok(())
        })();
        // SAFETY: `descriptor` was allocated by ConvertStringSecurityDescriptor... above.
        unsafe {
            let _ = LocalFree(HLOCAL(descriptor.0));
        }
        result
    }

    /// Read `path`'s DACL back as SDDL (for verification).
    pub fn read_dacl_sddl(path: &Path) -> io::Result<String> {
        read_sddl(path, DACL_SECURITY_INFORMATION)
    }

    /// Read `path`'s owner and DACL as SDDL, e.g. `O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)`.
    pub fn read_owner_and_dacl_sddl(path: &Path) -> io::Result<String> {
        read_sddl(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
    }

    /// Read an open file's owner and DACL as SDDL. Checking the handle, then reading through
    /// the same handle, cannot be raced by swapping the file at its path in between.
    pub fn read_owner_and_dacl_sddl_of(file: &std::fs::File) -> io::Result<String> {
        use std::os::windows::io::AsRawHandle;
        let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the handle is open for the lifetime of `file`, which outlives the call;
        // `descriptor` receives a LocalAlloc'd buffer freed by `descriptor_to_sddl`.
        let status = unsafe {
            GetSecurityInfo(
                HANDLE(file.as_raw_handle()),
                SE_FILE_OBJECT,
                info,
                None,
                None,
                None,
                None,
                Some(&mut descriptor),
            )
        };
        if status.is_err() {
            return Err(io::Error::from_raw_os_error(status.0 as i32));
        }
        descriptor_to_sddl(descriptor, info)
    }

    fn read_sddl(path: &Path, info: OBJECT_SECURITY_INFORMATION) -> io::Result<String> {
        let path_w = wide_path(path);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `path_w` is NUL-terminated; `descriptor` receives a LocalAlloc'd
        // buffer freed by `descriptor_to_sddl`.
        let status = unsafe {
            GetNamedSecurityInfoW(
                PCWSTR(path_w.as_ptr()),
                SE_FILE_OBJECT,
                info,
                None,
                None,
                None,
                None,
                &mut descriptor,
            )
        };
        if status.is_err() {
            return Err(io::Error::from_raw_os_error(status.0 as i32));
        }
        descriptor_to_sddl(descriptor, info)
    }

    /// Convert and free a LocalAlloc'd security descriptor.
    fn descriptor_to_sddl(
        descriptor: PSECURITY_DESCRIPTOR,
        info: OBJECT_SECURITY_INFORMATION,
    ) -> io::Result<String> {
        let mut text = PWSTR::null();
        // SAFETY: `descriptor` is valid; `text` receives a LocalAlloc'd string.
        let converted = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                info,
                &mut text,
                None,
            )
        };
        let sddl = converted
            .map_err(|e| io::Error::other(e.to_string()))
            // SAFETY: on success `text` is a valid NUL-terminated UTF-16 string.
            .and_then(|()| unsafe { text.to_string() }.map_err(io::Error::other));

        // SAFETY: both buffers were allocated by the calls above (null-safe).
        unsafe {
            if !text.is_null() {
                let _ = LocalFree(HLOCAL(text.0 as *mut core::ffi::c_void));
            }
            let _ = LocalFree(HLOCAL(descriptor.0));
        }
        sddl
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::win::{apply_protected_dacl, read_dacl_sddl};
    use super::*;

    /// Every ACE in a protected DACL grants to SYSTEM or Administrators only.
    fn assert_only_system_and_admins(sddl: &str) {
        assert!(sddl.starts_with("D:P"), "DACL must be protected: {sddl}");
        let aces: Vec<&str> = sddl
            .trim_start_matches("D:P")
            .split(')')
            .filter(|a| !a.is_empty())
            .collect();
        assert!(!aces.is_empty(), "DACL has no ACEs: {sddl}");
        for ace in aces {
            assert!(
                ace.ends_with(";;;SY") || ace.ends_with(";;;BA"),
                "ACE grants to someone other than SYSTEM/Administrators: {ace}"
            );
        }
    }

    /// Runs unelevated: the file's owner keeps implicit READ_CONTROL and WRITE_DAC, so it
    /// can set, read back, and then relax the DACL for cleanup.
    #[test]
    fn a_protected_dacl_restricts_a_file_to_system_and_administrators() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("primary-core.json");
        std::fs::write(&file, b"{}").unwrap();

        apply_protected_dacl(&file, RUN_FILE_SDDL).unwrap();
        assert_only_system_and_admins(&read_dacl_sddl(&file).unwrap());

        // Relax so the tempdir can be removed by the unelevated test user.
        apply_protected_dacl(&file, "D:P(A;;FA;;;WD)").unwrap();
    }

    /// A security descriptor that carries no DACL is a NULL DACL to Windows, which means everyone has full
    /// access. Applying one would silently make a credentials file world-writable, so it is refused and the
    /// file keeps the restriction it had.
    #[test]
    fn a_descriptor_without_a_dacl_is_refused_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("primary-core.json");
        std::fs::write(&file, b"{}").unwrap();
        apply_protected_dacl(&file, RUN_FILE_SDDL).unwrap();

        let refused = apply_protected_dacl(&file, "O:BA");
        let after = read_dacl_sddl(&file).unwrap();

        // Relax first so the tempdir can be removed whatever happened above.
        apply_protected_dacl(&file, "D:P(A;;FA;;;WD)").unwrap();
        assert!(refused.is_err(), "a descriptor with no DACL was applied");
        assert_only_system_and_admins(&after);
    }

    #[test]
    fn default_run_dir_is_under_programdata() {
        let dir = default_run_dir();
        assert!(dir.ends_with(std::path::Path::new("DNet Engine").join("run")));
    }

    /// The full directory-first flow needs rights to set a DACL on a directory and then
    /// write into it as a member of Administrators.
    #[test]
    #[ignore = "requires an elevated Administrator (run: cargo test -p dnet-config -- --ignored)"]
    fn write_restricted_leaves_no_broader_acl_on_dir_or_file() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("run");
        let path = write_restricted(&dir, "primary-core.json", b"{\"log\":{}}").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"{\"log\":{}}");
        assert_only_system_and_admins(&read_dacl_sddl(&dir).unwrap());
        assert_only_system_and_admins(&read_dacl_sddl(&path).unwrap());
    }
}

#[cfg(all(test, windows))]
mod private_dir_tests {
    use super::win::{apply_protected_dacl, make_owned_by_current_user, read_owner_and_dacl_sddl};
    use super::*;

    /// A directory owned by an ordinary user: exactly who could pre-create one under `%PROGRAMDATA%`. Each test
    /// makes that so itself, so it holds whether or not the shell running the tests is elevated.
    fn cleanup(dir: &Path) {
        let _ = apply_protected_dacl(dir, "D:P(A;OICI;FA;;;WD)");
    }

    /// The helper the tests above rely on really does what they assume. Elevated, a new directory is owned
    /// by `BA` (Administrators); after the helper it must be owned by the user's own account, which is what
    /// makes the refusal tests mean the same thing in every shell.
    /// Whether the owner in an SDDL string is one account rather than a group. An ordinary account prints as its
    /// SID (`O:S-1-...`); the built-in Administrator account, which is what a CI runner signs in as, prints as the
    /// alias `LA`. Groups and the system account (`BA`, `SY`, `WD`) are what a directory someone else
    /// pre-created must not be owned by, and they are not accounts.
    fn owner_is_an_account(sddl: &str) -> bool {
        sddl.starts_with("O:S-1-") || sddl.starts_with("O:LA")
    }

    #[test]
    fn an_account_owner_is_told_from_a_group_owner() {
        assert!(owner_is_an_account("O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;SY)"));
        assert!(
            owner_is_an_account("O:LAD:(A;OICIID;FA;;;SY)"),
            "the built-in Administrator account, which is what a CI runner signs in as"
        );
        assert!(!owner_is_an_account("O:BAD:P(A;;FA;;;SY)"), "a group");
        assert!(!owner_is_an_account("O:SYD:P(A;;FA;;;SY)"), "SYSTEM");
        assert!(!owner_is_an_account("O:WDD:"), "Everyone");
    }

    #[test]
    fn the_owner_helper_leaves_an_ordinary_user_as_the_owner() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("config");
        std::fs::create_dir(&dir).unwrap();

        make_owned_by_current_user(&dir).unwrap();

        let sddl = read_owner_and_dacl_sddl(&dir).unwrap();
        cleanup(&dir);
        assert!(
            owner_is_an_account(&sddl),
            "owned by an account, not a group alias: {sddl}"
        );
        assert!(
            !sddl.starts_with("O:SY") && !sddl.starts_with("O:BA"),
            "{sddl}"
        );
    }

    #[test]
    fn a_directory_someone_else_pre_created_is_refused_and_left_exactly_as_it_was() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("config");
        std::fs::create_dir(&dir).unwrap();
        make_owned_by_current_user(&dir).unwrap();
        let before = read_owner_and_dacl_sddl(&dir).unwrap();

        let err = prepare_private_dir(&dir).unwrap_err();

        let after = read_owner_and_dacl_sddl(&dir).unwrap();
        cleanup(&dir);
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("not owned"), "{err}");
        assert_eq!(before, after, "a refused directory must not be modified");
    }

    /// The write path is the one that matters: nothing is written into a refused directory.
    #[test]
    fn nothing_is_written_into_a_directory_someone_else_pre_created() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("config");
        std::fs::create_dir(&dir).unwrap();
        make_owned_by_current_user(&dir).unwrap();

        let err = write_restricted(&dir, "primary-core.json", b"credentials").unwrap_err();

        let entries = std::fs::read_dir(&dir).unwrap().count();
        cleanup(&dir);
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert_eq!(entries, 0, "no file, not even a temporary one");
    }

    /// A junction can be made without privilege. Following it would write the configuration where
    /// the person who made it chose, and reset the DACL of whatever it pointed at.
    #[test]
    fn a_junction_is_refused_and_its_target_is_not_touched() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        let link = root.path().join("config");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(
            made.status.success(),
            "could not make the junction for the test"
        );
        let before = read_owner_and_dacl_sddl(&target).unwrap();

        let err = write_restricted(&link, "primary-core.json", b"credentials").unwrap_err();

        let after = read_owner_and_dacl_sddl(&target).unwrap();
        let written = std::fs::read_dir(&target).unwrap().count();
        let _ = std::fs::remove_dir(&link);
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("link"), "{err}");
        assert_eq!(before, after, "the junction's target must not be modified");
        assert_eq!(written, 0, "nothing may be written through the junction");
    }

    #[test]
    fn a_file_where_the_directory_should_be_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config");
        std::fs::write(&path, b"not a directory").unwrap();

        let err = prepare_private_dir(&path).unwrap_err();

        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("not a directory"), "{err}");
    }

    /// What the service does on a good machine: a fresh directory, created by an elevated owner,
    /// is accepted, restricted, and can be prepared again.
    #[test]
    #[ignore = "requires an elevated Administrator (run: cargo test -p dnet-config -- --ignored)"]
    fn a_fresh_directory_is_accepted_restricted_and_can_be_prepared_again() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("run").join("config");

        prepare_private_dir(&dir).unwrap();
        prepare_private_dir(&dir).unwrap();

        // Owned by SYSTEM or Administrators, protected, and naming nobody else: the same test the
        // state files are held to.
        let sddl = read_owner_and_dacl_sddl(&dir).unwrap();
        assert!(crate::trusted_file::is_trusted_sddl(&sddl), "{sddl}");
        cleanup(&dir);
    }
}
