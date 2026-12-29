// SPDX-License-Identifier: GPL-3.0-or-later
//! T248 — running the verified installer, and opening the window again afterwards (ADR-0014).
//!
//! **The wrapper.** The installer stops this service to replace it, so whatever must happen afterwards cannot be
//! done by the service. It is started through the system's `cmd.exe`, which waits for the installer and then asks
//! the service manager to start the service **whether or not the installer succeeded**: a failed update leaves the
//! old service running, never none. Every program is named by its full path in System32 and every path is quoted.
//! The wrapper is an ordinary child process: stopping a service does not end its children, and it is started
//! outside any job the service may be in.
//!
//! **The window.** The new service opens it in the session that asked, with that user's own unelevated token.

use std::path::Path;

/// An installer that was started.
pub trait Running: Send {
    /// Whether it has ended. While this service is still running to ask, an installer that ended did not update it.
    fn ended(&mut self) -> bool;
}

/// Starts the verified installer. The real one is [`InstallerLauncher`]; tests use a fake.
pub trait Launcher: Send + Sync {
    fn install(&self, installer: &Path) -> Result<Box<dyn Running>, String>;
}

/// What the installer is given: silent, and as an update of what is there.
#[cfg_attr(not(windows), allow(dead_code))]
const INSTALLER_WORDS: &str = "/S /UPDATE";

/// The words after `cmd.exe`: run the installer, then `after`, whatever the installer came to.
///
/// `/d` no AutoRun commands, `/v:off` no `!variables!`, `/s /c` the outer quotes are removed and the rest is taken
/// as written. A path that `cmd` would not take literally inside quotes is refused.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn wrapper_arguments(installer: &Path, after: &str) -> Result<String, String> {
    let installer = quotable(installer)?;
    Ok(format!(
        "/d /v:off /s /c \"\"{installer}\" {INSTALLER_WORDS} & {after}\""
    ))
}

/// `"<System32>\sc.exe" start <service>`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn start_service_command(system32: &Path, service: &str) -> Result<String, String> {
    let sc = system32.join("sc.exe");
    let sc = quotable(&sc)?;
    Ok(format!("\"{sc}\" start {service}"))
}

/// Inside double quotes `cmd` still reads `%name%`, and a quote would end them.
fn quotable(path: &Path) -> Result<&str, String> {
    path.to_str()
        .filter(|p| !p.contains(['"', '%', '\r', '\n']))
        .ok_or_else(|| "the path cannot be given to the command processor safely".to_owned())
}

#[cfg(windows)]
pub use windows_launch::{open_window, InstallerLauncher};

#[cfg(windows)]
mod windows_launch {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    use windows::Win32::System::RemoteDesktop::WTSQueryUserToken;
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    use windows::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP,
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
    };

    use super::{start_service_command, wrapper_arguments, Launcher, Running};

    /// `Access is denied`: what creating a process outside a job that forbids it answers.
    const ACCESS_DENIED: i32 = 5;

    /// The system directory, asked of Windows rather than read from the environment.
    fn system32() -> Result<PathBuf, String> {
        let mut buffer = [0u16; 260];
        // SAFETY: the buffer is valid and its length is passed with it.
        let length = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;
        if length == 0 || length >= buffer.len() {
            return Err("the system directory could not be found".to_owned());
        }
        Ok(PathBuf::from(std::ffi::OsString::from_wide(
            &buffer[..length],
        )))
    }

    /// Start `cmd.exe` from `system32` with `arguments` exactly as given.
    pub(super) fn spawn_wrapper(
        system32: &Path,
        arguments: &str,
        temp: &Path,
    ) -> Result<Child, String> {
        let start = |flags: u32| {
            Command::new(system32.join("cmd.exe"))
                .raw_arg(arguments)
                .current_dir(system32)
                // NSIS unpacks its parts into the temporary folder and runs them from there.
                .env("TEMP", temp)
                .env("TMP", temp)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(flags)
                .spawn()
        };
        let own = CREATE_NO_WINDOW.0 | CREATE_NEW_PROCESS_GROUP.0;
        match start(own | CREATE_BREAKAWAY_FROM_JOB.0) {
            // A job that does not let its processes leave: it is then not one that ends them with the service.
            Err(error) if error.raw_os_error() == Some(ACCESS_DENIED) => start(own),
            other => other,
        }
        .map_err(|error| error.to_string())
    }

    struct Wrapper(Child);

    impl Running for Wrapper {
        fn ended(&mut self) -> bool {
            !matches!(self.0.try_wait(), Ok(None))
        }
    }

    /// Runs the installer through the wrapper and starts the service named afterwards.
    pub struct InstallerLauncher {
        pub service: &'static str,
    }

    impl Launcher for InstallerLauncher {
        fn install(&self, installer: &Path) -> Result<Box<dyn Running>, String> {
            let system32 = system32()?;
            let after = start_service_command(&system32, self.service)?;
            let arguments = wrapper_arguments(installer, &after)?;
            let temp = installer
                .parent()
                .ok_or_else(|| "the installer has no folder".to_owned())?
                .join("tmp");
            let child = spawn_wrapper(&system32, &arguments, &temp)?;
            Ok(Box::new(Wrapper(child)))
        }
    }

    fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
        text.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Start `program --after-update` on the desktop of `session` as the user signed in there, with that user's
    /// ordinary (not elevated) token. Needs the service's own right to ask for the token.
    pub fn open_window(program: &Path, session: u32) -> Result<(), String> {
        if session == 0 {
            return Err("session 0 has no desktop".to_owned());
        }
        let folder = program
            .parent()
            .ok_or_else(|| "the program has no folder".to_owned())?;
        let application = wide(program.as_os_str());
        let mut command_line = wide(std::ffi::OsStr::new(&format!(
            "\"{}\" --after-update",
            program.display()
        )));
        let directory = wide(folder.as_os_str());
        let mut desktop = wide(std::ffi::OsStr::new("winsta0\\default"));

        let mut token = HANDLE::default();
        // SAFETY: `token` is a valid out-pointer; the handle is closed below.
        unsafe { WTSQueryUserToken(session, &mut token) }.map_err(|e| e.to_string())?;
        let mut environment: *mut c_void = std::ptr::null_mut();
        // SAFETY: `token` is the open token above; the block is destroyed below. Without it the program would get
        // the service's environment (SYSTEM's profile folders), so a failure ends the attempt.
        if let Err(error) = unsafe { CreateEnvironmentBlock(&mut environment, token, false) } {
            // SAFETY: opened above, closed once.
            let _ = unsafe { CloseHandle(token) };
            return Err(error.to_string());
        }
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_mut_ptr()),
            ..Default::default()
        };
        let mut process = PROCESS_INFORMATION::default();
        // SAFETY: every string is NUL-terminated and outlives the call, `command_line` is writable, the block is
        // the Unicode one made above, and `startup` and `process` are valid.
        let started = unsafe {
            CreateProcessAsUserW(
                token,
                PCWSTR(application.as_ptr()),
                PWSTR(command_line.as_mut_ptr()),
                None,
                None,
                false,
                CREATE_UNICODE_ENVIRONMENT,
                Some(environment),
                PCWSTR(directory.as_ptr()),
                &startup,
                &mut process,
            )
        };
        // SAFETY: the block and the token were made above and are released once.
        unsafe {
            let _ = DestroyEnvironmentBlock(environment);
            let _ = CloseHandle(token);
        }
        started.map_err(|e| e.to_string())?;
        // SAFETY: both handles were returned by the call above and are closed once.
        unsafe {
            let _ = CloseHandle(process.hThread);
            let _ = CloseHandle(process.hProcess);
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Through the real command processor, with a folder whose name it would read as three commands if the
        /// quoting were wrong. The "installer" is `whoami`, which fails when given an installer's words: what
        /// follows runs all the same.
        #[test]
        fn t248_the_next_command_runs_after_an_installer_that_failed_whatever_its_folder_is_called()
        {
            let temp = tempfile::tempdir().unwrap();
            let folder = temp.path().join("a & b (c) ^d");
            std::fs::create_dir_all(&folder).unwrap();
            let system32 = system32().unwrap();
            let installer = folder.join("DNetEngine-9.9.9-x64-setup.exe");
            std::fs::copy(system32.join("whoami.exe"), &installer).unwrap();
            let ran = temp.path().join("ran after it");

            let arguments =
                wrapper_arguments(&installer, &format!("mkdir \"{}\"", ran.display())).unwrap();
            spawn_wrapper(&system32, &arguments, temp.path())
                .unwrap()
                .wait()
                .unwrap();

            assert!(ran.is_dir(), "{arguments}");
        }

        /// The installer unpacks into the temporary folder it is given. The service's own is `C:\Windows\Temp`, which
        /// anybody can put files into, so it gets one of the service's private ones.
        #[test]
        fn t248_the_installer_unpacks_into_the_folder_it_is_given() {
            let temp = tempfile::tempdir().unwrap();
            let system32 = system32().unwrap();
            let installer = temp.path().join("DNetEngine-9.9.9-x64-setup.exe");
            std::fs::copy(system32.join("whoami.exe"), &installer).unwrap();
            let private = temp.path().join("private");
            std::fs::create_dir(&private).unwrap();

            let arguments =
                wrapper_arguments(&installer, "mkdir \"%TEMP%\\tmp %TMP:~-7%\"").unwrap();
            spawn_wrapper(&system32, &arguments, &private)
                .unwrap()
                .wait()
                .unwrap();

            assert!(private.join("tmp private").is_dir(), "{arguments}");
        }

        /// The service holds the installer open while it runs, so that it cannot be changed: it must still start.
        #[test]
        fn t248_a_program_held_against_changes_still_starts() {
            let temp = tempfile::tempdir().unwrap();
            let program = temp.path().join("DNetEngine-9.9.9-x64-setup.exe");
            std::fs::copy(system32().unwrap().join("whoami.exe"), &program).unwrap();
            let _held = crate::update::hold(&program).unwrap();

            let ran = Command::new(&program).output().unwrap();

            assert!(ran.status.success(), "{ran:?}");
        }

        /// A service's own right is needed to take another user's token: without it nothing is started, and an
        /// error says so. Session 0 is refused before anything is asked.
        #[test]
        fn t248_no_window_is_opened_without_the_right_to() {
            let program = system32().unwrap().join("whoami.exe");
            assert!(open_window(&program, 0).is_err());
            assert!(open_window(&program, u32::MAX - 1).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t248_the_wrapper_quotes_the_installer_and_runs_the_next_command_whatever_it_returns() {
        let installer =
            Path::new(r"C:\ProgramData\DNet Engine\updates\DNetEngine-0.3.1-x64-setup.exe");
        let after = start_service_command(Path::new(r"C:\Windows\System32"), "DNetEngine").unwrap();
        // `join` uses the separator of the machine the test runs on.
        let sc = Path::new(r"C:\Windows\System32").join("sc.exe");
        assert_eq!(after, format!("\"{}\" start DNetEngine", sc.display()));
        assert_eq!(
            wrapper_arguments(installer, &after).unwrap(),
            format!(
                "/d /v:off /s /c \"\"C:\\ProgramData\\DNet Engine\\updates\\DNetEngine-0.3.1-x64-setup.exe\" \
                 /S /UPDATE & {after}\""
            )
        );
    }

    #[test]
    fn t248_a_path_the_command_processor_would_read_into_is_refused() {
        for path in [r#"C:\a"b\x.exe"#, r"C:\%TEMP%\x.exe", "C:\\a\nb\\x.exe"] {
            assert!(wrapper_arguments(Path::new(path), "x").is_err(), "{path:?}");
        }
    }
}
