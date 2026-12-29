// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 (ADR-0015) — what setup does to Windows.
//!
//! This program is elevated, and much of what surrounds it is not: its own folder (usually Downloads), the person's
//! environment, their temporary folder, their profile. So: libraries come from System32; the web view's environment
//! switches are dropped; what is written to be run goes into a new folder under Program Files, which ordinary users
//! cannot change; the temporary folder of every program it starts is in there too; and whatever touches the person's
//! own files, or starts the app, is done with the person's token and not the administrator's.

use std::ffi::{c_void, OsStr, OsString};
use std::io::{self, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, ImpersonateLoggedOnUser, RevertToSelf, SecurityImpersonation, TokenPrimary,
    TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
    TOKEN_IMPERSONATE, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Environment::GetCommandLineW;
use windows_sys::Win32::System::LibraryLoader::{
    FindResourceW, LoadResource, LockResource, SetDefaultDllDirectories, SizeofResource,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Registry::{
    RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    CreateProcessWithTokenW, OpenProcess, OpenProcessToken, WaitForSingleObject,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, STARTUPINFOW,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_PublicDesktop,
    FOLDERID_RoamingAppData, SHGetKnownFolderPath,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetShellWindow, GetWindowThreadProcessId, MessageBoxW, MB_ICONERROR, MB_OK,
};

use dnet_setup_core::command::{NsisRequest, FROM_COPY};
use dnet_setup_core::flow::{self, UNINSTALL_WINDOW};
use dnet_setup_core::own::{self, delete_later};
use dnet_setup_core::paths::engine_folder;
use dnet_setup_core::paths::trusted_install_dir;
use dnet_setup_core::system::{Installed, System};

const PRODUCT: &str = "DNet Engine";
/// Setup's own folder under Program Files: its staging folders and its log.
const SETUP_FOLDER: &str = "DNet Engine Setup";
const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DNet Engine";
const SERVICE: &str = "DNetEngine";
/// The web engine's identifier in Microsoft's updater (the stable, shared runtime).
const ENGINE_ID: &str = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
/// CREATE_NO_WINDOW: no console flashes up behind the window.
const NO_WINDOW: u32 = 0x0800_0000;

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// Call once, before anything else is loaded or started.
pub fn harden() {
    // The web view reads these to choose which browser to run and with which switches: an unelevated program can set
    // them for this person, and this program is elevated.
    let steering: Vec<OsString> = std::env::vars_os()
        .map(|(name, _)| name)
        .filter(|name| {
            let name = name.to_string_lossy().to_ascii_uppercase();
            name.starts_with("WEBVIEW2_") || name.starts_with("COREWEBVIEW2_")
        })
        .collect();
    for name in steering {
        std::env::remove_var(name);
    }
    // SAFETY: a documented flag, no pointers.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    let _ = std::env::set_current_dir(system_dir());
}

pub fn command_line() -> String {
    // SAFETY: the pointer is the process's own command line, NUL-terminated and valid for its life.
    unsafe {
        let start = GetCommandLineW();
        let mut length = 0;
        while *start.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(start, length))
    }
}

/// Said with a message box: for what goes wrong before there is a window.
pub fn failed(message: &str) -> i32 {
    let text = wide(format!("DNet Engine setup could not start.\n\n{message}"));
    let title = wide("DNet Engine setup");
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe {
        MessageBoxW(
            null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        )
    };
    1
}

/// One setup window at a time: two would run two installers over each other. The lock is held as long as the process
/// lives, in the folder setup made under Program Files.
pub fn only_one() -> bool {
    let Some(file) = setup_folder()
        .ok()
        .and_then(|folder| own::lock(&folder.join("lock")))
    else {
        return false;
    };
    std::mem::forget(file);
    true
}

fn system_dir() -> PathBuf {
    let mut buffer = [0u16; 261];
    // SAFETY: the length given is the buffer's.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return PathBuf::from(r"C:\Windows\System32");
    }
    PathBuf::from(OsString::from_wide(&buffer[..length]))
}

/// A folder Windows knows, from the system and not from an environment variable. `token` chooses whose.
fn known_folder(id: &GUID, token: HANDLE) -> Option<PathBuf> {
    let mut found: *mut u16 = null_mut();
    // SAFETY: `found` receives a string that is freed below; `id` is a valid GUID.
    let result = unsafe { SHGetKnownFolderPath(id, 0, token, &mut found) };
    let path = (result >= 0 && !found.is_null()).then(|| {
        // SAFETY: on success the string is NUL-terminated.
        unsafe {
            let mut length = 0;
            while *found.add(length) != 0 {
                length += 1;
            }
            PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(
                found, length,
            )))
        }
    });
    // SAFETY: allocated by the call above (or null).
    unsafe { CoTaskMemFree(found.cast::<c_void>()) };
    path
}

fn program_files() -> Vec<String> {
    [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86]
        .into_iter()
        .filter_map(|id| known_folder(id, null_mut()))
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

fn setup_folder() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_ProgramFiles, null_mut())
        .map(|p| p.join(SETUP_FOLDER))
        .ok_or_else(|| io::Error::other("Program Files was not found"))
}

/// A real folder, not a link to somewhere else.
fn plain_folder(path: &Path) -> io::Result<()> {
    const REPARSE_POINT: u32 = 0x400;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_dir() && meta.file_attributes() & REPARSE_POINT == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} is not a plain folder",
            path.display()
        )))
    }
}

pub fn log_path() -> Option<PathBuf> {
    setup_folder().ok().map(|dir| dir.join("setup.log"))
}

/// A job that succeeded leaves no log behind.
pub fn forget_log() {
    if let Some(log) = log_path() {
        let _ = std::fs::remove_file(log);
    }
}

fn registry_string(value: &str) -> Option<String> {
    machine_string(UNINSTALL_KEY, value, RRF_SUBKEY_WOW6464KEY)
}

/// The machine-wide web engine's folder, or `None` when there is none for every account.
pub fn web_engine() -> Option<PathBuf> {
    let read = |branch: &str, value: &str| {
        let key = format!(r"SOFTWARE\Microsoft\EdgeUpdate\{branch}\{ENGINE_ID}");
        machine_string(&key, value, RRF_SUBKEY_WOW6432KEY)
    };
    let recorded = read("ClientState", "EBWebView");
    let location = read("Clients", "location");
    let version = read("Clients", "pv");
    engine_folder(
        recorded.as_deref(),
        location.as_deref().zip(version.as_deref()),
        &program_files(),
    )
    .filter(|folder| folder.join("msedgewebview2.exe").is_file())
}

/// A text value under `HKEY_LOCAL_MACHINE`, which only administrators write.
fn machine_string(key: &str, value: &str, view: u32) -> Option<String> {
    let (key, value) = (wide(key), wide(value));
    let mut buffer = vec![0u16; 1024];
    let mut size = (buffer.len() * 2) as u32;
    // SAFETY: the size given is the buffer's in bytes, and the strings are NUL-terminated.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | view,
            null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if result != 0 {
        return None;
    }
    buffer.truncate((size as usize / 2).saturating_sub(1));
    Some(String::from_utf16_lossy(&buffer))
}

pub fn installed() -> Option<Installed> {
    Some(Installed {
        version: registry_string("DisplayVersion")?,
        location: registry_string("InstallLocation").unwrap_or_default(),
        main_binary: registry_string("MainBinaryName").unwrap_or_default(),
    })
}

fn install_dir() -> Option<PathBuf> {
    trusted_install_dir(&installed()?.location, &program_files())
}

/// Whether this program stands in the installed folder.
pub fn in_install_dir() -> bool {
    let here = std::env::current_exe().ok();
    let here = here.as_deref().and_then(Path::parent);
    here.zip(install_dir())
        .is_some_and(|(here, dir)| here.as_os_str().eq_ignore_ascii_case(dir.as_os_str()))
}

/// The installer this program carries, if it does. It is part of the running image, so what is read is what was
/// signed: the file cannot be swapped under a running program.
pub fn payload() -> Option<&'static [u8]> {
    let name = wide("DNETPAYLOAD");
    // RT_RCDATA.
    let kind = 10usize as *const u16;
    // SAFETY: a null module is this program; the handles are used only with each other, and the memory of a resource
    // lives as long as the module does.
    unsafe {
        let found = FindResourceW(null_mut(), name.as_ptr(), kind);
        if found.is_null() {
            return None;
        }
        let size = SizeofResource(null_mut(), found) as usize;
        let data = LockResource(LoadResource(null_mut(), found));
        (!data.is_null() && size > 0).then(|| std::slice::from_raw_parts(data.cast::<u8>(), size))
    }
}

/// A new folder under Program Files for this run: what is written to be run goes here, and so does every temporary
/// file, so that no unelevated program can change either.
#[derive(Debug, Clone)]
pub struct Staging {
    pub dir: PathBuf,
}

impl Staging {
    pub fn create() -> io::Result<Self> {
        let parent = setup_folder()?;
        std::fs::create_dir_all(&parent)?;
        plain_folder(&parent)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = parent.join(format!("{}-{now}", std::process::id()));
        // Not `create_dir_all`: it must be new.
        std::fs::create_dir(&dir)?;
        Self::ready(dir)
    }

    /// The folder this copy of the program was put in, which must be one of setup's own.
    pub fn beside_self() -> io::Result<Self> {
        let exe = std::env::current_exe()?;
        let dir = exe
            .parent()
            .ok_or_else(|| io::Error::other("the program has no folder"))?;
        let parent = setup_folder()?;
        if dir.parent() != Some(parent.as_path()) {
            return Err(io::Error::other(
                "this copy is not where setup makes copies",
            ));
        }
        plain_folder(&parent)?;
        plain_folder(dir)?;
        Self::ready(dir.to_path_buf())
    }

    fn ready(dir: PathBuf) -> io::Result<Self> {
        let staging = Self { dir };
        std::fs::create_dir_all(staging.temp())?;
        std::env::set_var("TEMP", staging.temp());
        std::env::set_var("TMP", staging.temp());
        Ok(staging)
    }

    pub fn temp(&self) -> PathBuf {
        self.dir.join("temp")
    }

    pub fn web(&self) -> PathBuf {
        self.dir.join("web")
    }

    /// Delete what can be deleted now; leave the rest (this program, what the web view still holds) to the next
    /// start of Windows.
    pub fn discard(&self) {
        // The web engine takes a moment to let go of its files.
        for _ in 0..20 {
            if std::fs::remove_dir_all(self.web()).is_ok() || !self.web().exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
        self.discard_at_restart();
    }

    pub fn discard_at_restart(&self) {
        // Never the engine's folder: an ordinary program can change it. What is left there goes with the next run.
        for path in delete_later(&self.dir, &self.web()) {
            delete_at_restart(&path);
        }
        if let Ok(parent) = setup_folder() {
            // Both only take an empty folder.
            if std::fs::remove_dir(&parent).is_err() {
                delete_at_restart(&parent);
            }
        }
    }
}

fn delete_at_restart(path: &Path) {
    let path = wide(path);
    // SAFETY: NUL-terminated; a null destination means "delete".
    unsafe { MoveFileExW(path.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
}

pub fn relaunch_from_copy(staging: &Staging) -> io::Result<()> {
    let copy = staging.dir.join(UNINSTALL_WINDOW);
    std::fs::copy(std::env::current_exe()?, &copy)?;
    Command::new(&copy)
        .args([FROM_COPY.to_string(), std::process::id().to_string()])
        .current_dir(system_dir())
        .spawn()
        .map(drop)
}

/// Wait (briefly) for the program that made this copy, so its file is free.
pub fn wait_for_exit(process: u32) {
    // SAFETY: the handle is checked and closed.
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, process);
        if !handle.is_null() {
            WaitForSingleObject(handle, 15_000);
            CloseHandle(handle);
        }
    }
}

/// `dnet-uninstall.exe` asked to uninstall the way the NSIS uninstaller is asked (the installer's "uninstall before
/// installing" page runs whatever Windows lists as the uninstaller): pass it on, with no window, and answer with its
/// exit code.
pub fn hand_to_uninstaller(request: &NsisRequest) -> i32 {
    let Some((dir, staging)) = install_dir().zip(Staging::create().ok()) else {
        return 1;
    };
    let aside = move_self_out(&staging);
    let code = dir.to_str().map_or(1, |text| {
        Command::new(dir.join("uninstall.exe"))
            .raw_arg(request.forwarded(text))
            .current_dir(system_dir())
            .status()
            .ok()
            .and_then(|status| status.code())
            .unwrap_or(1)
    });
    // Failed or cancelled: Windows' Uninstall entry still points here.
    if code != 0 {
        if let Some(aside) = aside {
            aside.put_back();
        }
    }
    // The NSIS uninstaller may still be running from the temporary folder in there.
    staging.discard_at_restart();
    code
}

/// A running program cannot be deleted but can be renamed: get out of the folder that is being removed (or written
/// again).
fn move_self_out(staging: &Staging) -> Option<own::Aside> {
    let exe = std::env::current_exe().ok()?;
    if !in_install_dir() {
        return None;
    }
    if let Ok(aside) = own::step_aside(&exe, &staging.dir.join(UNINSTALL_WINDOW)) {
        return Some(aside);
    }
    // Another drive: rename in place and remove it at the next start.
    let beside = exe.with_extension(format!("old-{}", std::process::id()));
    let aside = own::step_aside(&exe, &beside).ok()?;
    delete_at_restart(&beside);
    Some(aside)
}

/// Without WebView2 there is no window of our own: the NSIS installer or uninstaller shows its own. Answers with the
/// exit code.
pub fn show_nsis(staging: &Staging) -> i32 {
    let program = match payload() {
        Some(bytes) => flow::unpack(&mut WinSystem, &staging.dir, bytes).ok(),
        None => install_dir().map(|dir| dir.join("uninstall.exe")),
    };
    let Some(program) = program else {
        return failed("The installer could not be prepared.");
    };
    match Command::new(program).current_dir(system_dir()).status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(error) => failed(&error.to_string()),
    }
}

struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle is owned here and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

fn last_error(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The token of the person at the desktop: that of the process that owns it. Elevation does not change who that is,
/// even when another account's password was given.
fn desktop_token() -> io::Result<Owned> {
    // SAFETY: every handle is checked and owned; the out-pointers are to locals.
    unsafe {
        let shell = GetShellWindow();
        let mut id = 0;
        if shell.is_null() || GetWindowThreadProcessId(shell, &mut id) == 0 {
            return Err(io::Error::other("there is no desktop to start it on"));
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id);
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        let process = Owned(process);
        let mut token = null_mut();
        last_error(OpenProcessToken(process.0, TOKEN_DUPLICATE, &mut token))?;
        let token = Owned(token);
        let mut copy = null_mut();
        let access = TOKEN_QUERY
            | TOKEN_DUPLICATE
            | TOKEN_IMPERSONATE
            | TOKEN_ASSIGN_PRIMARY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID;
        last_error(DuplicateTokenEx(
            token.0,
            access,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut copy,
        ))?;
        Ok(Owned(copy))
    }
}

/// The computer, as `dnet-setup-core`'s steps see it.
pub struct WinSystem;

impl System for WinSystem {
    fn installed(&mut self) -> Option<Installed> {
        installed()
    }

    fn program_files(&mut self) -> Vec<String> {
        program_files()
    }

    fn desktop_shortcut(&mut self) -> Option<PathBuf> {
        known_folder(&FOLDERID_PublicDesktop, null_mut()).map(|p| p.join(format!("{PRODUCT}.lnk")))
    }

    fn exists(&mut self, path: &Path) -> bool {
        path.exists()
    }

    fn write_new(&mut self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn read(&mut self, path: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(path)
    }

    fn remove_file(&mut self, path: &Path) -> io::Result<()> {
        match std::fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    fn remove_empty_dir(&mut self, path: &Path) -> io::Result<()> {
        std::fs::remove_dir(path)
    }

    fn run(&mut self, program: &Path, args: &str, temp: &Path) -> io::Result<i32> {
        let status = Command::new(program)
            // NSIS reads its own command line: it is given exactly as written.
            .raw_arg(args)
            .env("TEMP", temp)
            .env("TMP", temp)
            .current_dir(system_dir())
            .status()?;
        Ok(status.code().unwrap_or(-1))
    }

    fn set_autostart(&mut self, enabled: bool) -> io::Result<()> {
        let token = desktop_token()?;
        // SAFETY: a valid token; reverted below on every path.
        last_error(unsafe { ImpersonateLoggedOnUser(token.0) })?;
        // With the person's rights, so a link planted in their profile leads nowhere they could not already go.
        let written = known_folder(&FOLDERID_RoamingAppData, token.0)
            .ok_or_else(|| io::Error::other("the profile folder was not found"))
            .and_then(|roaming| {
                let name = dnet_view::prefs::data_dir();
                let name = name.file_name().unwrap_or_else(|| OsStr::new(PRODUCT));
                dnet_view::prefs::set_autostart(&roaming.join(name), enabled)
            });
        // SAFETY: no arguments. Going on as someone else by mistake is not an option.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
        written
    }

    fn start_as_user(&mut self, program: &Path, args: &str) -> io::Result<()> {
        let token = desktop_token()?;
        let application = wide(program);
        let mut line = wide(format!("\"{}\" {args}", program.display()));
        let folder = wide(system_dir());
        // SAFETY: zeroed is a valid STARTUPINFOW and PROCESS_INFORMATION.
        let (startup, mut process): (STARTUPINFOW, PROCESS_INFORMATION) = unsafe {
            let mut startup: STARTUPINFOW = std::mem::zeroed();
            startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            (startup, std::mem::zeroed())
        };
        // SAFETY: the strings are NUL-terminated and `line` is writable; a null environment gives the person's own.
        last_error(unsafe {
            CreateProcessWithTokenW(
                token.0,
                0,
                application.as_ptr(),
                line.as_mut_ptr(),
                0,
                null(),
                folder.as_ptr(),
                &startup,
                &mut process,
            )
        })?;
        drop((Owned(process.hProcess), Owned(process.hThread)));
        Ok(())
    }

    fn start_service(&mut self) -> io::Result<()> {
        let status = Command::new(system_dir().join("sc.exe"))
            .args(["start", SERVICE])
            .creation_flags(NO_WINDOW)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("sc start ended with {status}")))
        }
    }

    fn service_state(&mut self) -> String {
        let Ok(out) = Command::new(system_dir().join("sc.exe"))
            .args(["query", SERVICE])
            .creation_flags(NO_WINDOW)
            .output()
        else {
            return "UNKNOWN".into();
        };
        // ERROR_SERVICE_DOES_NOT_EXIST.
        if out.status.code() == Some(1060) {
            return "NOT_INSTALLED".into();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find(|line| line.trim_start().starts_with("STATE"))
            .and_then(|line| line.split_whitespace().last())
            .unwrap_or("UNKNOWN")
            .to_string()
    }

    fn log(&mut self, line: &str) {
        let Some(path) = log_path() else { return };
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(file, "{at} {line}");
        }
    }
}

/// Show the log in Notepad, unelevated.
pub fn open_log() -> bool {
    let Some(log) = log_path().filter(|p| p.is_file()) else {
        return false;
    };
    let notepad = system_dir().join("notepad.exe");
    WinSystem
        .start_as_user(&notepad, &format!("\"{}\"", log.display()))
        .is_ok()
}
