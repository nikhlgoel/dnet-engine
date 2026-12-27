// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 (ADR-0015) — the web view environment the setup window is drawn in, made from one named engine.
//!
//! Its own crate so that it can be tested: the setup program asks for administrator rights, and so would any
//! test program built as part of it.

#![cfg(windows)]

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;

use webview2_com::Microsoft::Web::WebView2::Win32::{
    CreateCoreWebView2EnvironmentWithOptions, ICoreWebView2Environment,
    ICoreWebView2EnvironmentOptions,
};
use webview2_com::{CoreWebView2EnvironmentOptions, CreateCoreWebView2EnvironmentCompletedHandler};
use windows_core::HSTRING;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken, CREATE_NO_WINDOW,
};

/// What the engine is started with: the one switch the window library sets by default.
const BROWSER_ARGUMENTS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection";

/// Let the account this program runs as write in `folder`.
///
/// The engine drops administrator rights when its host has them (seen on a real computer, whatever it is told), so the
/// folder it keeps its files in has to be writable by that account without them. No other account gains anything.
pub fn let_own_account_write(folder: &Path) -> Result<(), String> {
    let grant = format!("*{}:(OI)(CI)M", own_sid()?);
    let done = Command::new(system_folder()?.join("icacls.exe"))
        .arg(folder)
        .args(["/grant", &grant])
        // No console flashes up behind the window.
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|error| format!("icacls did not start: {error}"))?;
    if done.status.success() {
        Ok(())
    } else {
        Err(format!("icacls ended with {}", done.status))
    }
}

fn system_folder() -> Result<PathBuf, String> {
    let mut buffer = [0u16; 261];
    // SAFETY: the length given is the buffer's.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err("the system folder was not found".to_string());
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..length])))
}

/// The account this program runs as, in the form `icacls` takes. It is the same with and without administrator
/// rights, which is what the engine drops to.
fn own_sid() -> Result<String, String> {
    let failed = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
    // Room for a `TOKEN_USER` and the identifier it points to, aligned for it.
    let mut buffer = [0u64; 16];
    let mut size = 0;
    let mut text: *mut u16 = null_mut();
    // SAFETY: the token is checked and closed; the buffer is as long as the size given and outlives the pointer read
    // from it; `text` is allocated by the last call, NUL-terminated, and freed below.
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(failed("this program's account could not be read"));
        }
        let read = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            std::mem::size_of_val(&buffer) as u32,
            &mut size,
        );
        CloseHandle(token);
        if read == 0 {
            return Err(failed("this program's account could not be read"));
        }
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(failed("this program's account could not be named"));
        }
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(sid)
    }
}

/// A web view environment from `engine` and nowhere else, keeping its files in `data`.
///
/// Gives Windows' own words when it cannot, for the log.
pub fn environment(engine: &Path, data: &Path) -> Result<ICoreWebView2Environment, String> {
    // The web view is a COM component, and nothing has started COM yet: the window library does so only when it
    // makes its first window. A second start later on the same thread is harmless, and it is never ended here
    // because the environment lives as long as the program.
    // SAFETY: the reserved argument is null, as required.
    unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) };
    let engine = HSTRING::from(engine.as_os_str());
    let data = HSTRING::from(data.as_os_str());
    let options = CoreWebView2EnvironmentOptions::default();
    // SAFETY: a plain setter on an object not yet shared.
    unsafe { options.set_additional_browser_arguments(BROWSER_ARGUMENTS.to_string()) };
    let options = ICoreWebView2EnvironmentOptions::from(options);
    let (sender, made) = std::sync::mpsc::channel();
    CreateCoreWebView2EnvironmentCompletedHandler::wait_for_async_operation(
        Box::new(move |handler| {
            // SAFETY: the strings and the options live until the call returns, which copies them.
            unsafe { CreateCoreWebView2EnvironmentWithOptions(&engine, &data, &options, &handler) }
                .map_err(webview2_com::Error::WindowsError)
        }),
        Box::new(move |result, environment| {
            result?;
            let _ = sender.send(environment);
            Ok(())
        }),
    )
    .map_err(|error| error.to_string())?;
    made.recv()
        .ok()
        .flatten()
        .ok_or_else(|| "no environment was handed back".to_string())
}
