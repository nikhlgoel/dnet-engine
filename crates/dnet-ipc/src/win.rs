// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows-specific IPC: building the pipe's security descriptor from SDDL, and
//! capturing the connecting client's real identity via impersonation.
//!
//! This is the OS half of the privilege boundary (T034/T035). Everything here is
//! `#[cfg(windows)]`; the pure decision that consumes a `ClientIdentity` lives in
//! `authz` and is platform-independent.

#![cfg(windows)]

use std::ffi::c_void;
use std::os::windows::io::RawHandle;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetTokenInformation, RevertToSelf, TokenElevation, TokenSessionId, TokenUser,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_ELEVATION,
    TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};
use windows::Win32::System::Threading::{
    GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::authz::ClientIdentity;

/// The well-known anonymous-logon SID. A client that resolves to this is not a real
/// authenticated principal.
const ANONYMOUS_SID: &str = "S-1-5-7";

/// A security descriptor built from SDDL, owning the `LocalAlloc`ed buffer so it is
/// freed on drop, plus the `SECURITY_ATTRIBUTES` that points at it.
///
/// The `SECURITY_ATTRIBUTES` borrows the descriptor buffer, so this struct must
/// outlive the pipe-creation call that reads it.
pub struct SecurityAttributes {
    descriptor: PSECURITY_DESCRIPTOR,
    attributes: SECURITY_ATTRIBUTES,
}

impl SecurityAttributes {
    /// Build a security descriptor from an SDDL string (e.g. `pipe_sddl()`).
    pub fn from_sddl(sddl: &str) -> windows::core::Result<Self> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();

        // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call;
        // `descriptor` is a valid out-pointer. On success the function allocates the
        // descriptor with LocalAlloc, which `Drop` frees.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )?;
        }

        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        };
        Ok(Self {
            descriptor,
            attributes,
        })
    }

    /// A pointer suitable for tokio's `create_with_security_attributes_raw`.
    ///
    /// Valid only while `self` is alive.
    pub fn as_ptr(&self) -> *const c_void {
        &self.attributes as *const _ as *const c_void
    }
}

impl Drop for SecurityAttributes {
    fn drop(&mut self) {
        if !self.descriptor.0.is_null() {
            // SAFETY: the descriptor was allocated by
            // ConvertStringSecurityDescriptorToSecurityDescriptorW with LocalAlloc, and
            // is freed exactly once here.
            unsafe {
                let _ = LocalFree(HLOCAL(self.descriptor.0));
            }
        }
    }
}

/// Capture the connecting client's identity from a connected named-pipe handle.
///
/// Performs the impersonation dance synchronously — impersonate, open the thread
/// token, read the user SID and session id, revert — so the impersonation token never
/// outlives this call and no `await` runs while it is in effect. The pipe MUST have
/// had at least one message read from the client first, or impersonation fails; the
/// caller primes the pipe with a first read.
///
/// On any failure the client is reported unauthenticated, which denies every mutating
/// request (fail closed).
pub fn capture_client_identity(handle: RawHandle) -> ClientIdentity {
    let pipe = HANDLE(handle);

    // SAFETY: `pipe` is a live named-pipe server handle owned by the caller for the
    // duration of this call. Impersonation is reverted before returning on every path (or
    // the process ends), and no await runs while it is in effect.
    unsafe {
        if ImpersonateNamedPipeClient(pipe).is_err() {
            return unauthenticated();
        }
        let captured = read_impersonated_identity();
        // A thread that cannot stop impersonating would run whatever the runtime schedules on it
        // next as the client. There is no safe way to carry on, so the service stops instead (the
        // documented response to a failed RevertToSelf).
        if RevertToSelf().is_err() {
            std::process::abort();
        }
        captured.unwrap_or_else(unauthenticated)
    }
}

/// Reads the impersonated thread token. Called only while impersonating.
///
/// SAFETY: the current thread is impersonating the pipe client; the token handle is
/// closed before returning.
unsafe fn read_impersonated_identity() -> Option<ClientIdentity> {
    let mut token = HANDLE::default();
    // OpenAsSelf = true: use the process's own context to open the thread token, so
    // this succeeds even when the impersonated client could not open it.
    OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token).ok()?;
    identity_of(token)
}

/// The account of the process that opened the pipe, readable as soon as it has connected (T247).
///
/// **For counting connections only.** What a request may do is decided by [`capture_client_identity`], which asks
/// the pipe itself. A process that cannot be read is reported unauthenticated, and is counted as another account.
pub fn client_process_identity(handle: RawHandle) -> ClientIdentity {
    // SAFETY: `handle` is a live named-pipe server handle owned by the caller; `process` and `token` are closed
    // before returning.
    unsafe {
        let mut pid = 0u32;
        if GetNamedPipeClientProcessId(HANDLE(handle), &mut pid).is_err() {
            return unauthenticated();
        }
        let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return unauthenticated();
        };
        let mut token = HANDLE::default();
        let identity = match OpenProcessToken(process, TOKEN_QUERY, &mut token) {
            Ok(()) => identity_of(token),
            Err(_) => None,
        };
        let _ = CloseHandle(process);
        identity.unwrap_or_else(unauthenticated)
    }
}

/// Who a token says it is. Closes the token.
///
/// SAFETY: `token` is an open access token handle with `TOKEN_QUERY`, owned by the caller and not used again.
unsafe fn identity_of(token: HANDLE) -> Option<ClientIdentity> {
    let identity = (|| {
        let sid = token_user_sid(token)?;
        let session_id = token_session_id(token).unwrap_or(0);
        let authenticated = sid != ANONYMOUS_SID && !sid.is_empty();
        // Read, never asked: a client that cannot be read is not elevated (fail closed).
        let elevated = authenticated && token_is_elevated(token);
        Some(ClientIdentity {
            sid,
            session_id,
            authenticated,
            elevated,
        })
    })();

    let _ = CloseHandle(token);
    identity
}

/// SAFETY: `token` is an open access token handle with `TOKEN_QUERY`.
unsafe fn token_user_sid(token: HANDLE) -> Option<String> {
    let mut needed = 0u32;
    // First call sizes the buffer; it is expected to fail with insufficient buffer.
    let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
    if needed == 0 {
        return None;
    }

    // u64 elements, so the buffer is aligned for the pointer inside `TOKEN_USER`; a byte buffer
    // need not be, and reading the struct through a misaligned reference is undefined behaviour.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    GetTokenInformation(
        token,
        TokenUser,
        Some(buffer.as_mut_ptr() as *mut c_void),
        needed,
        &mut needed,
    )
    .ok()?;

    let token_user = &*(buffer.as_ptr() as *const TOKEN_USER);
    let mut sid_string = PWSTR::null();
    ConvertSidToStringSidW(token_user.User.Sid, &mut sid_string).ok()?;

    let sid = sid_string.to_string().ok();
    if !sid_string.is_null() {
        let _ = LocalFree(HLOCAL(sid_string.0 as *mut c_void));
    }
    sid
}

/// The SID, as text, of the **owner of the object** behind an open pipe handle.
///
/// This is how a client tells the real service from an impostor: the service creates its pipe as
/// SYSTEM (or, in a development run from an elevated shell, as Administrators), so the pipe object
/// is owned by one of those. A process started by an ordinary user that created the pipe name
/// first owns its pipe itself. Reading the owner needs only the read access the pipe already
/// grants every authenticated user.
pub fn pipe_owner_sid(handle: RawHandle) -> Option<String> {
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `handle` is open for the duration of the call (the caller holds the pipe);
    // `owner` points into `descriptor`, a LocalAlloc'd buffer freed below after the SID is copied.
    unsafe {
        let status = GetSecurityInfo(
            HANDLE(handle),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        );
        if status.is_err() || owner.0.is_null() {
            if !descriptor.0.is_null() {
                let _ = LocalFree(HLOCAL(descriptor.0));
            }
            return None;
        }
        let mut text = PWSTR::null();
        let converted = ConvertSidToStringSidW(owner, &mut text).is_ok();
        let sid = if converted {
            text.to_string().ok()
        } else {
            None
        };
        if !text.is_null() {
            let _ = LocalFree(HLOCAL(text.0 as *mut c_void));
        }
        let _ = LocalFree(HLOCAL(descriptor.0));
        sid
    }
}

/// Whether the token is elevated: the process was started with the administrator's full rights, which
/// Windows grants only after the person answers the elevation prompt (T160). A standard user's token
/// and an administrator's filtered (unelevated) token both say no.
///
/// SAFETY: `token` is an open access token handle with `TOKEN_QUERY`.
unsafe fn token_is_elevated(token: HANDLE) -> bool {
    let mut elevation = TOKEN_ELEVATION::default();
    let mut needed = 0u32;
    GetTokenInformation(
        token,
        TokenElevation,
        Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
        std::mem::size_of::<TOKEN_ELEVATION>() as u32,
        &mut needed,
    )
    .is_ok()
        && elevation.TokenIsElevated != 0
}

/// SAFETY: `token` is an open access token handle with `TOKEN_QUERY`.
unsafe fn token_session_id(token: HANDLE) -> Option<u32> {
    let mut session_id = 0u32;
    let mut needed = 0u32;
    GetTokenInformation(
        token,
        TokenSessionId,
        Some(&mut session_id as *mut u32 as *mut c_void),
        std::mem::size_of::<u32>() as u32,
        &mut needed,
    )
    .ok()?;
    Some(session_id)
}

fn unauthenticated() -> ClientIdentity {
    ClientIdentity {
        sid: String::new(),
        session_id: 0,
        authenticated: false,
        elevated: false,
    }
}
