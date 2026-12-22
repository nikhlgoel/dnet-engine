// SPDX-License-Identifier: GPL-3.0-or-later
//! T240 — the window and tray ended from outside (Task Manager "End task", a crash): the connection ends with them.
//!
//! The service is separate from the window and goes on by itself, which is right when the window is closed. It is wrong for
//! the person who ends the program from Task Manager: the tray icon disappears, everything looks closed, and the next start
//! shows the old connection still on (found by the owner, 2026-12-21). What they asked for is the same as "Quit completely": the
//! connection off, the guard out, the service stopped, their ordinary network back.
//!
//! How it knows. The tray program tells the service its process id (`WatchApp`, the console user only, like every change). The
//! service checks that the id is this installation's own `dnet-tray.exe` and keeps a handle to it. When the process ends, its
//! **exit code** says how: 0 is a program that closed itself (a deliberate exit, an update); anything else is a program that was
//! ended from outside or crashed. Only the second case quits, and only after a short grace in which a new window may appear
//! (ended and opened again at once), and never when:
//!
//! - the person's kill switch is on (its job is to hold the line when the program is not there, and quitting would let go),
//! - a quit is already under way,
//! - nobody is signed in at the console any more (a log-off or a shutdown ends the window too; the connection is meant to survive
//!   that, and it is not "the person ended the program").
//!
//! This file is the part that needs no operating system: what to do, and when. [`SystemProcesses`] (Windows) is the part that
//! looks at processes.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

/// How long after the last window ended, abnormally, before the quit: long enough for "end task, open again" to be one move.
pub const GRACE: Duration = Duration::from_secs(8);
/// How often the watched processes are looked at.
pub const EVERY: Duration = Duration::from_secs(2);
/// The most windows that are watched at once (the program and a few that were ended and opened again).
pub const MOST_WATCHED: usize = 8;

/// How a watched process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Exit code 0: the program closed itself.
    Clean,
    /// Any other code: ended from outside, or crashed.
    Abnormal,
}

/// What looks at processes. A fake in the tests.
pub trait Processes: Send + Sync {
    /// Whether `pid` is this installation's own tray program; if so it is kept track of from now on.
    fn adopt(&self, pid: u32) -> bool;
    /// `None` while `pid` is running; how it ended once it has (and it is forgotten).
    fn poll(&self, pid: u32) -> Option<Exit>;
}

/// What the loop should do after a look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Nothing,
    /// The program was ended from outside and no new one came: quit completely (if the conditions in the module header hold).
    Quit,
}

/// The windows being watched, and whether a quit is due.
#[derive(Debug, Default)]
pub struct AppWatch {
    watched: BTreeSet<u32>,
    quit_at: Option<Instant>,
}

impl AppWatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A window announced itself. A quit that was waiting is called off: a program came back.
    pub fn register(&mut self, pid: u32) {
        self.watched.insert(pid);
        self.quit_at = None;
    }

    /// The process ids to look at.
    #[must_use]
    pub fn pids(&self) -> Vec<u32> {
        self.watched.iter().copied().collect()
    }

    /// One process ended; say how. Returns nothing: the next [`AppWatch::due`] says whether a quit is due.
    pub fn ended(&mut self, pid: u32, how: Exit, now: Instant) {
        self.watched.remove(&pid);
        if how == Exit::Abnormal && self.watched.is_empty() {
            self.quit_at = Some(now + GRACE);
        }
    }

    /// Whether a quit is due now. It is once only: asking again says nothing.
    pub fn due(&mut self, now: Instant) -> Action {
        match self.quit_at {
            Some(at) if now >= at && self.watched.is_empty() => {
                self.quit_at = None;
                Action::Quit
            }
            _ => Action::Nothing,
        }
    }
}

/// Look at every watched process once, and say whether a quit is due.
pub fn look(watch: &mut AppWatch, processes: &dyn Processes, now: Instant) -> Action {
    for pid in watch.pids() {
        if let Some(how) = processes.poll(pid) {
            watch.ended(pid, how, now);
        }
    }
    watch.due(now)
}

/// Whether a due quit goes ahead. Pure, so each reason to hold back is a test.
#[must_use]
pub fn goes_ahead(
    kill_switch_on: bool,
    already_quitting: bool,
    somebody_at_the_console: bool,
) -> bool {
    !kill_switch_on && !already_quitting && somebody_at_the_console
}

#[cfg(windows)]
pub use system::SystemProcesses;

#[cfg(windows)]
mod system {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    use super::{Exit, Processes};

    /// A handle that is closed when it is dropped.
    struct Owned(HANDLE);
    // SAFETY: a process handle may be used from any thread.
    unsafe impl Send for Owned {}
    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by this program and is closed once.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    /// Looks at real processes. `tray` is the program that counts: `dnet-tray.exe` beside the service's own program.
    pub struct SystemProcesses {
        tray: PathBuf,
        open: Mutex<HashMap<u32, Owned>>,
    }

    impl SystemProcesses {
        /// The installation's tray program is the one beside this service's program.
        #[must_use]
        pub fn beside_the_service() -> Option<Self> {
            let folder = std::env::current_exe().ok()?.parent()?.to_path_buf();
            Some(Self {
                tray: folder.join("dnet-tray.exe"),
                open: Mutex::new(HashMap::new()),
            })
        }
    }

    fn same_file(a: &Path, b: &Path) -> bool {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    }

    impl Processes for SystemProcesses {
        fn adopt(&self, pid: u32) -> bool {
            let mut open = self
                .open
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if open.contains_key(&pid) {
                return true;
            }
            // SAFETY: OpenProcess with a plain id returns a handle we own, or an error. Only what is needed is asked for:
            // the program's path and the wait for its end.
            let Ok(handle) = (unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                    false,
                    pid,
                )
            }) else {
                return false;
            };
            let owned = Owned(handle);
            let mut buffer = vec![0u16; 1024];
            let mut length = buffer.len() as u32;
            // SAFETY: `buffer` is `length` wide characters long, and the handle is open.
            let named = unsafe {
                QueryFullProcessImageNameW(
                    owned.0,
                    PROCESS_NAME_WIN32,
                    PWSTR(buffer.as_mut_ptr()),
                    &mut length,
                )
            };
            if named.is_err() {
                return false;
            }
            let path = PathBuf::from(String::from_utf16_lossy(&buffer[..length as usize]));
            if !same_file(&path, &self.tray) {
                return false;
            }
            open.insert(pid, owned);
            true
        }

        fn poll(&self, pid: u32) -> Option<Exit> {
            let mut open = self
                .open
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(handle) = open.get(&pid) else {
                // Not one that was adopted (or already reported): treat as gone, and say nothing worse than "closed".
                return Some(Exit::Clean);
            };
            // SAFETY: the handle is open and owned by `open`.
            if unsafe { WaitForSingleObject(handle.0, 0) } != WAIT_OBJECT_0 {
                return None;
            }
            let mut code = 0u32;
            // SAFETY: the handle is open; `code` is written once.
            let read = unsafe { GetExitCodeProcess(handle.0, &mut code) };
            open.remove(&pid);
            Some(if read.is_ok() && code == 0 {
                Exit::Clean
            } else {
                Exit::Abnormal
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct Fake {
        ended: Mutex<HashMap<u32, Exit>>,
    }

    impl Processes for Fake {
        fn adopt(&self, _pid: u32) -> bool {
            true
        }
        fn poll(&self, pid: u32) -> Option<Exit> {
            self.ended.lock().unwrap().remove(&pid)
        }
    }

    fn secs(base: Instant, s: u64) -> Instant {
        base + Duration::from_secs(s)
    }

    #[test]
    fn a_program_that_is_still_running_changes_nothing() {
        let (mut watch, fake, t) = (AppWatch::new(), Fake::default(), Instant::now());
        watch.register(10);
        for s in 0..60 {
            assert_eq!(look(&mut watch, &fake, secs(t, s)), Action::Nothing);
        }
    }

    #[test]
    fn a_program_that_closed_itself_never_quits() {
        let (mut watch, fake, t) = (AppWatch::new(), Fake::default(), Instant::now());
        watch.register(10);
        fake.ended.lock().unwrap().insert(10, Exit::Clean);
        for s in 0..60 {
            assert_eq!(look(&mut watch, &fake, secs(t, s)), Action::Nothing);
        }
    }

    #[test]
    fn a_program_ended_from_outside_quits_once_after_the_grace() {
        let (mut watch, fake, t) = (AppWatch::new(), Fake::default(), Instant::now());
        watch.register(10);
        fake.ended.lock().unwrap().insert(10, Exit::Abnormal);
        assert_eq!(look(&mut watch, &fake, t), Action::Nothing, "not at once");
        assert_eq!(look(&mut watch, &fake, secs(t, 7)), Action::Nothing);
        assert_eq!(look(&mut watch, &fake, secs(t, 8)), Action::Quit);
        assert_eq!(
            look(&mut watch, &fake, secs(t, 9)),
            Action::Nothing,
            "once only"
        );
    }

    #[test]
    fn ending_and_opening_again_at_once_is_not_a_quit() {
        let (mut watch, fake, t) = (AppWatch::new(), Fake::default(), Instant::now());
        watch.register(10);
        fake.ended.lock().unwrap().insert(10, Exit::Abnormal);
        assert_eq!(look(&mut watch, &fake, t), Action::Nothing);
        // The new window announces itself inside the grace.
        watch.register(11);
        for s in 1..40 {
            assert_eq!(look(&mut watch, &fake, secs(t, s)), Action::Nothing);
        }
    }

    #[test]
    fn while_another_window_is_running_one_ended_from_outside_does_not_quit() {
        let (mut watch, fake, t) = (AppWatch::new(), Fake::default(), Instant::now());
        watch.register(10);
        watch.register(11);
        fake.ended.lock().unwrap().insert(10, Exit::Abnormal);
        for s in 0..30 {
            assert_eq!(look(&mut watch, &fake, secs(t, s)), Action::Nothing);
        }
    }

    #[test]
    fn each_reason_to_hold_back_holds_back() {
        assert!(goes_ahead(false, false, true));
        assert!(
            !goes_ahead(true, false, true),
            "the kill switch holds the line"
        );
        assert!(
            !goes_ahead(false, true, true),
            "a quit is already under way"
        );
        assert!(
            !goes_ahead(false, false, false),
            "nobody is at the console: a log-off, not an end task"
        );
    }
}
