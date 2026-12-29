// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 — everything a job does to the computer. The real one is `src/win.rs` of the program; the tests use a fake
//! that records what was asked, in order.

use std::io;
use std::path::{Path, PathBuf};

/// What Windows' list of installed programs records about DNet Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub version: String,
    /// `InstallLocation`, as recorded (not yet trusted).
    pub location: String,
    /// `MainBinaryName`: the window program's file name.
    pub main_binary: String,
}

pub trait System {
    fn installed(&mut self) -> Option<Installed>;
    /// The real Program Files folders, from the system, never from an environment variable.
    fn program_files(&mut self) -> Vec<String>;
    /// The desktop shortcut the installer makes for everyone who uses this computer.
    fn desktop_shortcut(&mut self) -> Option<PathBuf>;
    fn exists(&mut self, path: &Path) -> bool;
    /// Create a file that must not exist yet.
    fn write_new(&mut self, path: &Path, bytes: &[u8]) -> io::Result<()>;
    fn read(&mut self, path: &Path) -> io::Result<Vec<u8>>;
    fn remove_file(&mut self, path: &Path) -> io::Result<()>;
    /// Remove a folder only if it is empty.
    fn remove_empty_dir(&mut self, path: &Path) -> io::Result<()>;
    /// Run a program with these raw arguments and `temp` as its temporary folder; wait; give its exit code.
    fn run(&mut self, program: &Path, args: &str, temp: &Path) -> io::Result<i32>;
    /// Write "start when I sign in" for the signed-in person, with their rights and not the administrator's.
    fn set_autostart(&mut self, enabled: bool) -> io::Result<()>;
    /// Start a program as the signed-in person, not elevated.
    fn start_as_user(&mut self, program: &Path, args: &str) -> io::Result<()>;
    fn start_service(&mut self) -> io::Result<()>;
    /// The service's state in one word, for the log and a failure's detail.
    fn service_state(&mut self) -> String;
    fn log(&mut self, line: &str);
}
