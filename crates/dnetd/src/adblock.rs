// SPDX-License-Identifier: GPL-3.0-or-later
//! T252 — keeping the list of blocked names that the transport program reads.
//!
//! The generated configuration always names one compiled file in a folder only the service writes, and the program
//! reads that file again whenever it is replaced. So the switch in the settings and a newly downloaded list both take
//! effect by replacing the file: no reconnection. "Off" is a list holding one reserved name that cannot exist.
//!
//! Lists are downloaded over HTTPS from their publisher, with the same transport the program's own update uses (no
//! redirect followed, no identifier sent). One that does not look like a list is thrown away and the one already held
//! stays ([`dnet_core::adblock::parse_list`]).
//!
//! The switch itself is a file here too (present means off), so it does not change the format of the saved
//! configuration, which an older version of the program refuses when it holds a setting it does not know.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnet_config::primary::blocklist_source;
use dnet_core::adblock::{merge, parse_list, MAX_LIST_BYTES};

use crate::update::fetch::{Capped, Reply, Transport};

pub use dnet_core::adblock::SOURCES;
/// How old a held list may get before it is fetched again. The three come to about 11 MB, which is felt on a phone's
/// connection, and their publisher adds a fraction of a percent a day.
pub const REFRESH_AFTER: Duration = Duration::from_secs(3 * 24 * 60 * 60);
/// What the file holds when nothing is to be blocked. `.invalid` is reserved and never resolves (RFC 2606).
const OFF_NAME: &str = "blocking-is-off.invalid";
const COMPILED: &str = "blocked.srs";
const MARKER: &str = "blocked.txt";
const SWITCHED_OFF: &str = "off";
/// How long a failed download waits before the next try; each failure in a row doubles it.
const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);
const RETRY_LIMIT: Duration = Duration::from_secs(24 * 60 * 60);

/// The wait after this many failures in a row.
fn retry_after(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    RETRY_AFTER.saturating_mul(1 << doublings).min(RETRY_LIMIT)
}

/// Turns the source text of a list into the compiled file. The real one runs the transport program.
pub trait Compile: Send + Sync {
    fn compile(&self, source: &Path, compiled: &Path) -> io::Result<()>;
}

/// How long compiling a list may take before it is given up.
const COMPILE_TIMEOUT: Duration = Duration::from_secs(120);

/// The transport program's own compiler. It reads and writes only the two files named.
pub struct CoreCompiler {
    /// The program, beside the service.
    pub core: PathBuf,
    /// Refuse to run it from a place ordinary users can write to (it runs as SYSTEM).
    pub check_install: bool,
}

impl Compile for CoreCompiler {
    fn compile(&self, source: &Path, compiled: &Path) -> io::Result<()> {
        #[cfg(windows)]
        if self.check_install
            && dnet_config::install_trust::verify_programs(std::slice::from_ref(&self.core))
                .is_err()
        {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let mut command = std::process::Command::new(&self.core);
        command
            .args(["rule-set", "compile", "--output"])
            .arg(compiled)
            .arg(source)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW: no console window for a helper started by the service.
            command.creation_flags(0x0800_0000);
        }
        let mut child = command.spawn()?;
        let started = std::time::Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("the list was refused"))
                };
            }
            if started.elapsed() > COMPILE_TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The lists held on this computer, and the compiled file made from them.
pub struct Blocklists {
    dir: PathBuf,
    compiler: Box<dyn Compile>,
    /// One writer at a time: a connection and a download must not replace the file together.
    writing: Mutex<()>,
    /// Told when the switch is turned on, so a missing list is fetched at once.
    wake: tokio::sync::Notify,
    /// Whether the file has been built since the service started. Until then it is built even if it looks current: a
    /// file damaged by a power cut would stop every connection.
    built: AtomicBool,
}

/// What the window shows about the lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ListStatus {
    /// Whether the person has blocking switched on (it is, unless they turned it off).
    pub on: bool,
    /// How many names the compiled file blocks. Zero when off or before the first download.
    pub names: usize,
    /// When the newest held list was downloaded, in seconds since 1970.
    pub updated_unix: Option<u64>,
}

impl Blocklists {
    /// `dir` must be a folder ordinary users cannot write to.
    pub fn new(dir: PathBuf, compiler: Box<dyn Compile>) -> Self {
        Self {
            dir,
            compiler,
            writing: Mutex::new(()),
            wake: tokio::sync::Notify::new(),
            built: AtomicBool::new(false),
        }
    }

    pub fn is_on(&self) -> bool {
        !self.dir.join(SWITCHED_OFF).exists()
    }

    /// Remember the person's choice. The compiled file is brought in line by the next [`Self::apply`].
    pub fn switch(&self, on: bool) -> io::Result<()> {
        let flag = self.dir.join(SWITCHED_OFF);
        if on {
            match std::fs::remove_file(flag) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => self.wake.notify_one(),
            }
        } else {
            std::fs::write(flag, b"")?;
        }
        Ok(())
    }

    /// Keeps the lists fresh and the file in line with the switch, for as long as the service runs.
    pub async fn keep_fresh<T: Transport>(self: std::sync::Arc<Self>, transport: T) {
        let mut failures = 0;
        loop {
            if self.is_on() && self.due(SystemTime::now()) {
                match self.refresh(&transport).await {
                    Ok(renewed) => tracing::info!(renewed, "the blocked-names lists were updated"),
                    Err(why) => {
                        tracing::warn!(%why, "the blocked-names lists could not be updated")
                    }
                }
                failures = if self.due(SystemTime::now()) {
                    failures + 1
                } else {
                    0
                };
            }
            // Looks again in an hour, or less often while downloads keep failing.
            let wait = retry_after(failures);
            let held = std::sync::Arc::clone(&self);
            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || held.apply()).await {
                tracing::warn!(kind = ?e.kind(), "the blocked-names list could not be prepared");
            }
            // Woken early when the switch is turned on.
            let _ = tokio::time::timeout(wait, self.wake.notified()).await;
        }
    }

    /// The file the configuration names.
    pub fn compiled(&self) -> PathBuf {
        self.dir.join(COMPILED)
    }

    fn held(&self, index: usize) -> PathBuf {
        self.dir.join(format!("list-{index}.txt"))
    }

    fn modified(path: &Path) -> Option<SystemTime> {
        std::fs::metadata(path).and_then(|m| m.modified()).ok()
    }

    fn newest_list(&self) -> Option<SystemTime> {
        (0..SOURCES.len())
            .filter_map(|i| Self::modified(&self.held(i)))
            .max()
    }

    /// The marker says which way the compiled file was made (`on` or `off`) and how many names it holds.
    fn marker(&self) -> Option<(bool, usize)> {
        let text = std::fs::read_to_string(self.dir.join(MARKER)).ok()?;
        let (mode, count) = text.trim().split_once(' ')?;
        Some((mode == "on", count.parse().ok()?))
    }

    pub fn status(&self) -> ListStatus {
        ListStatus {
            on: self.is_on(),
            names: match self.marker() {
                Some((true, names)) => names,
                _ => 0,
            },
            updated_unix: self
                .newest_list()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs()),
        }
    }

    /// Whether any list is missing or old.
    pub fn due(&self, now: SystemTime) -> bool {
        (0..SOURCES.len()).any(|i| self.list_due(i, now))
    }

    fn list_due(&self, index: usize, now: SystemTime) -> bool {
        match Self::modified(&self.held(index)) {
            Some(at) => now.duration_since(at).is_ok_and(|age| age >= REFRESH_AFTER),
            None => true,
        }
    }

    /// Make the compiled file say what the switch says. Does nothing when it already does.
    pub fn apply(&self) -> io::Result<()> {
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let on = self.is_on();
        let compiled = self.compiled();
        let made = Self::modified(&compiled);
        let current = self.built.load(Ordering::Relaxed)
            && self.marker().is_some_and(|(was_on, _)| was_on == on)
            && made.is_some()
            && (!on || self.newest_list() <= made);
        if current {
            return Ok(());
        }
        let names = if on {
            let lists = (0..SOURCES.len())
                .filter_map(|i| std::fs::read_to_string(self.held(i)).ok())
                .filter_map(|text| parse_list(&text).ok())
                .collect();
            merge(lists, &[])
        } else {
            Vec::new()
        };
        let count = names.len();
        let names = if names.is_empty() {
            vec![OFF_NAME.to_owned()]
        } else {
            names
        };

        let source = self.dir.join("blocked.json");
        let fresh = self.dir.join("blocked.srs.new");
        std::fs::write(&source, blocklist_source(&names))?;
        let outcome = self
            .compiler
            .compile(&source, &fresh)
            .and_then(|()| replace(&fresh, &compiled));
        let _ = std::fs::remove_file(&source);
        outcome?;
        self.built.store(true, Ordering::Relaxed);
        std::fs::write(
            self.dir.join(MARKER),
            format!("{} {count}", if on { "on" } else { "off" }),
        )
    }

    /// Download the lists that are missing or old and rebuild the file. A list that cannot be fetched or is not a list leaves the one held.
    /// Returns how many were renewed, or why the last failure happened when none was.
    pub async fn refresh<T: Transport>(&self, transport: &T) -> Result<usize, String> {
        let mut renewed = 0;
        let mut why = String::new();
        let now = SystemTime::now();
        for (index, url) in SOURCES.iter().enumerate() {
            if !self.list_due(index, now) {
                continue;
            }
            match fetch_list(transport, url).await {
                Ok(text) => match std::fs::write(self.held(index), text) {
                    Ok(()) => renewed += 1,
                    Err(e) => why = format!("the list could not be saved ({})", e.kind()),
                },
                Err(problem) => why = problem,
            }
        }
        if renewed == 0 {
            return Err(why);
        }
        self.apply()
            .map_err(|e| format!("the list could not be prepared ({})", e.kind()))?;
        Ok(renewed)
    }
}

/// One list, checked: the text returned is known to parse.
async fn fetch_list<T: Transport>(transport: &T, url: &str) -> Result<String, String> {
    let mut sink = Capped::new(Vec::new(), MAX_LIST_BYTES as u64, Box::new(|_| {}));
    match transport.get(url, &mut sink).await {
        Ok(Reply::Done) => {}
        Ok(Reply::Redirect(_)) => return Err("the list's address has moved".to_owned()),
        Ok(Reply::Status(code)) => return Err(format!("the server answered {code}")),
        Err(failure) => return Err(failure.to_string()),
    }
    let (bytes, _, _) = sink.finish();
    let text = String::from_utf8(bytes).map_err(|_| "the list is not text".to_owned())?;
    parse_list(&text).map_err(|e| e.to_string())?;
    Ok(text)
}

/// Rename over the old file. The program opens it only for the moment it reads it, so a clash is retried.
fn replace(from: &Path, to: &Path) -> io::Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(_) if tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests;
