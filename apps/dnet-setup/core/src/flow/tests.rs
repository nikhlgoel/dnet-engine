// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 — the order of the steps, and what a failure at each leaves, against a computer that only records.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use super::*;
use crate::system::Installed;

const DIR: &str = r"C:\Program Files\DNet Engine";
const SHORTCUT: &str = r"C:\Users\Public\Desktop\DNet Engine.lnk";
const PAYLOAD: &[u8] = b"MZ the installer";

fn inside(name: &str) -> PathBuf {
    Path::new(DIR).join(name)
}

#[derive(Default)]
struct Fake {
    installed: Option<Installed>,
    /// What Windows' list says once the installer has run.
    after_install: Option<Installed>,
    files: BTreeMap<PathBuf, Vec<u8>>,
    /// What the installer puts on disk.
    installs: Vec<PathBuf>,
    exit: i32,
    /// Set to have the written installer read back differently.
    corrupt: bool,
    cannot_run: bool,
    cannot_start: bool,
    cannot_save: bool,
    service: &'static str,
    done: Vec<String>,
}

impl Fake {
    fn new() -> Self {
        Self {
            after_install: Some(record("0.2.3", DIR)),
            installs: vec![
                inside("dnet-tray.exe"),
                inside("uninstall.exe"),
                SHORTCUT.into(),
            ],
            service: "RUNNING",
            ..Self::default()
        }
    }

    fn with_installed(version: &str) -> Self {
        let mut fake = Self::new();
        fake.installed = Some(record(version, DIR));
        for name in ["dnet-tray.exe", "uninstall.exe", "dnet-uninstall.exe"] {
            fake.files.insert(inside(name), Vec::new());
        }
        fake
    }

    fn did(&self, start: &str) -> Vec<&str> {
        self.done
            .iter()
            .filter(|d| d.starts_with(start))
            .map(String::as_str)
            .collect()
    }
}

fn record(version: &str, location: &str) -> Installed {
    Installed {
        version: version.into(),
        location: format!("\"{location}\""),
        main_binary: "dnet-tray.exe".into(),
    }
}

impl System for Fake {
    fn installed(&mut self) -> Option<Installed> {
        self.installed.clone()
    }
    fn program_files(&mut self) -> Vec<String> {
        vec![r"C:\Program Files".into()]
    }
    fn desktop_shortcut(&mut self) -> Option<PathBuf> {
        Some(SHORTCUT.into())
    }
    fn exists(&mut self, path: &Path) -> bool {
        self.files.contains_key(path)
    }
    fn write_new(&mut self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        assert!(!self.files.contains_key(path), "it must be a new file");
        self.files.insert(path.into(), bytes.to_vec());
        self.done.push("write".into());
        Ok(())
    }
    fn read(&mut self, path: &Path) -> io::Result<Vec<u8>> {
        let mut bytes = self
            .files
            .get(path)
            .cloned()
            .ok_or(io::ErrorKind::NotFound)?;
        if self.corrupt {
            bytes.push(0);
        }
        Ok(bytes)
    }
    fn remove_file(&mut self, path: &Path) -> io::Result<()> {
        if self.files.remove(path).is_some() {
            self.done.push(format!("delete {}", path.display()));
        }
        Ok(())
    }
    fn remove_empty_dir(&mut self, path: &Path) -> io::Result<()> {
        if self.files.keys().any(|f| f.starts_with(path)) {
            return Err(io::ErrorKind::DirectoryNotEmpty.into());
        }
        self.done.push(format!("rmdir {}", path.display()));
        Ok(())
    }
    fn run(&mut self, program: &Path, args: &str, _temp: &Path) -> io::Result<i32> {
        self.done.push(format!("run {} {args}", program.display()));
        if self.cannot_run {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if args.starts_with("/S") && program.ends_with("installer.exe") && self.exit == 0 {
            self.installed = self.after_install.clone();
            for file in self.installs.clone() {
                // An update leaves the shortcuts as they were.
                if !(args.contains("/UPDATE") && file == Path::new(SHORTCUT)) {
                    self.files.insert(file, Vec::new());
                }
            }
        }
        Ok(self.exit)
    }
    fn set_autostart(&mut self, enabled: bool) -> io::Result<()> {
        self.done.push(format!("autostart {enabled}"));
        if self.cannot_save {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    fn start_as_user(&mut self, program: &Path, args: &str) -> io::Result<()> {
        self.done
            .push(format!("start {} {args}", program.display()));
        if self.cannot_start {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(())
    }
    fn start_service(&mut self) -> io::Result<()> {
        self.done.push("start service".into());
        self.service = "RUNNING";
        Ok(())
    }
    fn service_state(&mut self) -> String {
        self.service.into()
    }
    fn log(&mut self, _line: &str) {}
}

const ALL: Options = Options {
    autostart: true,
    desktop_shortcut: true,
    open_when_done: true,
};

fn run_install(fake: &mut Fake, options: Options) -> (Outcome, Vec<Stage>) {
    let mut stages = Vec::new();
    let package = Package {
        payload: PAYLOAD,
        version: "0.2.3",
        staging: Path::new("staging"),
        temp: Path::new("temp"),
    };
    let outcome = install(fake, package, options, &mut |s| stages.push(s));
    (outcome, stages)
}

fn run_remove(fake: &mut Fake, delete_data: bool) -> Outcome {
    remove(fake, Path::new("temp"), delete_data, &mut |_| {})
}

fn code(outcome: &Outcome) -> Option<FailureCode> {
    match outcome {
        Outcome::Failed { code, .. } => Some(*code),
        Outcome::Done { .. } => None,
    }
}

fn step(fake: &Fake, start: &str) -> usize {
    fake.done
        .iter()
        .position(|d| d.starts_with(start))
        .unwrap_or_else(|| panic!("no step {start}: {:?}", fake.done))
}

#[test]
fn a_fresh_install_saves_the_choice_installs_and_opens_the_app() {
    let mut fake = Fake::new();
    let (outcome, stages) = run_install(&mut fake, ALL);
    assert_eq!(
        outcome,
        Outcome::Done {
            opened: true,
            notes: vec![]
        }
    );
    assert_eq!(stages, [Stage::Unpack, Stage::Install, Stage::Finish]);
    assert!(step(&fake, "autostart true") < step(&fake, "run "));
    assert!(fake.did("run ")[0].ends_with("installer.exe /S"));
    assert_eq!(fake.did("start ").len(), 1);
    assert!(fake.did("start ")[0].ends_with("dnet-tray.exe "));
    assert!(fake.files.contains_key(Path::new(SHORTCUT)));
    assert!(
        !fake
            .files
            .contains_key(&Path::new("staging").join("installer.exe")),
        "the installer is cleaned up"
    );
}

#[test]
fn choices_left_off_are_honoured() {
    let mut fake = Fake::new();
    let options = Options {
        autostart: false,
        desktop_shortcut: false,
        open_when_done: false,
    };
    let (outcome, _) = run_install(&mut fake, options);
    assert_eq!(
        outcome,
        Outcome::Done {
            opened: false,
            notes: vec![]
        }
    );
    assert!(fake.did("autostart false").len() == 1);
    assert!(!fake.files.contains_key(Path::new(SHORTCUT)));
    assert!(fake.did("start ").is_empty());
}

#[test]
fn a_shortcut_that_was_there_before_is_not_taken_away() {
    let mut fake = Fake::new();
    fake.files.insert(SHORTCUT.into(), Vec::new());
    let options = Options {
        desktop_shortcut: false,
        ..ALL
    };
    run_install(&mut fake, options);
    assert!(fake.files.contains_key(Path::new(SHORTCUT)));
}

#[test]
fn an_update_keeps_the_persons_choices_and_puts_the_tray_back() {
    let mut fake = Fake::with_installed("0.2.2");
    let options = Options {
        autostart: false,
        desktop_shortcut: false,
        open_when_done: false,
    };
    let (outcome, _) = run_install(&mut fake, options);
    assert_eq!(
        outcome,
        Outcome::Done {
            opened: false,
            notes: vec![]
        }
    );
    assert!(fake.did("run ")[0].ends_with("/S /UPDATE"));
    assert!(fake.did("autostart").is_empty());
    assert!(fake.did("start ")[0].ends_with("dnet-tray.exe --background"));
}

#[test]
fn a_newer_version_is_never_installed_over() {
    let mut fake = Fake::with_installed("0.3.0");
    let (outcome, stages) = run_install(&mut fake, ALL);
    assert_eq!(code(&outcome), Some(FailureCode::Unknown));
    assert!(stages.is_empty() && fake.done.is_empty());
}

#[test]
fn an_installer_that_does_not_read_back_as_written_is_not_run() {
    let mut fake = Fake::new();
    fake.corrupt = true;
    let (outcome, _) = run_install(&mut fake, ALL);
    assert_eq!(code(&outcome), Some(FailureCode::Write));
    assert!(fake.did("run ").is_empty() && fake.did("autostart").is_empty());
}

#[test]
fn an_installer_that_cannot_start_is_said_so() {
    let mut fake = Fake::new();
    fake.cannot_run = true;
    let (outcome, _) = run_install(&mut fake, ALL);
    assert_eq!(code(&outcome), Some(FailureCode::Start));
    assert!(fake.did("start ").is_empty());
}

#[test]
fn a_failed_install_reports_the_code_and_opens_nothing() {
    let mut fake = Fake::new();
    fake.exit = 2;
    fake.service = "NOT_INSTALLED";
    let (outcome, stages) = run_install(&mut fake, ALL);
    let Outcome::Failed { code, exit, detail } = outcome else {
        panic!("not a failure");
    };
    assert_eq!((code, exit), (FailureCode::Installer, Some(2)));
    assert!(detail.contains("code 2") && detail.contains("NOT_INSTALLED"));
    assert_eq!(stages, [Stage::Unpack, Stage::Install]);
    assert!(
        fake.did("start").is_empty(),
        "nothing to start: {:?}",
        fake.done
    );
}

#[test]
fn a_failed_update_starts_the_service_again() {
    let mut fake = Fake::with_installed("0.2.2");
    fake.exit = 2;
    fake.service = "STOPPED";
    let (outcome, _) = run_install(&mut fake, ALL);
    assert_eq!(code(&outcome), Some(FailureCode::Installer));
    assert_eq!(fake.did("start service").len(), 1);
}

#[test]
fn what_could_not_be_done_is_said_without_calling_the_install_a_failure() {
    let mut fake = Fake::new();
    fake.cannot_start = true;
    fake.cannot_save = true;
    let (outcome, _) = run_install(&mut fake, ALL);
    assert_eq!(
        outcome,
        Outcome::Done {
            opened: false,
            notes: vec![Note::AutostartNotSaved, Note::NotOpened]
        }
    );
}

#[test]
fn a_record_pointing_outside_program_files_starts_nothing() {
    let mut fake = Fake::new();
    fake.after_install = Some(record("0.2.3", r"C:\Users\a\Downloads"));
    let (outcome, _) = run_install(&mut fake, ALL);
    assert_eq!(
        outcome,
        Outcome::Done {
            opened: false,
            notes: vec![Note::NotOpened]
        }
    );
    assert!(fake.did("start ").is_empty());
}

#[test]
fn removing_runs_the_uninstaller_in_place_and_then_removes_what_it_left() {
    let mut fake = Fake::with_installed("0.2.3");
    let outcome = run_remove(&mut fake, false);
    assert_eq!(
        outcome,
        Outcome::Done {
            opened: false,
            notes: vec![Note::ClearedAtRestart]
        }
    );
    assert!(fake.did("run ")[0].ends_with(&format!("uninstall.exe /S _?={DIR}")));
    assert!(!fake.files.contains_key(&inside("uninstall.exe")));
    assert!(!fake.files.contains_key(&inside("dnet-uninstall.exe")));
    // The fake uninstaller removes nothing, so the folder is not empty and stays.
    assert!(fake.did("rmdir").is_empty());
}

#[test]
fn saved_servers_are_deleted_only_when_asked() {
    let mut fake = Fake::with_installed("0.2.3");
    run_remove(&mut fake, true);
    assert!(fake.did("run ")[0].contains("/S /DELETEAPPDATA _?="));
}

#[test]
fn a_failed_removal_leaves_the_uninstaller_for_another_try() {
    let mut fake = Fake::with_installed("0.2.3");
    fake.exit = 2;
    let outcome = run_remove(&mut fake, false);
    assert_eq!(code(&outcome), Some(FailureCode::Uninstaller));
    assert!(fake.files.contains_key(&inside("uninstall.exe")));
    assert!(fake.did("delete").is_empty());
}

#[test]
fn nothing_is_run_from_a_folder_outside_program_files() {
    // Installing over such a record would make the installer run the service program found there.
    let mut over = Fake::with_installed("0.2.2");
    over.installed = Some(record("0.2.2", r"C:\Users\a\DNet"));
    let (outcome, _) = run_install(&mut over, ALL);
    assert_eq!(code(&outcome), Some(FailureCode::Location));
    assert!(over.did("run ").is_empty() && over.did("write").is_empty());

    let mut fake = Fake::with_installed("0.2.3");
    fake.installed = Some(record("0.2.3", r"C:\Users\a\DNet"));
    fake.files.insert(
        Path::new(r"C:\Users\a\DNet").join("uninstall.exe"),
        Vec::new(),
    );
    assert_eq!(
        code(&run_remove(&mut fake, true)),
        Some(FailureCode::Location)
    );
    assert!(fake.did("run ").is_empty() && fake.did("delete").is_empty());
}

#[test]
fn a_missing_uninstaller_is_said() {
    let mut fake = Fake::with_installed("0.2.3");
    fake.files.remove(&inside("uninstall.exe"));
    assert_eq!(
        code(&run_remove(&mut fake, false)),
        Some(FailureCode::UninstallerMissing)
    );
}
