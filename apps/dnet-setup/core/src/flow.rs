// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 (ADR-0015) — the steps of installing and removing, in order. The NSIS installer and uninstaller remain the
//! engine; this only prepares for them, runs them, checks what they answered and tidies up.

use std::path::{Path, PathBuf};

use crate::command::{install_args, uninstall_args};
use crate::paths::{plain_exe_name, trusted_install_dir};
use crate::screen::{first_screen, Screen};
use crate::system::System;
use crate::wire::{FailureCode, Note, Options, Outcome, Stage};

/// The window program's name when Windows' record does not say.
const APP: &str = "dnet-tray.exe";
/// The uninstall window in the install folder (installer/hooks.nsh).
pub const UNINSTALL_WINDOW: &str = "dnet-uninstall.exe";
/// Where the installer is written inside the program's own administrator-only folder.
const INSTALLER: &str = "installer.exe";

/// The installed window program, if Windows' record points inside Program Files.
pub fn app_path(sys: &mut dyn System) -> Option<PathBuf> {
    let installed = sys.installed()?;
    let dir = trusted_install_dir(&installed.location, &sys.program_files())?;
    let name = if plain_exe_name(&installed.main_binary) {
        installed.main_binary
    } else {
        APP.to_string()
    };
    let path = dir.join(name);
    sys.exists(&path).then_some(path)
}

/// Write the payload into `staging`, read it back and compare, so what is run is what this program carries.
pub fn unpack(sys: &mut dyn System, staging: &Path, payload: &[u8]) -> Result<PathBuf, Outcome> {
    let installer = staging.join(INSTALLER);
    let _ = sys.remove_file(&installer);
    let write = |detail: String| Outcome::failed(FailureCode::Write, detail);
    sys.write_new(&installer, payload)
        .map_err(|e| write(format!("{}: {e}", installer.display())))?;
    let back = sys
        .read(&installer)
        .map_err(|e| write(format!("{}: {e}", installer.display())))?;
    if back != payload {
        let _ = sys.remove_file(&installer);
        return Err(write(
            "the installer written to disk is not the one in this program".into(),
        ));
    }
    Ok(installer)
}

/// What is being installed, and where its files go while it happens.
#[derive(Debug, Clone, Copy)]
pub struct Package<'a> {
    /// The NSIS installer.
    pub payload: &'a [u8],
    pub version: &'a str,
    /// The folder the installer is written to, which ordinary users cannot change.
    pub staging: &'a Path,
    /// The temporary folder of the programs that are run, inside it.
    pub temp: &'a Path,
}

/// Install, update or reinstall, by what is installed now.
pub fn install(
    sys: &mut dyn System,
    package: Package<'_>,
    options: Options,
    progress: &mut dyn FnMut(Stage),
) -> Outcome {
    let Package {
        payload,
        version,
        staging,
        temp,
    } = package;
    let installed = sys.installed();
    let screen = first_screen(
        true,
        installed.as_ref().map(|i| i.version.as_str()),
        version,
    );
    if screen == Screen::Newer {
        return Outcome::failed(FailureCode::Unknown, "a newer version is installed");
    }
    let over = screen != Screen::Welcome;
    // The installer runs the service program it finds in the recorded folder, so that folder must be one ordinary
    // users cannot write into.
    if let Some(record) = &installed {
        if trusted_install_dir(&record.location, &sys.program_files()).is_none() {
            return Outcome::failed(FailureCode::Location, record.location.clone());
        }
    }
    sys.log(&format!(
        "setup {version}: installed {}",
        installed.as_ref().map_or("nothing", |i| i.version.as_str())
    ));

    progress(Stage::Unpack);
    let installer = match unpack(sys, staging, payload) {
        Ok(installer) => installer,
        Err(failure) => return failure,
    };

    let mut notes = Vec::new();
    let shortcut = sys.desktop_shortcut();
    let had_shortcut = shortcut.as_deref().is_some_and(|p| sys.exists(p));
    // Before the installer: a silent install starts the tray at once, and it must find the choice.
    if !over && sys.set_autostart(options.autostart).is_err() {
        notes.push(Note::AutostartNotSaved);
    }

    progress(Stage::Install);
    let args = install_args(over);
    sys.log(&format!("running the installer {args}"));
    let exit = sys.run(&installer, args, temp);
    let _ = sys.remove_file(&installer);
    let code = match exit {
        Ok(code) => code,
        Err(error) => {
            return Outcome::failed(FailureCode::Start, error.to_string());
        }
    };
    sys.log(&format!("the installer exited with {code}"));
    if code != 0 {
        let mut state = sys.service_state();
        // An update stops the service before it replaces it: a failed one must not leave it stopped.
        if over && state != "RUNNING" {
            if let Err(error) = sys.start_service() {
                sys.log(&format!("the service could not be started again: {error}"));
            }
            state = sys.service_state();
        }
        sys.log(&format!("service: {state}"));
        return Outcome::Failed {
            code: FailureCode::Installer,
            exit: Some(code),
            detail: format!("the installer exited with code {code}; service: {state}"),
        };
    }

    progress(Stage::Finish);
    if !over && !options.desktop_shortcut && !had_shortcut {
        if let Some(path) = shortcut.filter(|p| sys.exists(p)) {
            if sys.remove_file(&path).is_err() {
                notes.push(Note::ShortcutKept);
            }
        }
    }

    let mut opened = false;
    // An update ends the running tray and starts nothing, so it is started here whether or not a window is wanted.
    if options.open_when_done || over {
        let args = if options.open_when_done {
            ""
        } else {
            "--background"
        };
        let started = match app_path(sys) {
            Some(app) => sys.start_as_user(&app, args).map_err(|e| e.to_string()),
            None => Err("the installed program was not found".into()),
        };
        match started {
            Ok(()) => opened = options.open_when_done,
            Err(error) => {
                sys.log(&format!("could not start the app: {error}"));
                if options.open_when_done {
                    notes.push(Note::NotOpened);
                }
            }
        }
    }
    sys.log("finished");
    Outcome::Done { opened, notes }
}

/// Remove DNet Engine with its own uninstaller, then the files it cannot remove itself.
pub fn remove(
    sys: &mut dyn System,
    temp: &Path,
    delete_data: bool,
    progress: &mut dyn FnMut(Stage),
) -> Outcome {
    let Some(installed) = sys.installed() else {
        return Outcome::failed(FailureCode::UninstallerMissing, "DNet Engine is not listed");
    };
    let Some(dir) = trusted_install_dir(&installed.location, &sys.program_files()) else {
        return Outcome::failed(FailureCode::Location, installed.location);
    };
    let uninstaller = dir.join("uninstall.exe");
    if !sys.exists(&uninstaller) {
        return Outcome::failed(
            FailureCode::UninstallerMissing,
            uninstaller.display().to_string(),
        );
    }
    let Some(args) = dir.to_str().and_then(|d| uninstall_args(d, delete_data)) else {
        return Outcome::failed(FailureCode::Location, installed.location);
    };

    progress(Stage::Remove);
    sys.log(&format!("running the uninstaller {args}"));
    let code = match sys.run(&uninstaller, &args, temp) {
        Ok(code) => code,
        Err(error) => return Outcome::failed(FailureCode::Start, error.to_string()),
    };
    sys.log(&format!("the uninstaller exited with {code}"));
    if code != 0 {
        let state = sys.service_state();
        sys.log(&format!("service: {state}"));
        return Outcome::Failed {
            code: FailureCode::Uninstaller,
            exit: Some(code),
            detail: format!("the uninstaller exited with code {code}; service: {state}"),
        };
    }

    progress(Stage::Finish);
    // Run in place, the uninstaller cannot remove itself. Only named files go; the folder only if it is empty.
    let _ = sys.remove_file(&uninstaller);
    let _ = sys.remove_file(&dir.join(UNINSTALL_WINDOW));
    let _ = sys.remove_empty_dir(&dir);
    sys.log("finished");
    Outcome::Done {
        opened: false,
        notes: vec![Note::ClearedAtRestart],
    }
}

#[cfg(test)]
mod tests;
