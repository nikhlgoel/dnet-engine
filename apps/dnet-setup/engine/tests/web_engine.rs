// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 (ADR-0015) — the setup window needs a web view environment before any window exists, so nothing else has
//! started COM by then. Without it every computer got the plain installer window instead, silently.

#![cfg(windows)]

use std::path::PathBuf;

use dnet_setup_engine::{environment, let_own_account_write};

/// Any installed machine-wide web view engine: Windows 10 and 11 carry one.
fn installed_engine() -> PathBuf {
    let root = PathBuf::from(std::env::var_os("ProgramFiles(x86)").expect("Program Files (x86)"))
        .join(r"Microsoft\EdgeWebView\Application");
    std::fs::read_dir(&root)
        .unwrap_or_else(|e| panic!("no web view engine at {}: {e}", root.display()))
        .filter_map(|entry| Some(entry.ok()?.path()))
        .find(|path| path.join("msedgewebview2.exe").is_file())
        .expect("no version of the web view engine is installed")
}

#[test]
fn an_environment_is_made_on_a_thread_that_has_started_nothing() {
    let data = std::env::temp_dir().join(format!("dnet-setup-web-{}", std::process::id()));
    let engine = installed_engine();
    let wanted = data.clone();
    let made = std::thread::spawn(move || environment(&engine, &wanted).map(|_| ()))
        .join()
        .expect("the thread ran");
    let _ = std::fs::remove_dir_all(&data);
    assert_eq!(
        made,
        Ok(()),
        "no environment: the window would not be shown"
    );
}

/// Runs `icacls` on `folder` and answers with what it printed.
fn icacls(folder: &std::path::Path, arguments: &[&str]) -> String {
    let system =
        PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join("System32");
    let done = std::process::Command::new(system.join("icacls.exe"))
        .arg(folder)
        .args(arguments)
        .output()
        .expect("icacls ran");
    let printed = String::from_utf8_lossy(&done.stdout).into_owned();
    assert!(done.status.success(), "{printed}");
    printed
}

/// Stands for setup's folder under Program Files, which this account may read but not write without administrator
/// rights: only the system account is let in.
#[test]
fn the_folder_for_the_engine_is_made_writable_for_this_account() {
    let folder = std::env::temp_dir().join(format!("dnet-setup-acl-{}", std::process::id()));
    std::fs::create_dir(&folder).unwrap();
    icacls(
        &folder,
        &["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F"],
    );
    // A build machine's account can leave entries of its own on a new folder, which breaking inheritance keeps.
    let me = std::env::var("USERNAME").expect("USERNAME");
    icacls(
        &folder,
        &[
            "/remove:g",
            "*S-1-5-32-544",
            "*S-1-5-32-545",
            "*S-1-5-11",
            "*S-1-1-0",
            "*S-1-3-4",
            &me,
        ],
    );
    let shut = std::fs::write(folder.join("before"), b"x").is_err();
    let entries = icacls(&folder, &[]);

    let granted = let_own_account_write(&folder);
    let below = folder.join("EBWebView");
    let written =
        std::fs::create_dir(&below).and_then(|()| std::fs::write(below.join("file"), b"x"));

    let _ = icacls(&folder, &["/reset", "/t"]);
    let _ = std::fs::remove_dir_all(&folder);
    assert!(
        shut,
        "the folder was writable to begin with, so this shows nothing: {entries}"
    );
    assert_eq!(granted, Ok(()));
    assert!(
        written.is_ok(),
        "the engine could not write here: {written:?}"
    );
}
