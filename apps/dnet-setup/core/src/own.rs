// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 (ADR-0015) — two things setup does to its own files: allow one window at a time, and step out of the way of
//! the uninstaller and back again. Both take the path, so they are tested in a folder of the test's own.

use std::path::{Path, PathBuf};

/// Hold `path` for this run alone, or `None` when another run holds it. The file goes when it is dropped or the
/// process ends. It lives where only administrators can create files: a name anybody can claim (a named mutex) would
/// let any program keep setup, and Windows' Uninstall button, from opening.
#[cfg(windows)]
pub fn lock(path: &Path) -> Option<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path)
        .ok()
}

/// Remove the folders earlier runs left in `folder`: a run that was cut off (power lost, process ended) cleans up
/// nothing. `current` is this run's own. Only names setup gives its folders (`<process>-<time>`) are touched, and what
/// is still in use stays for another time. Call it while holding the lock, so no other window is running.
pub fn sweep_leftovers(folder: &Path, current: &Path) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    let number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    for entry in entries.flatten() {
        let ours = entry
            .file_name()
            .to_str()
            .and_then(|name| name.split_once('-'))
            .is_some_and(|(process, time)| number(process) && number(time));
        // A link is not followed: its type is not that of a folder.
        if ours && entry.path() != current && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// What may be handed to Windows to delete at its next start: everything in `folder`, files before the folders that
/// hold them, but nothing in `open`, which an ordinary program can change. That delete is done by the system, by path:
/// a link planted in such a folder would turn it on any file at all.
pub fn delete_later(folder: &Path, open: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    collect(folder, open, &mut found);
    found
}

fn collect(folder: &Path, open: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // By path, whatever stands there now: a folder that can be written can be turned into a link.
        if path == open {
            continue;
        }
        // A link is not followed: its type is not that of a folder.
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            collect(&path, open, found);
        } else {
            found.push(path);
        }
    }
    found.push(folder.to_path_buf());
}

/// A file renamed out of the way, which can be brought back.
#[derive(Debug)]
pub struct Aside {
    away: PathBuf,
    home: PathBuf,
}

/// Rename `home` to `away`. A running program can be renamed though not deleted.
pub fn step_aside(home: &Path, away: &Path) -> std::io::Result<Aside> {
    std::fs::rename(home, away)?;
    Ok(Aside {
        away: away.to_path_buf(),
        home: home.to_path_buf(),
    })
}

impl Aside {
    /// Back to where it was, unless something else is there now or the folder is gone.
    pub fn put_back(self) {
        if !self.home.exists() {
            let _ = std::fs::rename(&self.away, &self.home);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn only_one_holds_the_lock_and_it_leaves_no_file_behind() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("lock");
        let first = lock(&path).unwrap();
        assert!(lock(&path).is_none(), "a second window must be refused");
        drop(first);
        assert!(!path.exists());
        assert!(lock(&path).is_some());
    }

    #[test]
    fn what_a_cut_off_run_left_is_removed_and_nothing_else() {
        let folder = tempfile::tempdir().unwrap();
        let at = |name: &str| folder.path().join(name);
        for name in [
            "412-1798211302220017900",
            "9-5",
            "77-88",
            "notes",
            "1-2-3",
            "-4",
            "5-",
        ] {
            std::fs::create_dir(at(name)).unwrap();
            std::fs::write(at(name).join("installer.exe"), b"x").unwrap();
        }
        std::fs::write(at("setup.log"), b"why").unwrap();
        std::fs::write(at("3-4"), b"a file, not a folder").unwrap();

        sweep_leftovers(folder.path(), &at("77-88"));

        assert!(!at("412-1798211302220017900").exists() && !at("9-5").exists());
        for kept in ["77-88", "notes", "1-2-3", "-4", "5-", "setup.log", "3-4"] {
            assert!(at(kept).exists(), "{kept} is not a leftover");
        }
    }

    #[test]
    fn nothing_under_a_folder_others_can_change_is_left_for_the_system_to_delete() {
        let folder = tempfile::tempdir().unwrap();
        let at = |name: &str| folder.path().join(name);
        std::fs::create_dir_all(at("web").join("EBWebView")).unwrap();
        std::fs::write(at("web").join("EBWebView").join("cache"), b"x").unwrap();
        std::fs::create_dir(at("temp")).unwrap();
        std::fs::write(at("temp").join("part"), b"x").unwrap();
        std::fs::write(at("installer.exe"), b"x").unwrap();

        let later = delete_later(folder.path(), &at("web"));

        assert!(
            later.iter().all(|path| !path.starts_with(at("web"))),
            "{later:?}"
        );
        let place = |path: PathBuf| later.iter().position(|p| *p == path);
        assert!(place(at("installer.exe")).is_some());
        assert!(place(at("temp").join("part")).unwrap() < place(at("temp")).unwrap());
        assert_eq!(later.last().map(PathBuf::as_path), Some(folder.path()));
    }

    #[test]
    fn what_stepped_aside_comes_back_when_it_is_wanted() {
        let folder = tempfile::tempdir().unwrap();
        let home = folder.path().join("dnet-uninstall.exe");
        std::fs::write(&home, b"window").unwrap();
        let away = folder.path().join("away.exe");

        let aside = step_aside(&home, &away).unwrap();
        assert!(!home.exists() && away.exists());

        aside.put_back();
        assert_eq!(std::fs::read(&home).unwrap(), b"window");
        assert!(!away.exists());
    }

    #[test]
    fn nothing_is_written_over_what_took_its_place() {
        let folder = tempfile::tempdir().unwrap();
        let home = folder.path().join("dnet-uninstall.exe");
        std::fs::write(&home, b"old").unwrap();
        let aside = step_aside(&home, &folder.path().join("away.exe")).unwrap();
        std::fs::write(&home, b"new").unwrap();

        aside.put_back();
        assert_eq!(std::fs::read(&home).unwrap(), b"new");
    }
}
