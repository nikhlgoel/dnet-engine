// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 — which recorded paths may be run by an elevated program. The install folder comes from the registry; a
//! failed install into a folder ordinary users can change can leave it pointing there, and running anything from such
//! a folder as administrator would hand them the computer. Only a folder inside Program Files is used.

use std::path::PathBuf;

/// `location` as Windows records it (often in quotes), if it is a folder strictly inside one of `program_files`.
#[must_use]
pub fn trusted_install_dir(location: &str, program_files: &[String]) -> Option<PathBuf> {
    let location = location.trim();
    let location = location
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(location)
        .trim_end_matches('\\');
    if location.contains(['"', '/', '\r', '\n']) {
        return None;
    }
    // Every part must be a real name: no `..`, `.`, empty part, or a name Windows would quietly trim.
    if location
        .split('\\')
        .skip(1)
        .any(|part| part.is_empty() || part.ends_with(['.', ' ']) || part.contains(':'))
    {
        return None;
    }
    let lower = location.to_ascii_lowercase();
    program_files
        .iter()
        .map(|root| root.trim_end_matches('\\').to_ascii_lowercase())
        .filter(|root| root.len() > 3)
        .any(|root| {
            lower
                .strip_prefix(&root)
                .is_some_and(|rest| rest.starts_with('\\') && rest.len() > 1)
        })
        .then(|| PathBuf::from(location))
}

/// The folder the web engine is loaded from, out of what the machine-wide installation records: the whole folder, or
/// where it was installed and its version. A runtime installed for one account only is written in that account's
/// registry and folders, which its programs can change: it is never loaded into an elevated window.
#[must_use]
pub fn engine_folder(
    recorded: Option<&str>,
    installed: Option<(&str, &str)>,
    program_files: &[String],
) -> Option<PathBuf> {
    recorded
        .and_then(|folder| trusted_install_dir(folder, program_files))
        .or_else(|| {
            let (location, version) = installed?;
            let location = location.trim_end_matches('\\');
            trusted_install_dir(&format!(r"{location}\{version}"), program_files)
        })
}

/// A bare program name, as the installer records the window's (`MainBinaryName`): no folder in it.
#[must_use]
pub fn plain_exe_name(name: &str) -> bool {
    name.len() > 4
        && name.to_ascii_lowercase().ends_with(".exe")
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots() -> Vec<String> {
        vec![r"C:\Program Files".into(), r"C:\Program Files (x86)".into()]
    }

    #[test]
    fn the_web_engine_is_loaded_only_from_a_machine_wide_folder() {
        let whole = r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.4402.78";
        let parent = r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application";
        let parts = Some((parent, "159.0.4402.78"));
        assert_eq!(
            engine_folder(Some(whole), None, &roots()),
            Some(PathBuf::from(whole))
        );
        assert_eq!(
            engine_folder(None, parts, &roots()),
            Some(PathBuf::from(whole))
        );
        // Installed for one account only, or a version that walks out of the folder: not loaded.
        let own = r"C:\Users\a\AppData\Local\Microsoft\EdgeWebView\Application";
        assert_eq!(
            engine_folder(None, Some((own, "159.0.4402.78")), &roots()),
            None
        );
        assert_eq!(
            engine_folder(None, Some((parent, r"..\..\x")), &roots()),
            None
        );
        assert_eq!(engine_folder(None, None, &roots()), None);
    }

    #[test]
    fn the_recorded_folder_is_used_with_or_without_quotes() {
        for recorded in [
            r"C:\Program Files\DNet Engine",
            r#""C:\Program Files\DNet Engine""#,
            r"c:\program files\DNet Engine\",
        ] {
            assert!(
                trusted_install_dir(recorded, &roots()).is_some(),
                "{recorded}"
            );
        }
    }

    #[test]
    fn nothing_outside_program_files_is_trusted() {
        for recorded in [
            "",
            r"C:\Program Files",
            r"C:\Program Files\",
            r"C:\Program Filesx\DNet Engine",
            r"D:\Program Files\DNet Engine",
            r"C:\Users\a\Downloads\DNet Engine",
            r"C:\Program Files\..\Users\a",
            r"C:\Program Files\DNet Engine\..\..\Temp",
            r"C:\Program Files\.\x",
            r"C:\Program Files\\x",
            r"C:\Program Files\x.\y",
            r"C:\Program Files\x:stream",
            "C:/Program Files/DNet Engine",
            r"\\server\share\Program Files\x",
        ] {
            assert_eq!(trusted_install_dir(recorded, &roots()), None, "{recorded}");
        }
        assert_eq!(
            trusted_install_dir(r"C:\anything\x", &[String::new()]),
            None
        );
    }

    #[test]
    fn the_window_program_is_a_bare_name() {
        assert!(plain_exe_name("dnet-tray.exe"));
        assert!(plain_exe_name("DNet Engine.exe"));
        for bad in [
            r"..\x.exe",
            r"C:\x.exe",
            "x",
            ".exe",
            "x.bat",
            "a/b.exe",
            "a\"b.exe",
        ] {
            assert!(!plain_exe_name(bad), "{bad}");
        }
    }
}
