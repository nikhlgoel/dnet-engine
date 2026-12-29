// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 — command lines. NSIS reads its own: `_?=` must come last and must not be quoted, even with spaces in the
//! path, so these are built as one raw string and passed through unchanged.
//!
//! What the NSIS installer's switches really do (installer/nsis/installer.nsi): `/S` silent; `/UPDATE` creates no
//! shortcut and keeps the person's data; `/NS` creates **no shortcut at all, not even in the Start menu**, so it is not
//! used here; `/R` starts the app afterwards (not used: setup starts it itself, unelevated); `/DELETEAPPDATA` (with
//! the uninstaller) also removes the saved servers and keys, through `dnetd uninstall --remove-settings`.

/// How the NSIS installer is run. Over an installed version it is an update: shortcuts and data are left alone, and
/// the installer starts nothing.
#[must_use]
pub fn install_args(over: bool) -> &'static str {
    if over {
        "/S /UPDATE"
    } else {
        "/S"
    }
}

/// The silent uninstaller's arguments, run in place (`_?=`) so that it is waited for and its exit code is real.
/// `None` when the folder could not be written on a command line as NSIS reads it.
#[must_use]
pub fn uninstall_args(dir: &str, delete_data: bool) -> Option<String> {
    if dir.is_empty() || dir.contains(['"', '\r', '\n']) {
        return None;
    }
    let data = if delete_data { " /DELETEAPPDATA" } else { "" };
    Some(format!("/S{data} _?={dir}"))
}

/// The part of a Windows command line after the program's own name.
#[must_use]
pub fn raw_tail(line: &str) -> &str {
    let rest = match line.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"').map_or("", |(_, rest)| rest),
        None => line
            .split_once(char::is_whitespace)
            .map_or("", |(_, rest)| rest),
    };
    rest.trim_start()
}

/// The NSIS switches the uninstaller understands. Nothing else is ever passed on.
const SWITCHES: [&str; 4] = ["/S", "/P", "/UPDATE", "/DELETEAPPDATA"];

/// What an NSIS installer asks of the uninstaller it finds in Windows' list (its "uninstall before installing" page
/// runs `UninstallString` with these), or a script that runs it silently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsisRequest {
    switches: Vec<&'static str>,
    /// The caller passed `_?=`: it waits for the exit code.
    in_place: bool,
}

impl NsisRequest {
    /// `None` when nothing of NSIS is in the arguments: then the window is shown.
    #[must_use]
    pub fn parse(tail: &str) -> Option<Self> {
        let (flags, in_place) = match tail.split_once("_?=") {
            Some((before, _)) => (before, true),
            None => (tail, false),
        };
        let switches: Vec<&'static str> = flags
            .split_whitespace()
            .filter_map(|word| SWITCHES.into_iter().find(|s| s.eq_ignore_ascii_case(word)))
            .collect();
        (in_place || !switches.is_empty()).then_some(Self { switches, in_place })
    }

    /// The arguments for `uninstall.exe`. The folder is the one Windows records, never the one in the request.
    #[must_use]
    pub fn forwarded(&self, dir: &str) -> String {
        let mut words: Vec<String> = self.switches.iter().map(|s| (*s).to_string()).collect();
        if self.in_place {
            words.push(format!("_?={dir}"));
        }
        words.join(" ")
    }
}

/// How this copy of the program was started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// Show the window (install or remove, by whether there is a payload).
    Window,
    /// A copy of the uninstaller outside the install folder; wait for the one that made it to end.
    FromCopy { parent: u32 },
    /// Hand an NSIS request to `uninstall.exe` with no window.
    Nsis(NsisRequest),
}

/// The word by which the uninstaller tells its copy what it is.
pub const FROM_COPY: &str = "--from-copy";

/// `has_payload` is whether this is the setup program. Only the uninstaller (no payload) answers to NSIS's switches:
/// no argument makes the setup program remove anything.
#[must_use]
pub fn role(command_line: &str, has_payload: bool) -> Role {
    if has_payload {
        return Role::Window;
    }
    let tail = raw_tail(command_line);
    let mut words = tail.split_whitespace();
    if words.next() == Some(FROM_COPY) {
        if let Some(parent) = words.next().and_then(|w| w.parse().ok()) {
            return Role::FromCopy { parent };
        }
    }
    NsisRequest::parse(tail).map_or(Role::Window, Role::Nsis)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = r"C:\Program Files\DNet Engine";

    #[test]
    fn an_update_never_asks_for_shortcuts_or_a_start() {
        assert_eq!(install_args(false), "/S");
        assert_eq!(install_args(true), "/S /UPDATE");
        for args in [install_args(false), install_args(true)] {
            assert!(!args.contains("/NS"), "/NS also drops the Start menu entry");
            assert!(!args.contains("/R"));
        }
    }

    #[test]
    fn the_uninstaller_runs_in_place_with_the_folder_last_and_unquoted() {
        assert_eq!(
            uninstall_args(DIR, false).unwrap(),
            r"/S _?=C:\Program Files\DNet Engine"
        );
        assert_eq!(
            uninstall_args(DIR, true).unwrap(),
            r"/S /DELETEAPPDATA _?=C:\Program Files\DNet Engine"
        );
        assert_eq!(uninstall_args("", false), None);
        assert_eq!(uninstall_args("C:\\a\" /DELETEAPPDATA", false), None);
    }

    #[test]
    fn the_program_name_is_dropped_whether_quoted_or_not() {
        assert_eq!(raw_tail(r#""C:\Program Files\x.exe"  /S a"#), "/S a");
        assert_eq!(raw_tail(r"C:\x.exe /S"), "/S");
        assert_eq!(raw_tail(r#""C:\x.exe""#), "");
        assert_eq!(raw_tail("x.exe"), "");
    }

    #[test]
    fn a_start_from_windows_shows_the_window() {
        assert_eq!(
            role(
                r#""C:\Program Files\DNet Engine\dnet-uninstall.exe""#,
                false
            ),
            Role::Window
        );
        assert_eq!(role("setup.exe --something", false), Role::Window);
        assert_eq!(
            role("x.exe --from-copy 812", false),
            Role::FromCopy { parent: 812 }
        );
        assert_eq!(role("x.exe --from-copy nine", false), Role::Window);
    }

    #[test]
    fn no_argument_makes_the_setup_program_uninstall() {
        for line in [
            "DNetEngine-Setup.exe /S",
            "s.exe /S /DELETEAPPDATA",
            "s.exe /UPDATE _?=C:\\x",
            "s.exe --from-copy 8",
        ] {
            assert_eq!(role(line, true), Role::Window, "{line}");
        }
    }

    /// `installer/nsis` pages/reinstall.nsh runs `"<UninstallString>" /P /UPDATE _?=<dir>` and waits.
    #[test]
    fn the_nsis_reinstall_page_is_handed_to_uninstall_exe() {
        let Role::Nsis(request) = role(
            r#""C:\p\dnet-uninstall.exe" /UPDATE /P _?=C:\Program Files\DNet Engine"#,
            false,
        ) else {
            panic!("not recognised");
        };
        assert_eq!(
            request.forwarded(DIR),
            r"/UPDATE /P _?=C:\Program Files\DNet Engine"
        );
    }

    #[test]
    fn a_caller_cannot_point_the_uninstaller_at_another_folder_or_add_words() {
        let request = NsisRequest::parse(r"/S /D=C:\evil _?=C:\Windows\System32").unwrap();
        assert_eq!(
            request.forwarded(DIR),
            r"/S _?=C:\Program Files\DNet Engine"
        );
        let request = NsisRequest::parse("/s /deleteappdata").unwrap();
        assert_eq!(request.forwarded(DIR), "/S /DELETEAPPDATA");
        assert_eq!(NsisRequest::parse("/Silent please"), None);
        assert_eq!(NsisRequest::parse(""), None);
    }
}
