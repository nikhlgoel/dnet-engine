// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 — which screen the window opens on, from what is installed and whether this program carries an installer.

use std::cmp::Ordering;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Screen {
    Welcome,
    Update,
    Reinstall,
    /// A newer version than this setup carries is installed: nothing is offered.
    Newer,
    Remove,
    /// The uninstaller, with nothing installed.
    Nothing,
}

/// `this` is the version this program was built as, which is the version of the installer it carries.
#[must_use]
pub fn first_screen(has_payload: bool, installed: Option<&str>, this: &str) -> Screen {
    match (has_payload, installed) {
        (false, Some(_)) => Screen::Remove,
        (false, None) => Screen::Nothing,
        (true, None) => Screen::Welcome,
        (true, Some(installed)) => {
            match (
                semver::Version::parse(installed),
                semver::Version::parse(this),
            ) {
                (Ok(installed), Ok(this)) => match installed.cmp_precedence(&this) {
                    Ordering::Less => Screen::Update,
                    Ordering::Equal => Screen::Reinstall,
                    Ordering::Greater => Screen::Newer,
                },
                // A version that cannot be read is replaced, as the installer itself does.
                _ => Screen::Update,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_payload_it_only_removes() {
        assert_eq!(first_screen(false, Some("0.2.2"), "0.2.2"), Screen::Remove);
        assert_eq!(first_screen(false, None, "0.2.2"), Screen::Nothing);
    }

    #[test]
    fn with_a_payload_the_installed_version_decides() {
        assert_eq!(first_screen(true, None, "0.2.3"), Screen::Welcome);
        assert_eq!(first_screen(true, Some("0.2.2"), "0.2.3"), Screen::Update);
        assert_eq!(first_screen(true, Some("0.2.9"), "0.2.10"), Screen::Update);
        assert_eq!(
            first_screen(true, Some("0.2.3"), "0.2.3"),
            Screen::Reinstall
        );
        assert_eq!(first_screen(true, Some("0.3.0"), "0.2.3"), Screen::Newer);
        assert_eq!(
            first_screen(true, Some("0.2.3"), "0.2.3-rc.1"),
            Screen::Newer
        );
        assert_eq!(
            first_screen(true, Some("something"), "0.2.3"),
            Screen::Update
        );
    }
}
