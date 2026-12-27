// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 — what the page is told. The shapes are golden files in `tests/fixtures`, which the page's tests read too
//! (apps/dnet-tray/tests/setup-model.test.ts).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::screen::Screen;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct State {
    pub screen: Screen,
    pub version: String,
    pub installed: Option<String>,
}

/// The welcome screen's three choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Options {
    pub autostart: bool,
    pub desktop_shortcut: bool,
    pub open_when_done: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    Unpack,
    Install,
    Remove,
    Finish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FailureCode {
    /// Setup could not write its own files.
    Write,
    /// A program could not be started.
    Start,
    /// The NSIS installer ended with an error.
    Installer,
    /// The NSIS uninstaller ended with an error.
    Uninstaller,
    UninstallerMissing,
    /// The recorded install folder is not inside Program Files.
    Location,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Note {
    AutostartNotSaved,
    ShortcutKept,
    NotOpened,
    ClearedAtRestart,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Done {
        opened: bool,
        notes: Vec<Note>,
    },
    Failed {
        code: FailureCode,
        exit: Option<i32>,
        detail: String,
    },
}

impl Outcome {
    #[must_use]
    pub fn failed(code: FailureCode, detail: impl Into<String>) -> Self {
        Self::Failed {
            code,
            exit: None,
            detail: detail.into(),
        }
    }

    /// What the page is given. `has_log` says whether "Open the log" has anything to open.
    #[must_use]
    pub fn to_json(&self, has_log: bool) -> Value {
        match self {
            Self::Done { opened, notes } => json!({ "ok": true, "opened": opened, "notes": notes }),
            Self::Failed { code, exit, detail } => json!({
                "ok": false, "code": code, "exit": exit, "detail": detail, "hasLog": has_log,
            }),
        }
    }
}
