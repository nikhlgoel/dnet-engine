// SPDX-License-Identifier: GPL-3.0-or-later
//! T248 — what is kept across the restart, and across restarts (ADR-0014). No I/O.
//!
//! Two small records in the service's private folder:
//!
//! - **the note** written just before the installer runs: from which version to which, whose session asked, and
//!   when. The next start reads it once, says whether the update took, and opens that person's window again;
//! - **the settings**: whether the service checks by itself (on unless turned off), and when it last did.
//!
//! A settings record that is there but cannot be read as one this build wrote means **do not check by itself**:
//! the person may have turned it off, and the window shows the choice so it can be turned on again.

use serde_json::{json, Value};

/// The only format this build writes.
const VERSION: u64 = 1;
/// How old a note may be and still open a window.
pub const FRESH_SECS: u64 = 15 * 60;

/// The note left for the next start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub from: String,
    pub to: String,
    pub session: u32,
    /// Unix seconds.
    pub at: u64,
}

impl Note {
    pub fn encode(&self) -> Vec<u8> {
        json!({ "version": VERSION, "from": self.from, "to": self.to, "session": self.session, "at": self.at })
            .to_string()
            .into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let value: Value = serde_json::from_slice(bytes).ok()?;
        if value.get("version")?.as_u64()? != VERSION {
            return None;
        }
        let text = |key: &str| {
            value
                .get(key)?
                .as_str()
                .filter(|t| !t.is_empty() && t.len() <= 64)
                .map(str::to_owned)
        };
        Some(Self {
            from: text("from")?,
            to: text("to")?,
            session: u32::try_from(value.get("session")?.as_u64()?).ok()?,
            at: value.get("at")?.as_u64()?,
        })
    }

    /// Written a short while ago: not one left by an installation long past.
    pub fn is_fresh(&self, now: u64) -> bool {
        now.abs_diff(self.at) <= FRESH_SECS
    }
}

/// The person's choice, the last check that got through, and the last release tried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub automatic: bool,
    /// Unix seconds.
    pub checked_at: Option<u64>,
    /// The version whose installer was last started: it is not started unasked again.
    pub tried: Option<String>,
}

impl Settings {
    /// Read the record. `None` bytes means there is none yet.
    pub fn read(bytes: Option<&[u8]>) -> Self {
        let Some(bytes) = bytes else {
            return Self {
                automatic: true,
                checked_at: None,
                tried: None,
            };
        };
        Self::decode(bytes).unwrap_or(Self {
            automatic: false,
            checked_at: None,
            tried: None,
        })
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let value: Value = serde_json::from_slice(bytes).ok()?;
        if value.get("version")?.as_u64()? != VERSION {
            return None;
        }
        Some(Self {
            automatic: value.get("automatic")?.as_bool()?,
            checked_at: value.get("checked_at").and_then(Value::as_u64),
            tried: value
                .get("tried")
                .and_then(Value::as_str)
                .filter(|v| v.len() <= 64)
                .map(str::to_owned),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        json!({
            "version": VERSION,
            "automatic": self.automatic,
            "checked_at": self.checked_at,
            "tried": self.tried,
        })
        .to_string()
        .into_bytes()
    }
}
