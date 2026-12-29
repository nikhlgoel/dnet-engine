// SPDX-License-Identifier: GPL-3.0-or-later
//! T248 — the state of the program's own update, as the service reports it (ADR-0014).
//!
//! The reply to `AppUpdateStatus` and `AppUpdateCheck`. The window never acts on anything in it: what is
//! downloaded, verified and run is the service's alone, so this carries words and numbers to show, never a path
//! or an address. Named `AppUpdate` to keep it apart from the signed connection-method feed (`FetchFeed`).

use serde_json::{json, Value};

use crate::protocol::IpcError;

/// The longest version text accepted.
const VERSION_MAX: usize = 64;
/// The longest message accepted: a sentence or two.
pub const MESSAGE_MAX: usize = 400;

/// Where the update stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppUpdatePhase {
    /// Nothing has been checked since the service started.
    Idle,
    Checking,
    /// The newest release is installed.
    Current,
    Downloading,
    /// A newer release is downloaded and verified; installing it waits for a click.
    Ready,
    Installing,
    Failed,
}

impl AppUpdatePhase {
    pub const ALL: [AppUpdatePhase; 7] = [
        Self::Idle,
        Self::Checking,
        Self::Current,
        Self::Downloading,
        Self::Ready,
        Self::Installing,
        Self::Failed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Checking => "checking",
            Self::Current => "current",
            Self::Downloading => "downloading",
            Self::Ready => "ready",
            Self::Installing => "installing",
            Self::Failed => "failed",
        }
    }

    pub fn parse(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == word)
    }
}

/// The whole state. `current` is the version running; `latest` the newest one the last successful check saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdateState {
    pub current: String,
    pub latest: Option<String>,
    pub phase: AppUpdatePhase,
    /// How much of the download is done, 0 to 100.
    pub percent: Option<u8>,
    /// Why it failed, or what happened, in the service's words.
    pub message: Option<String>,
    /// When the last check was made, in Unix seconds.
    pub checked_at: Option<u64>,
    /// Whether the service checks by itself.
    pub automatic: bool,
    /// An app that is just opening may install what is ready without being asked: nothing would be cut off, and
    /// this release has not been tried before.
    pub at_opening: bool,
}

/// The wire form.
pub fn encode_app_update(state: &AppUpdateState) -> String {
    json!({
        "current": state.current,
        "latest": state.latest,
        "phase": state.phase.as_str(),
        "percent": state.percent,
        "message": state.message,
        "checked_at": state.checked_at,
        "automatic": state.automatic,
        "at_opening": state.at_opening,
    })
    .to_string()
}

fn invalid(what: &str) -> IpcError {
    IpcError::InvalidRequest {
        detail: format!("not an update state: `{what}`"),
    }
}

/// `None` for `null` (or absent); otherwise what `read` makes of it, or the field is refused.
fn optional<T>(
    value: &Value,
    key: &str,
    read: impl FnOnce(&Value) -> Option<T>,
) -> Result<Option<T>, IpcError> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => read(v).map(Some).ok_or_else(|| invalid(key)),
    }
}

fn bounded(value: &Value, max: usize) -> Option<String> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && s.chars().count() <= max)
        .map(str::to_owned)
}

/// Read a reply as untrusted input.
pub fn decode_app_update(wire: &str) -> Result<AppUpdateState, IpcError> {
    let value: Value = serde_json::from_str(wire).map_err(|_| invalid("json"))?;
    Ok(AppUpdateState {
        current: value
            .get("current")
            .and_then(|v| bounded(v, VERSION_MAX))
            .ok_or_else(|| invalid("current"))?,
        latest: optional(&value, "latest", |v| bounded(v, VERSION_MAX))?,
        phase: value
            .get("phase")
            .and_then(Value::as_str)
            .and_then(AppUpdatePhase::parse)
            .ok_or_else(|| invalid("phase"))?,
        percent: optional(&value, "percent", |v| {
            v.as_u64()
                .filter(|p| *p <= 100)
                .and_then(|p| u8::try_from(p).ok())
        })?,
        message: optional(&value, "message", |v| bounded(v, MESSAGE_MAX))?,
        checked_at: optional(&value, "checked_at", Value::as_u64)?,
        automatic: value
            .get("automatic")
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid("automatic"))?,
        // A service that does not say does not install by itself.
        at_opening: optional(&value, "at_opening", Value::as_bool)?.unwrap_or(false),
    })
}
