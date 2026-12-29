// SPDX-License-Identifier: GPL-3.0-or-later
//! T248 — the program's own update, as the window is told of it and as the tray acts on it (ADR-0014).
//!
//! The service checks, downloads, verifies and installs; this side only asks and shows. The state is the service's,
//! with its words cleaned; the decisions here are when to look, when the tray offers "Restart to update", when a
//! notification is shown (once for each release) and when the open window is sent the state.

use std::time::Duration;

use dnet_ipc::appupdate::{AppUpdatePhase, AppUpdateState, MESSAGE_MAX};
use serde_json::{json, Value};

use crate::text::plain;

/// How often the tray asks the service to look for a newer release, after the one at its start.
pub const CHECK_EVERY: Duration = Duration::from_secs(12 * 60 * 60);
/// How soon after a check that did not get through it is asked for again.
pub const RETRY_EVERY: Duration = Duration::from_secs(10 * 60);
/// How long after the app is opened a release may still be installed without being asked for.
pub const OPENING_LASTS: Duration = Duration::from_secs(30);
/// The tray menu's item, shown only while a release is ready.
pub const RESTART_ITEM: &str = "Restart to update";
/// The title of what is said when a release is ready.
pub const READY_TITLE: &str = "DNet Engine update ready";

/// The state in the window's shape (`tests/fixtures/app-update.json`).
#[must_use]
pub fn view(state: &AppUpdateState) -> Value {
    json!({
        "current": plain(&state.current, 40),
        "latest": state.latest.as_ref().map(|v| plain(v, 40)),
        "phase": state.phase.as_str(),
        "percent": state.percent,
        "message": state.message.as_ref().map(|m| plain(m, MESSAGE_MAX)),
        "checkedAt": state.checked_at,
        "automatic": state.automatic,
    })
}

/// How long until the state is read again: often while something is under way.
#[must_use]
pub fn next_look(phase: Option<AppUpdatePhase>) -> Duration {
    match phase {
        Some(
            AppUpdatePhase::Checking | AppUpdatePhase::Downloading | AppUpdatePhase::Installing,
        ) => Duration::from_secs(1),
        _ => Duration::from_secs(30),
    }
}

/// A notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    pub title: String,
    pub body: String,
}

/// What one reading of the state calls for.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    /// Whether the tray offers "Restart to update".
    pub ready: bool,
    /// To show now.
    pub toast: Option<Toast>,
    /// The state for the window, when the service answered.
    pub view: Option<Value>,
    /// The window has not been sent this yet.
    pub unsent: bool,
}

/// What the tray remembers between readings.
#[derive(Debug, Default)]
pub struct UpdateWatch {
    /// The release a notification was shown for.
    told: Option<String>,
    last: Option<Value>,
    sent: Option<Value>,
    /// When the last check was taken, in milliseconds.
    checked_at: Option<u64>,
    /// The service checks by itself and has got through: Unix seconds. `None` while it is off or unknown.
    last_good: Option<Option<u64>>,
    /// When the program was opened, while what is ready may still be installed for it.
    opened_at: Option<u64>,
}

impl UpdateWatch {
    /// Read the state (`None`: the service did not answer, or does not know about updates).
    pub fn see(&mut self, state: Option<&AppUpdateState>) -> Seen {
        let ready = state.is_some_and(|s| s.phase == AppUpdatePhase::Ready);
        let toast = state
            .filter(|_| ready)
            .and_then(|s| s.latest.as_deref())
            .filter(|latest| self.told.as_deref() != Some(*latest))
            .map(|latest| {
                self.told = Some(latest.to_owned());
                Toast {
                    title: READY_TITLE.to_owned(),
                    body: format!(
                        "Version {} is downloaded. Choose \u{201c}{RESTART_ITEM}\u{201d} in the tray menu; the \
                         connection drops for a moment.",
                        plain(latest, 40)
                    ),
                }
            });
        if let Some(state) = state {
            self.last_good = state.automatic.then_some(state.checked_at);
        }
        let view = state.map(view);
        self.last.clone_from(&view);
        Seen {
            ready,
            toast,
            unsent: view.is_some() && view != self.sent,
            view,
        }
    }

    /// The program was started, or its window opened.
    pub fn opened(&mut self, now_ms: u64) {
        self.opened_at = Some(now_ms);
    }

    /// Whether to install now without being asked: once, for an app that was opened a moment ago, and only when
    /// the service says nothing would be cut off and this release has not been tried.
    pub fn install_now(&mut self, state: Option<&AppUpdateState>, now_ms: u64) -> bool {
        let lasts = u64::try_from(OPENING_LASTS.as_millis()).unwrap_or(u64::MAX);
        let just_opened = self
            .opened_at
            .is_some_and(|at| now_ms >= at && now_ms - at <= lasts);
        let now = just_opened && state.is_some_and(|s| s.at_opening);
        if now {
            self.opened_at = None;
        }
        now
    }

    /// The window was sent what was last read.
    pub fn sent(&mut self) {
        self.sent.clone_from(&self.last);
    }

    /// Whether it is time to ask for a check: at the start, then every [`CHECK_EVERY`], and after
    /// [`RETRY_EVERY`] while the service has not got through for that long.
    #[must_use]
    pub fn check_due(&self, now_ms: u64) -> bool {
        let every = u64::try_from(CHECK_EVERY.as_millis()).unwrap_or(u64::MAX);
        // A time in the future means the clock was set back.
        let retry = u64::try_from(RETRY_EVERY.as_millis()).unwrap_or(u64::MAX);
        let behind = self.last_good.is_some_and(|good| {
            good.is_none_or(|at| now_ms / 1000 >= at.saturating_add(CHECK_EVERY.as_secs()))
        });
        self.checked_at.is_none_or(|at| {
            now_ms < at || now_ms - at >= every || (behind && now_ms - at >= retry)
        })
    }

    /// A check was asked for and answered. A service that was not there is asked again at the next look.
    pub fn checked(&mut self, reply: &Value, now_ms: u64) {
        if reply["ok"] == Value::Bool(true) || reply["code"] != "ServiceBusy" {
            self.checked_at = Some(now_ms);
        }
    }
}
