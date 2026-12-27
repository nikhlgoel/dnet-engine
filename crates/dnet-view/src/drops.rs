// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — when a lost connection is worth a Windows notification, and its words.
//!
//! Pure: the shell hands over each reading of the state and what the person asked for.
//!
//! - **Only what was lost.** A connection that was up and is now failed, off, or whose service stopped answering.
//! - **Not what the person asked for.** Disconnecting from the window or the tray is not news.
//! - **A short grace,** so a reconnect that works by itself says nothing.
//! - **Not too often.** One "not connected" at most every [`SPACING_MS`]; one that is due meanwhile waits.
//! - **The notice choice is respected:** `Off` says nothing. Losing protection is serious, so every other choice says it.

use serde_json::Value;

use crate::notices::{Choice, Toast};

/// How long a connection must stay lost before it is said.
pub const GRACE_MS: u64 = 10_000;
/// At most one "not connected" notification this often.
pub const SPACING_MS: u64 = 120_000;
/// After the person asked to disconnect, how long a reading that still says connected is taken as not yet caught up.
pub const ASKED_SETTLE_MS: u64 = 30_000;

/// One reading of the state, as far as this rule cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    Connected,
    Probing,
    Failed,
    Off,
    /// The service did not answer.
    Unanswered,
}

impl Reading {
    /// From the view-model of [`crate::snapshot::view`], or `None` for no answer. A status this program does not know
    /// says nothing either way.
    #[must_use]
    pub fn of(view: Option<&Value>) -> Option<Self> {
        let Some(view) = view else {
            return Some(Self::Unanswered);
        };
        match view.get("status").and_then(Value::as_str)? {
            "Connected" => Some(Self::Connected),
            "Probing" => Some(Self::Probing),
            "Failed" => Some(Self::Failed),
            "Disconnected" => Some(Self::Off),
            _ => None,
        }
    }
}

/// What is worth saying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// The connection was lost; the reading says how.
    Dropped(Reading),
    /// It came back after a loss that was said.
    Back,
}

#[derive(Debug, Default)]
pub struct DropWatch {
    /// A connection was up and nothing has been said or asked since.
    armed: bool,
    lost_since: Option<u64>,
    asked_off_at: Option<u64>,
    /// A loss was said and the return has not been.
    told: bool,
    last_drop_ms: Option<u64>,
}

impl DropWatch {
    /// The person asked to disconnect or to quit.
    pub fn asked_off(&mut self, now_ms: u64) {
        self.armed = false;
        self.told = false;
        self.lost_since = None;
        self.asked_off_at = Some(now_ms);
    }

    /// The person asked to connect.
    pub fn asked_on(&mut self) {
        self.asked_off_at = None;
        self.told = false;
    }

    /// Apply one reading taken at `now_ms`.
    pub fn read(&mut self, reading: Reading, choice: Choice, now_ms: u64) -> Option<Notice> {
        if reading == Reading::Connected {
            self.lost_since = None;
            if self
                .asked_off_at
                .is_some_and(|at| now_ms.saturating_sub(at) < ASKED_SETTLE_MS)
            {
                return None;
            }
            self.asked_off_at = None;
            self.armed = true;
            let back = std::mem::take(&mut self.told) && choice != Choice::Off;
            return back.then_some(Notice::Back);
        }
        if !self.armed {
            return None;
        }
        let since = *self.lost_since.get_or_insert(now_ms);
        // Looking for a way back is not yet a loss.
        if reading == Reading::Probing || now_ms.saturating_sub(since) < GRACE_MS {
            return None;
        }
        if choice == Choice::Off {
            self.armed = false;
            return None;
        }
        if self
            .last_drop_ms
            .is_some_and(|at| now_ms.saturating_sub(at) < SPACING_MS)
        {
            return None;
        }
        self.armed = false;
        self.told = true;
        self.last_drop_ms = Some(now_ms);
        Some(Notice::Dropped(reading))
    }
}

/// The notification for `notice`. `guard_in` is whether the kill switch's block is in the firewall now, when known.
#[must_use]
pub fn toast(notice: Notice, guard_in: Option<bool>) -> Toast {
    let (title, body) = match notice {
        Notice::Back => (
            "DNet Engine is connected again",
            "Your connection is back.",
        ),
        Notice::Dropped(_) if guard_in == Some(true) => (
            "DNet Engine is not connected",
            "The kill switch is blocking the internet. Open DNet Engine to reconnect or to turn the kill switch off.",
        ),
        Notice::Dropped(Reading::Unanswered) => (
            "DNet Engine is not connected",
            "The background service stopped answering, so your traffic may not be protected. Open DNet Engine to start it.",
        ),
        Notice::Dropped(Reading::Off) => (
            "DNet Engine is not connected",
            "The connection was turned off, so your traffic may not be protected.",
        ),
        Notice::Dropped(_) => (
            "DNet Engine is not connected",
            "The connection failed, so your traffic may not be protected. Open DNet Engine to try again.",
        ),
    };
    Toast {
        title: title.to_owned(),
        body: body.to_owned(),
    }
}
