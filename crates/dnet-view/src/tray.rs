// SPDX-License-Identifier: GPL-3.0-or-later
//! T100 — the words of the tray menu (ADR-0007 R1).
//!
//! The tray is native and depends on no JavaScript, so it cannot borrow the window's words at run time. It
//! shares them at build time instead: `words.json` is the one file both this crate and the window's messages
//! are built from, so the menu and the window cannot say different things about the same state.
//!
//! The menu says what this is and which version (so an upgrade can be seen), what state the connection is in and
//! the facts of it (method, server, how long), then the one control (FR-036), "Open", and two ways out: close and
//! stay connected, or quit completely. Nothing here decides anything: the state is the service's, read from the
//! view-model [`crate::snapshot::view`] makes.

use serde_json::Value;

use crate::text::plain;

/// The shared words, parsed once from the file both sides are built from.
fn words() -> &'static Value {
    use std::sync::OnceLock;
    static WORDS: OnceLock<Value> = OnceLock::new();
    WORDS.get_or_init(|| {
        serde_json::from_str(include_str!("../words.json")).expect("words.json is valid JSON")
    })
}

fn word(key: &str) -> String {
    words()
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("words.json has no `{key}`"))
        .to_owned()
}

/// What the control does when pressed, in the tray.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Ask the service to connect.
    Connect,
    /// Ask the service to disconnect.
    Disconnect,
    /// The service is not answering: start it (T214). It is safe to press when the service is in fact running.
    StartService,
    /// Nothing to press: the service is not answering, or is already working on it.
    None,
}

/// Which picture the tray icon shows. Each is a different *shape* (an outline, a slash, a filling door, a full
/// one, half of one, a split one), so the state reads in greyscale and at 16 pixels; colour only confirms it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lamp {
    /// Not connected: an empty doorway.
    Off,
    /// Finding a way through: the doorway fills and drains. The only state that moves, because it is the only one in
    /// which something is being tried.
    Probe,
    /// Carrying traffic: a lit doorway.
    Ok,
    /// Carrying it slowly: half lit.
    Warn,
    /// Failed: a lit doorway with a gap through it.
    Fail,
    /// The background service did not answer: a crossed doorway.
    Down,
}

/// The version of this build, for the menu's first line. The whole product is one version: the service, the command line
/// and the window are built together.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The menu's text for one state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayText {
    /// The picture of the tray icon.
    pub lamp: Lamp,
    /// The disabled first line: what this is and its version, such as `DNet Engine 0.2.0`.
    pub title: String,
    /// The disabled state line: the state, and for a failure its title.
    pub state: String,
    /// The disabled line under it: the facts of the state (the method, the server and how long it has been up), or what to
    /// do next when there is nothing connected.
    pub detail: String,
    /// What the icon says when the pointer rests on it: the state and its facts in one line.
    pub tooltip: String,
    /// The control's label.
    pub control: String,
    pub action: Control,
    pub open: String,
    /// Close the tray and the window; the service and the connection go on.
    pub quit: String,
    /// Quit completely: off, the guard out and the service stopped, so the ordinary network is all there is.
    pub quit_all: String,
}

/// A length of time as a person says it: `45 s`, `12 min`, `1 h 05 min`.
#[must_use]
pub fn duration(seconds: u64) -> String {
    match seconds {
        0..=59 => format!("{seconds} s"),
        60..=3599 => format!("{} min", seconds / 60),
        _ => format!("{} h {:02} min", seconds / 3600, seconds % 3600 / 60),
    }
}

/// The facts of a live connection: `Hysteria 2 · Fast server · 12 min`, each part only if the view-model has it.
fn connection_facts(view: &Value) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(kind) = view.pointer("/activeProfile/kind").and_then(Value::as_str) {
        let key = match kind {
            "Hysteria2" => Some("methodHysteria2"),
            "VlessReality" => Some("methodVlessReality"),
            "AmneziaWg" => Some("methodAmneziaWg"),
            _ => None,
        };
        if let Some(key) = key {
            parts.push(word(key));
        }
    }
    if let Some(label) = view
        .pointer("/activeEndpoint/label")
        .and_then(Value::as_str)
    {
        let label = plain(label, 40);
        if !label.is_empty() {
            parts.push(label);
        }
    }
    if let Some(seconds) = view.pointer("/stats/connectedForS").and_then(Value::as_f64) {
        if seconds.is_finite() && seconds >= 0.0 {
            parts.push(duration(seconds as u64));
        }
    }
    parts.join(" · ")
}

fn fixed(lamp: Lamp, state: String, detail: String, control: String, action: Control) -> TrayText {
    let title = format!("{} {VERSION}", word("title"));
    let tooltip = plain(&format!("{title}: {state} · {detail}"), 120);
    TrayText {
        lamp,
        title,
        state,
        detail,
        tooltip,
        control,
        action,
        open: word("open"),
        quit: word("quit"),
        quit_all: word("quitAll"),
    }
}

/// The menu for a view-model from [`crate::snapshot::view`], or for no answer at all (`None`).
#[must_use]
pub fn text(view: Option<&Value>) -> TrayText {
    let Some(view) = view else {
        return fixed(
            Lamp::Down,
            word("serviceDown"),
            word("detailDown"),
            word("start"),
            Control::StartService,
        );
    };
    match view.get("status").and_then(Value::as_str) {
        Some("Connected") => {
            let slow = view
                .pointer("/paths/degraded")
                .is_some_and(|d| !d.is_null());
            let facts = connection_facts(view);
            fixed(
                if slow { Lamp::Warn } else { Lamp::Ok },
                word(if slow { "warn" } else { "ok" }),
                if facts.is_empty() { word("ok") } else { facts },
                word("trayDisconnect"),
                Control::Disconnect,
            )
        }
        Some("Probing") => fixed(
            Lamp::Probe,
            word("probe"),
            word("detailProbe"),
            word("trayConnecting"),
            Control::None,
        ),
        Some("Failed") => {
            let title = view
                .pointer("/failure/title")
                .and_then(Value::as_str)
                .map_or_else(|| word("off"), |t| plain(t, 80));
            fixed(
                Lamp::Fail,
                title,
                word("detailFailed"),
                word("trayConnect"),
                Control::Connect,
            )
        }
        Some("Disconnected") => fixed(
            Lamp::Off,
            word("off"),
            word("detailOff"),
            word("trayConnect"),
            Control::Connect,
        ),
        // A status this program does not know is not "not connected": it is a reply it cannot read.
        _ => fixed(
            Lamp::Down,
            word("serviceDown"),
            word("detailUnreadable"),
            word("trayConnect"),
            Control::None,
        ),
    }
}
