// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — the two small things the tray program keeps for one person: whether it starts when they sign in, and whether
//! they have accepted the acceptable-use notice (FR-032). Each is its own file in the person's own folder, because the
//! tray decides both while no window exists.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

/// `%APPDATA%\DNet Engine`, where the person's own choices are kept.
#[must_use]
pub fn data_dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("DNet Engine")
}

const AUTOSTART: (&str, &str) = ("autostart.json", "enabled");
const ACKNOWLEDGED: (&str, &str) = ("acknowledged.json", "acknowledged");

fn read(dir: &Path, (file, key): (&str, &str)) -> Option<bool> {
    let text = std::fs::read_to_string(dir.join(file)).ok()?;
    serde_json::from_str::<Value>(&text)
        .ok()?
        .get(key)?
        .as_bool()
}

/// Written to the side and moved into place, so the file is whole or unchanged.
fn write(dir: &Path, (file, key): (&str, &str), value: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let side = dir.join(format!("{file}.part"));
    std::fs::write(&side, json!({ key: value }).to_string())?;
    std::fs::rename(&side, dir.join(file))
}

/// Whether the program starts when the person signs in. On unless they turned it off.
#[must_use]
pub fn autostart(dir: &Path) -> bool {
    read(dir, AUTOSTART).unwrap_or(true)
}

pub fn set_autostart(dir: &Path, enabled: bool) -> std::io::Result<()> {
    write(dir, AUTOSTART, enabled)
}

/// Whether this run goes on: the sign-in start (`--background`) obeys the choice, a start by hand always runs.
#[must_use]
pub fn starts(background: bool, autostart: bool) -> bool {
    !background || autostart
}

/// Whether the window has reported that the notice was accepted. Anything unreadable is "no".
#[must_use]
pub fn acknowledged(dir: &Path) -> bool {
    read(dir, ACKNOWLEDGED).unwrap_or(false)
}

pub fn set_acknowledged(dir: &Path) -> std::io::Result<()> {
    write(dir, ACKNOWLEDGED, true)
}
