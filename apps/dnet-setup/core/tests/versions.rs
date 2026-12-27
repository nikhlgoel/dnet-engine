// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 — the setup window decides between "install" and "update" by its own version, so it must be the version of the
//! installer it carries: the workspace's.

use std::path::Path;

fn read(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The first line `version = "…"`.
fn toml_version(relative: &str) -> String {
    read(relative)
        .lines()
        .find_map(|line| line.strip_prefix("version = \""))
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("no version in {relative}"))
        .to_string()
}

#[test]
fn every_part_of_setup_carries_the_workspace_version() {
    let workspace = toml_version("../../../Cargo.toml");
    assert_eq!(toml_version("../Cargo.toml"), workspace);
    assert_eq!(env!("CARGO_PKG_VERSION"), workspace);
    let config: serde_json::Value = serde_json::from_str(&read("../tauri.conf.json")).unwrap();
    assert_eq!(config["version"], workspace.as_str());
}
