// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — what a release must be true of, checked against the files that make it (`cargo test -p xtask release_facts`).
//!
//! Versions written in several places, the source directions that go with the GPL programs, the order of the release
//! workflow (nothing that compiles other people's code may hold the signing key) and what the installer adds to the
//! Tauri template. A workflow cannot be run here, so these read it as text: they say what it contains, not that a run
//! of it succeeds.

use std::path::{Path, PathBuf};

use crate::fetch_vendor::GO_SOURCES;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(relative: &str) -> String {
    std::fs::read_to_string(root().join(relative))
        .unwrap_or_else(|e| panic!("{relative}: {e}"))
        .replace("\r\n", "\n")
}

/// The text between `prefix` and `end` on the first line that starts (after trimming) with `prefix`.
fn quoted(text: &str, prefix: &str, end: char) -> String {
    text.lines()
        .find_map(|line| line.trim_start().strip_prefix(prefix))
        .and_then(|rest| rest.split(end).next())
        .unwrap_or_else(|| panic!("no line starts with {prefix}"))
        .to_string()
}

fn json_version(relative: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(&read(relative)).expect("JSON");
    value["version"].as_str().expect("a version").to_string()
}

// ------------------------------------------------------------------ one version

#[test]
fn every_place_that_writes_the_version_writes_the_same_one() {
    let workspace = quoted(&read("Cargo.toml"), "version = \"", '"');
    for (place, found) in [
        (
            "apps/dnet-tray/src-tauri/Cargo.toml (what the window shows)",
            quoted(
                &read("apps/dnet-tray/src-tauri/Cargo.toml"),
                "version = \"",
                '"',
            ),
        ),
        (
            "apps/dnet-tray/src-tauri/tauri.conf.json (the installer)",
            json_version("apps/dnet-tray/src-tauri/tauri.conf.json"),
        ),
        (
            "apps/dnet-tray/package.json",
            json_version("apps/dnet-tray/package.json"),
        ),
        (
            "apps/dnet-tray/src/lib/whatsnew.ts, first entry",
            quoted(
                &read("apps/dnet-tray/src/lib/whatsnew.ts"),
                "version: '",
                '\'',
            ),
        ),
        (
            "CHANGELOG.md, newest release",
            read("CHANGELOG.md")
                .lines()
                .filter_map(|line| line.strip_prefix("## ["))
                .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
                .find_map(|rest| rest.split(']').next())
                .expect("a released version")
                .to_string(),
        ),
    ] {
        assert_eq!(found, workspace, "{place} disagrees with Cargo.toml");
    }
}

// ------------------------------------------------------------------ source directions (GPL)

#[test]
fn the_notices_and_the_release_notes_name_the_pins_the_programs_are_built_from() {
    for file in ["THIRD-PARTY-NOTICES.md", ".github/release-notes.md"] {
        let text = read(file);
        for source in GO_SOURCES {
            for needed in [source.version, source.commit, source.repo] {
                assert!(text.contains(needed), "{file} does not say {needed}");
            }
            for patch in source.patches {
                assert!(
                    text.contains(patch.version),
                    "{file} does not say the patched library is {}",
                    patch.version
                );
            }
        }
    }
}

/// Every file the patch changes, outside the adapter loader's own folder, is named; and both changes are dated.
#[test]
fn both_changes_to_the_primary_core_are_stated_with_their_dates() {
    for file in ["THIRD-PARTY-NOTICES.md", ".github/release-notes.md"] {
        let text = read(file);
        for needed in [
            "2026-09-11",
            "2026-12-18",
            "2026-12-25",
            "internal/wintun",
            "udp_nat.go",
            "hysteria2/packet.go",
            "congestion_meta2/bbr_sender.go",
            "crates/xtask/patches",
        ] {
            assert!(text.contains(needed), "{file} does not say {needed}");
        }
        assert!(!text.contains("v0.9.0-beta.4"), "{file} names an old pin");
        assert!(
            !text.contains("with one modification"),
            "{file} says there is one change"
        );
    }
    let changed: Vec<String> = std::fs::read_dir(root().join("crates/xtask/patches/sing-tun"))
        .expect("the patch folder")
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_file())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        changed,
        ["udp_nat.go"],
        "a new patched file must be stated in the notices, the release notes and here"
    );
}

/// The only placeholder the workflow fills in.
#[test]
fn the_release_notes_hold_no_placeholder_the_workflow_does_not_fill() {
    let text = read(".github/release-notes.md");
    assert!(text.contains("${VERSION}"));
    assert!(!text.replace("${VERSION}", "").contains("${"));
}

// ------------------------------------------------------------------ the release workflow

/// The jobs of a workflow, by name, without comment lines.
fn jobs(workflow: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    let mut inside = false;
    for line in workflow.lines() {
        if line == "jobs:" {
            inside = true;
            continue;
        }
        if !inside || line.trim_start().starts_with('#') {
            continue;
        }
        let is_name = line.starts_with("  ") && !line.starts_with("   ") && line.ends_with(':');
        if is_name {
            found.push((line.trim().trim_end_matches(':').to_string(), String::new()));
        } else if let Some((_, body)) = found.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    found
}

fn release_jobs() -> Vec<(String, String)> {
    jobs(&read(".github/workflows/release.yml"))
}

fn job<'a>(all: &'a [(String, String)], name: &str) -> &'a str {
    all.iter()
        .find(|(n, _)| n == name)
        .map(|(_, body)| body.as_str())
        .unwrap_or_else(|| panic!("release.yml has no job {name}"))
}

fn needs(body: &str) -> Vec<String> {
    body.lines()
        .find_map(|line| line.strip_prefix("    needs:"))
        .map(|list| {
            list.trim()
                .trim_matches(['[', ']'])
                .split(',')
                .map(|name| name.trim().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Everything that runs other projects' code while it builds or tests.
const RUNS_OTHER_PEOPLES_CODE: &[&str] = &[
    "cargo xtask",
    "cargo build",
    "cargo test",
    "cargo run",
    "cargo clippy",
    "pnpm build",
    "pnpm test",
    "pnpm check",
    "pnpm installer",
    "tauri build",
    "rust-cache",
    "Invoke-InstallTest",
    "Test-Upgrade",
];

#[test]
fn the_job_that_holds_the_signing_key_builds_and_runs_nothing() {
    let all = release_jobs();
    let holders: Vec<&str> = all
        .iter()
        .filter(|(_, body)| body.contains("secrets."))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(holders, ["sign"], "only one job may read a secret");
    let sign = job(&all, "sign");
    for forbidden in RUNS_OTHER_PEOPLES_CODE {
        assert!(!sign.contains(forbidden), "the signing job has {forbidden}");
    }
    assert!(
        sign.contains("tauri bundle"),
        "it packs what another job built"
    );
    assert!(
        sign.contains("environment:"),
        "the key lives in the protected environment"
    );
    assert!(
        sign.contains("Remove-Item -LiteralPath \"Cert:"),
        "the key is removed from the runner"
    );
}

#[test]
fn the_job_that_may_write_releases_runs_no_built_program() {
    for (name, body) in release_jobs() {
        if body.contains("contents: write") {
            for forbidden in RUNS_OTHER_PEOPLES_CODE {
                assert!(!body.contains(forbidden), "{name} has {forbidden}");
            }
        }
    }
}

#[test]
fn a_release_waits_for_every_check() {
    let all = release_jobs();
    assert!(job(&all, "ci").contains("uses: ./.github/workflows/ci.yml"));
    assert!(job(&all, "advisories").contains("uses: ./.github/workflows/advisories.yml"));
    for workflow in ["ci.yml", "advisories.yml"] {
        assert!(
            read(&format!(".github/workflows/{workflow}")).contains("workflow_call:"),
            "{workflow} cannot be called"
        );
    }
    let build = needs(job(&all, "build"));
    for check in ["ci", "advisories", "server-cores"] {
        assert!(
            build.iter().any(|n| n == check),
            "build does not need {check}"
        );
    }
    let draft = needs(job(&all, "draft"));
    for check in ["sign", "install-test", "upgrade-test"] {
        assert!(
            draft.iter().any(|n| n == check),
            "draft does not need {check}"
        );
    }
    assert!(job(&all, "install-test").contains("testing/Invoke-InstallTest.ps1"));
    assert!(job(&all, "upgrade-test").contains("installer/Test-Upgrade.ps1"));
}

#[test]
fn a_release_is_built_with_named_toolchains() {
    let workflow = read(".github/workflows/release.yml");
    for variable in ["RUST_VERSION", "GO_VERSION"] {
        let value = quoted(&workflow, &format!("{variable}: \""), '"');
        let parts: Vec<&str> = value.split('.').collect();
        assert!(
            parts.len() == 3 && parts.iter().all(|p| p.parse::<u32>().is_ok()),
            "{variable} is {value}, not an exact version"
        );
    }
    assert!(!workflow.contains("go-version: stable"));
    assert!(!workflow.contains("dtolnay/rust-toolchain"));
    assert_eq!(
        workflow.matches("uses: actions/setup-go@").count(),
        workflow
            .matches("go-version: ${{ env.GO_VERSION }}")
            .count()
    );
    assert!(
        workflow.contains("BUILD-TOOLCHAINS.txt"),
        "they are recorded"
    );
}

#[test]
fn the_draft_carries_the_source_directions() {
    let all = release_jobs();
    let draft = job(&all, "draft");
    assert!(draft.contains(".github/release-notes.md"));
    assert!(draft.contains("--notes-file"));
    assert!(draft.contains("THIRD-PARTY-LICENSES-server-cores.txt"));
}

// ------------------------------------------------------------------ the installer

/// A silent or passive install (winget) closes the tray; the installer starts it again, unelevated (#29).
#[test]
fn a_quiet_install_starts_the_tray_again() {
    let hooks = read("installer/hooks.nsh");
    let post = hooks
        .split("!macro NSIS_HOOK_POSTINSTALL")
        .nth(1)
        .and_then(|rest| rest.split("!macroend").next())
        .expect("the post-install hook");
    for needed in [
        "${Silent}",
        "$PassiveMode = 1",
        "\"/R\"",
        "nsis_tauri_utils::RunAsUser",
        "--background",
    ] {
        assert!(post.contains(needed), "post-install lacks {needed}");
    }
}
