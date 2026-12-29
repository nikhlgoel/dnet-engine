// SPDX-License-Identifier: GPL-3.0-or-later
//! T249 — the shapes the page reads are the golden files both sides test against.

use dnet_setup_core::screen::Screen;
use dnet_setup_core::wire::{FailureCode, Note, Options, Outcome, State};
use serde_json::Value;

fn golden(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_state_is_the_golden_one() {
    let state = State {
        screen: Screen::Update,
        version: "0.2.3".into(),
        installed: Some("0.2.2".into()),
    };
    assert_eq!(serde_json::to_value(state).unwrap(), golden("state.json"));
}

#[test]
fn the_outcomes_are_the_golden_ones() {
    let done = Outcome::Done {
        opened: false,
        notes: vec![Note::NotOpened],
    };
    assert_eq!(done.to_json(true), golden("outcome-done.json"));
    let failed = Outcome::Failed {
        code: FailureCode::Installer,
        exit: Some(2),
        detail: "the installer exited with code 2".into(),
    };
    assert_eq!(failed.to_json(true), golden("outcome-failed.json"));
}

#[test]
fn the_choices_arrive_as_the_page_writes_them() {
    let options: Options = serde_json::from_str(
        r#"{ "autostart": false, "desktopShortcut": true, "openWhenDone": false }"#,
    )
    .unwrap();
    assert_eq!(
        options,
        Options {
            autostart: false,
            desktop_shortcut: true,
            open_when_done: false
        }
    );
    assert!(serde_json::from_str::<Options>(r#"{ "autostart": true }"#).is_err());
}

#[test]
fn every_code_and_note_is_one_the_page_knows() {
    let page = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dnet-tray/src/setup/model.ts"),
    )
    .unwrap();
    use FailureCode::*;
    for code in [
        Write,
        Start,
        Installer,
        Uninstaller,
        UninstallerMissing,
        Location,
        Unknown,
    ] {
        let word = serde_json::to_value(code).unwrap();
        assert!(
            page.contains(&format!("'{}'", word.as_str().unwrap())),
            "{word}"
        );
    }
    use Note::*;
    for note in [AutostartNotSaved, ShortcutKept, NotOpened, ClearedAtRestart] {
        let word = serde_json::to_value(note).unwrap();
        assert!(
            page.contains(&format!("'{}'", word.as_str().unwrap())),
            "{word}"
        );
    }
}
