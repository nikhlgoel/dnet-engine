// SPDX-License-Identifier: GPL-3.0-or-later
//! T248 — the four requests about the program's own updates, and the state the service answers with (ADR-0014).

use dnet_ipc::appupdate::{
    decode_app_update, encode_app_update, AppUpdatePhase, AppUpdateState, MESSAGE_MAX,
};
use dnet_ipc::protocol::{decode_request, encode_request, IpcError, Request, RequestClass};
use serde_json::{json, Value};

fn every_request() -> Vec<Request> {
    vec![
        Request::AppUpdateStatus,
        Request::AppUpdateCheck {
            install: false,
            automatic: false,
        },
        Request::AppUpdateCheck {
            install: true,
            automatic: false,
        },
        Request::AppUpdateCheck {
            install: false,
            automatic: true,
        },
        Request::AppUpdateInstall,
        Request::AppUpdateSetAutomatic { enabled: true },
        Request::AppUpdateSetAutomatic { enabled: false },
    ]
}

#[test]
fn t248_every_request_round_trips() {
    for request in every_request() {
        assert_eq!(
            decode_request(&encode_request(&request)),
            Ok(request.clone()),
            "{request:?}"
        );
    }
}

#[test]
fn t248_reading_the_state_is_read_only_and_everything_that_acts_is_the_console_users() {
    assert_eq!(Request::AppUpdateStatus.class(), RequestClass::ReadOnly);
    for request in every_request().into_iter().skip(1) {
        assert_eq!(request.class(), RequestClass::Mutating, "{request:?}");
    }
}

#[test]
fn t248_an_automatic_check_can_never_ask_to_install() {
    let wire =
        json!({ "request": "AppUpdateCheck", "install": true, "automatic": true }).to_string();
    assert!(matches!(
        decode_request(&wire),
        Err(IpcError::InvalidRequest { .. })
    ));
}

#[test]
fn t248_a_check_without_flags_is_a_persons_check_that_does_not_install() {
    assert_eq!(
        decode_request(r#"{"request":"AppUpdateCheck"}"#),
        Ok(Request::AppUpdateCheck {
            install: false,
            automatic: false
        })
    );
}

#[test]
fn t248_no_request_takes_a_field_it_does_not_know_or_a_flag_that_is_not_one() {
    for wire in [
        json!({ "request": "AppUpdateStatus", "url": "https://x.test/" }),
        json!({ "request": "AppUpdateCheck", "version": "9.9.9" }),
        json!({ "request": "AppUpdateCheck", "install": "yes" }),
        json!({ "request": "AppUpdateInstall", "path": "C:\\evil.exe" }),
        json!({ "request": "AppUpdateSetAutomatic" }),
        json!({ "request": "AppUpdateSetAutomatic", "enabled": 1 }),
    ] {
        assert!(
            matches!(
                decode_request(&wire.to_string()),
                Err(IpcError::InvalidRequest { .. })
            ),
            "{wire}"
        );
    }
}

fn ready() -> AppUpdateState {
    AppUpdateState {
        current: "0.3.0".into(),
        latest: Some("0.3.1".into()),
        phase: AppUpdatePhase::Ready,
        percent: None,
        message: None,
        checked_at: Some(1_798_160_400),
        automatic: true,
        at_opening: false,
    }
}

#[test]
fn t248_the_state_goes_over_the_pipe_in_snake_case_and_comes_back_whole() {
    let wire = encode_app_update(&ready());
    let value: Value = serde_json::from_str(&wire).unwrap();
    assert_eq!(
        value,
        json!({
            "current": "0.3.0", "latest": "0.3.1", "phase": "ready", "percent": null,
            "message": null, "checked_at": 1_798_160_400_u64, "automatic": true,
            "at_opening": false
        })
    );
    assert_eq!(decode_app_update(&wire), Ok(ready()));
    let mut opening = ready();
    opening.at_opening = true;
    assert_eq!(decode_app_update(&encode_app_update(&opening)), Ok(opening));
    // An older service says nothing about it: nothing is installed unasked.
    let older = wire.replace("\"at_opening\":false,", "");
    assert_ne!(older, wire);
    assert_eq!(decode_app_update(&older), Ok(ready()));
    let mut downloading = ready();
    downloading.phase = AppUpdatePhase::Downloading;
    downloading.percent = Some(100);
    downloading.message = Some("words".into());
    assert_eq!(
        decode_app_update(&encode_app_update(&downloading)),
        Ok(downloading)
    );
}

#[test]
fn t248_every_phase_has_its_own_word() {
    let words: Vec<&str> = AppUpdatePhase::ALL.iter().map(|p| p.as_str()).collect();
    assert_eq!(
        words,
        [
            "idle",
            "checking",
            "current",
            "downloading",
            "ready",
            "installing",
            "failed"
        ]
    );
}

#[test]
fn t248_a_state_that_is_not_one_is_refused() {
    let good: Value = serde_json::from_str(&encode_app_update(&ready())).unwrap();
    let broken = |key: &str, value: Value| {
        let mut v = good.clone();
        v[key] = value;
        v.to_string()
    };
    for (key, value) in [
        ("current", json!(null)),
        ("current", json!("")),
        ("latest", json!(3)),
        ("latest", json!("x".repeat(65))),
        ("phase", json!("Ready")),
        ("phase", json!("done")),
        ("percent", json!(101)),
        ("percent", json!(-1)),
        ("message", json!("x".repeat(MESSAGE_MAX + 1))),
        ("checked_at", json!("yesterday")),
        ("automatic", json!(null)),
    ] {
        assert!(
            decode_app_update(&broken(key, value.clone())).is_err(),
            "{key} = {value}"
        );
    }
    assert!(decode_app_update("not json").is_err());
    assert!(decode_app_update("{}").is_err());
}
