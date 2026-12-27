// SPDX-License-Identifier: GPL-3.0-or-later
//! T248 — the window's four update commands, the state it is sent, and what the tray does about it.

mod support;

use std::time::Duration;

use dnet_ipc::appupdate::{encode_app_update, AppUpdatePhase, AppUpdateState};
use dnet_ipc::client::ClientError;
use dnet_ipc::protocol::Request;
use dnet_view::app_update::{
    next_look, view, UpdateWatch, CHECK_EVERY, OPENING_LASTS, RETRY_EVERY,
};
use dnet_view::Bridge;
use serde_json::{json, Value};
use support::*;

/// The golden state both sides test against (`apps/dnet-tray/tests/update.test.ts` reads the same file).
const GOLDEN: &str = include_str!("fixtures/app-update.json");

fn state(phase: AppUpdatePhase, latest: Option<&str>) -> AppUpdateState {
    AppUpdateState {
        current: "0.3.0".into(),
        latest: latest.map(str::to_owned),
        phase,
        percent: None,
        message: None,
        checked_at: Some(1_798_160_400),
        automatic: true,
        at_opening: false,
    }
}

/// A service that answers the update requests as the real one writes them.
fn service(of: AppUpdateState) -> FakeLink {
    FakeLink::new(move |request| match request {
        Request::AppUpdateStatus | Request::AppUpdateCheck { .. } => {
            done(serde_json::from_str(&encode_app_update(&of)).unwrap())
        }
        Request::AppUpdateInstall => done(json!({ "accepted": true })),
        Request::AppUpdateSetAutomatic { .. } => done(json!({ "applied": true })),
        other => panic!("unexpected {other:?}"),
    })
}

#[tokio::test]
async fn t248_the_state_reaches_the_window_in_the_agreed_shape() {
    let out = Bridge::new(service(state(AppUpdatePhase::Ready, Some("0.3.1"))))
        .app_update()
        .await;
    assert_eq!(out["ok"], json!(true));
    let golden: Value = serde_json::from_str(GOLDEN).unwrap();
    assert_eq!(out["update"], golden);
}

#[tokio::test]
async fn t248_only_a_check_that_asks_to_install_is_a_persons_own() {
    let link = service(state(AppUpdatePhase::Checking, None));
    let seen = link.seen.clone();
    let bridge = Bridge::new(link);
    assert_eq!(bridge.check_app_update(false).await["ok"], json!(true));
    let out = bridge.check_app_update(true).await;
    assert_eq!(out["update"]["phase"], json!("checking"));
    assert_eq!(bridge.install_app_update().await, json!({ "ok": true }));
    assert_eq!(
        bridge.set_automatic_updates(false).await,
        json!({ "ok": true })
    );
    assert_eq!(
        *seen.lock().unwrap(),
        [
            // The window's own check when it opens: quiet, and at most hourly.
            Request::AppUpdateCheck {
                install: false,
                automatic: true
            },
            Request::AppUpdateCheck {
                install: true,
                automatic: false
            },
            Request::AppUpdateInstall,
            Request::AppUpdateSetAutomatic { enabled: false },
        ]
    );
}

#[tokio::test]
async fn t248_a_refusal_keeps_the_services_words_under_detail() {
    let link = FakeLink::new(|_| refusal("InvalidRequest", "unknown request `AppUpdateStatus`"));
    let bridge = Bridge::new(link);
    for out in [
        bridge.app_update().await,
        bridge.check_app_update(true).await,
        bridge.install_app_update().await,
        bridge.set_automatic_updates(true).await,
    ] {
        assert_eq!(
            out,
            json!({ "ok": false, "detail": "unknown request `AppUpdateStatus`", "code": "Refused" })
        );
    }
    let away = Bridge::new(FakeLink::new(|_| {
        Err(ClientError::Unreachable(
            "the service is not running".into(),
        ))
    }));
    let out = away.app_update().await;
    assert_eq!(out["code"], json!("ServiceBusy"));
    assert_eq!(out["detail"], json!("the service is not running"));
}

#[tokio::test]
async fn t248_a_reply_that_is_not_a_state_is_not_passed_on() {
    let link = FakeLink::new(|_| done(json!({ "phase": "ready", "latest": "9.9.9" })));
    let out = Bridge::new(link).app_update().await;
    assert_eq!(out["ok"], json!(false));
    assert!(out.get("update").is_none());
    assert!(!out["detail"].as_str().unwrap().contains("9.9.9"));
}

#[test]
fn t248_every_word_from_the_service_is_cleaned() {
    let mut hostile = state(AppUpdatePhase::Failed, Some("9\u{202e}9"));
    hostile.message = Some("bad\u{7}news".into());
    hostile.current = "0\u{202e}".into();
    let out = view(&hostile);
    assert_eq!(out["message"], json!("bad?news"));
    assert_eq!(out["latest"], json!("9?9"));
    assert_eq!(out["current"], json!("0?"));
}

// ---------------------------------------------------------------------- the tray

#[test]
fn t248_the_tray_offers_to_restart_only_when_an_update_is_ready_and_says_so_once() {
    let mut watch = UpdateWatch::default();
    for phase in [
        AppUpdatePhase::Idle,
        AppUpdatePhase::Checking,
        AppUpdatePhase::Downloading,
        AppUpdatePhase::Current,
        AppUpdatePhase::Failed,
        AppUpdatePhase::Installing,
    ] {
        let seen = watch.see(Some(&state(phase, Some("0.3.1"))));
        assert!(!seen.ready && seen.toast.is_none(), "{phase:?}");
    }
    let first = watch.see(Some(&state(AppUpdatePhase::Ready, Some("0.3.1"))));
    assert!(first.ready);
    let toast = first.toast.expect("told once");
    assert!(toast.body.contains("0.3.1"), "{}", toast.body);
    assert!(toast.body.contains("Restart to update"), "{}", toast.body);

    assert!(watch
        .see(Some(&state(AppUpdatePhase::Ready, Some("0.3.1"))))
        .toast
        .is_none());
    // Looked for again and still the same one.
    watch.see(Some(&state(AppUpdatePhase::Checking, Some("0.3.1"))));
    assert!(watch
        .see(Some(&state(AppUpdatePhase::Ready, Some("0.3.1"))))
        .toast
        .is_none());
    // A newer one is news.
    assert!(watch
        .see(Some(&state(AppUpdatePhase::Ready, Some("0.3.2"))))
        .toast
        .is_some());
    // A service that does not answer offers nothing.
    let gone = watch.see(None);
    assert!(!gone.ready && gone.view.is_none() && !gone.unsent);
}

#[test]
fn t248_the_window_is_sent_the_state_when_it_differs_from_what_it_was_last_sent() {
    let mut watch = UpdateWatch::default();
    let ready = state(AppUpdatePhase::Ready, Some("0.3.1"));
    let first = watch.see(Some(&ready));
    assert!(first.unsent);
    assert_eq!(first.view, Some(view(&ready)));
    // The window was hidden, so nothing was sent: it is still owed.
    assert!(watch.see(Some(&ready)).unsent);
    watch.sent();
    assert!(!watch.see(Some(&ready)).unsent);
    assert!(
        watch
            .see(Some(&state(AppUpdatePhase::Installing, Some("0.3.1"))))
            .unsent
    );
}

#[test]
fn t248_a_check_is_due_at_start_and_twelve_hours_after_one_was_taken() {
    assert_eq!(CHECK_EVERY, Duration::from_secs(12 * 3600));
    let every = 12 * 3600 * 1000;
    let mut watch = UpdateWatch::default();
    assert!(watch.check_due(5));
    // The service was not there yet: ask again at the next look.
    watch.checked(
        &json!({ "ok": false, "code": "ServiceBusy", "detail": "not running" }),
        5,
    );
    assert!(watch.check_due(6));
    watch.checked(&json!({ "ok": true }), 10);
    assert!(!watch.check_due(10 + every - 1));
    assert!(watch.check_due(10 + every));
    // An older service refuses the request: asking again every half minute would not change that.
    watch.checked(
        &json!({ "ok": false, "code": "Refused", "detail": "unknown request" }),
        20,
    );
    assert!(!watch.check_due(21));
    // A clock set back does not stop the checks.
    assert!(watch.check_due(1));
}

#[test]
fn t248_something_under_way_is_looked_at_often() {
    for phase in [
        AppUpdatePhase::Checking,
        AppUpdatePhase::Downloading,
        AppUpdatePhase::Installing,
    ] {
        assert_eq!(next_look(Some(phase)), Duration::from_secs(1), "{phase:?}");
    }
    for phase in [
        Some(AppUpdatePhase::Idle),
        Some(AppUpdatePhase::Ready),
        Some(AppUpdatePhase::Current),
        Some(AppUpdatePhase::Failed),
        None,
    ] {
        assert_eq!(next_look(phase), Duration::from_secs(30), "{phase:?}");
    }
}

#[test]
fn t248_no_word_shown_names_what_is_inside() {
    let toast = UpdateWatch::default()
        .see(Some(&state(AppUpdatePhase::Ready, Some("0.3.1"))))
        .toast
        .unwrap();
    let all = format!(
        "{} {} {}",
        toast.title,
        toast.body,
        dnet_view::app_update::RESTART_ITEM
    )
    .to_lowercase();
    // Put together here, so that the names themselves are not written in this file (lint-branding).
    for parts in [
        ["wire", "guard"],
        ["win", "tun"],
        ["sing", "-box"],
        ["sing", "box"],
    ] {
        assert!(!all.contains(&parts.concat()), "{all}");
    }
}

// ------------------------------------------------------------------ at opening, and after a failed check

fn openable() -> AppUpdateState {
    AppUpdateState {
        at_opening: true,
        ..state(AppUpdatePhase::Ready, Some("0.3.1"))
    }
}

#[test]
fn t248_an_app_that_is_opening_installs_what_is_ready_once() {
    let mut watch = UpdateWatch::default();
    // Ready, but nobody is opening anything: it is offered, not installed.
    assert!(!watch.install_now(Some(&openable()), 1_000));

    watch.opened(10_000);
    assert!(!watch.install_now(Some(&state(AppUpdatePhase::Ready, Some("0.3.1"))), 11_000));
    assert!(!watch.install_now(None, 11_000));
    assert!(watch.install_now(Some(&openable()), 12_000));
    assert!(!watch.install_now(Some(&openable()), 13_000), "asked once");

    // A download that ends long after the person started using the app does not restart it under them.
    watch.opened(100_000);
    let late = 100_000 + u64::try_from(OPENING_LASTS.as_millis()).unwrap() + 1;
    assert!(!watch.install_now(Some(&openable()), late));
}

#[test]
fn t248_a_check_that_did_not_get_through_is_asked_for_again_soon() {
    let retry = u64::try_from(RETRY_EVERY.as_millis()).unwrap();
    let now = 1_798_160_400_000_u64;
    let mut watch = UpdateWatch::default();
    watch.checked(&json!({ "ok": true }), now);
    // The service has never managed a check: the line was down when the app started.
    let mut never = state(AppUpdatePhase::Idle, None);
    never.checked_at = None;
    watch.see(Some(&never));
    assert!(!watch.check_due(now + retry - 1));
    assert!(watch.check_due(now + retry));

    // Once one got through, the ordinary rhythm.
    let mut done = state(AppUpdatePhase::Current, Some("0.3.0"));
    done.checked_at = Some(now / 1000);
    watch.see(Some(&done));
    assert!(!watch.check_due(now + retry));

    // Turned off, there is nothing to retry.
    never.automatic = false;
    watch.see(Some(&never));
    assert!(!watch.check_due(now + retry));
}
