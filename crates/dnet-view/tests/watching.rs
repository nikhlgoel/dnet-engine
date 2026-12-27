// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — what the tray decides while it watches: when the service is called unanswering, when it may start it, when a
//! dropped connection is worth a Windows notification, and the small flags it keeps for the person.

use dnet_view::drops::{self, DropWatch, Notice, Reading, ASKED_SETTLE_MS, GRACE_MS, SPACING_MS};
use dnet_view::notices::Choice;
use dnet_view::service_watch::ServiceWatch;
use dnet_view::{pages, prefs};
use serde_json::json;

// ---------------------------------------------------------------------- is the service answering

#[test]
fn one_missed_reading_is_not_down_and_two_in_a_row_are() {
    let mut watch = ServiceWatch::default();
    watch.read(true);
    watch.read(false);
    assert!(!watch.is_down());
    watch.read(true);
    watch.read(false);
    assert!(!watch.is_down(), "the count starts again after an answer");
    watch.read(false);
    assert!(watch.is_down());
    watch.read(true);
    assert!(!watch.is_down());
}

#[test]
fn the_window_is_told_each_change_once() {
    let mut watch = ServiceWatch::default();
    watch.read(true);
    assert_eq!(watch.news_for_window(), None);
    watch.read(false);
    assert_eq!(watch.news_for_window(), None);
    watch.read(false);
    assert_eq!(watch.news_for_window(), Some(false));
    watch.read(false);
    assert_eq!(watch.news_for_window(), None);
    watch.read(true);
    assert_eq!(watch.news_for_window(), Some(true));
    assert_eq!(watch.news_for_window(), None);
}

#[test]
fn a_window_that_was_hidden_or_is_new_learns_how_things_stand_now() {
    let mut watch = ServiceWatch::default();
    // Down and up again while nothing was on screen: nothing to tell.
    watch.read(false);
    watch.read(false);
    watch.read(true);
    assert_eq!(watch.news_for_window(), None);
    // Still down when a new window is made: it is told.
    watch.read(false);
    watch.read(false);
    assert_eq!(watch.news_for_window(), Some(false));
    watch.new_window();
    assert_eq!(watch.news_for_window(), Some(false));
}

#[test]
fn the_service_is_started_only_on_opening_and_never_after_it_was_lost() {
    let mut opened_while_stopped = ServiceWatch::default();
    assert!(opened_while_stopped.read(false), "opening the program");
    assert!(!opened_while_stopped.read(false), "once only");

    let mut stopped_later = ServiceWatch::default();
    assert!(!stopped_later.read(true));
    assert!(!stopped_later.read(false), "somebody stopped it");
    assert!(!stopped_later.read(false));
}

// ---------------------------------------------------------------------- the dropped-connection notification

fn connected(watch: &mut DropWatch, now: u64) {
    assert_eq!(watch.read(Reading::Connected, Choice::Warning, now), None);
}

#[test]
fn a_reading_is_made_from_the_view() {
    for (status, reading) in [
        ("Connected", Reading::Connected),
        ("Probing", Reading::Probing),
        ("Failed", Reading::Failed),
        ("Disconnected", Reading::Off),
    ] {
        let view = json!({ "status": status });
        assert_eq!(Reading::of(Some(&view)), Some(reading), "{status}");
    }
    assert_eq!(Reading::of(None), Some(Reading::Unanswered));
    assert_eq!(Reading::of(Some(&json!({ "status": "Odd" }))), None);
}

#[test]
fn a_connection_that_fails_is_told_after_the_grace_and_only_once() {
    for lost in [Reading::Failed, Reading::Off, Reading::Unanswered] {
        let mut watch = DropWatch::default();
        connected(&mut watch, 0);
        assert_eq!(watch.read(lost, Choice::Warning, 1_000), None);
        assert_eq!(
            watch.read(lost, Choice::Warning, 1_000 + GRACE_MS - 1),
            None
        );
        assert_eq!(
            watch.read(lost, Choice::Warning, 1_000 + GRACE_MS),
            Some(Notice::Dropped(lost))
        );
        assert_eq!(
            watch.read(lost, Choice::Warning, 1_000 + 10 * GRACE_MS),
            None
        );
    }
}

#[test]
fn a_reconnect_within_the_grace_is_quiet() {
    let mut watch = DropWatch::default();
    connected(&mut watch, 0);
    assert_eq!(watch.read(Reading::Failed, Choice::Warning, 1_000), None);
    assert_eq!(watch.read(Reading::Probing, Choice::Warning, 3_000), None);
    connected(&mut watch, 5_000);
    // And the clock starts again for the next loss.
    assert_eq!(watch.read(Reading::Failed, Choice::Warning, 60_000), None);
}

#[test]
fn looking_for_a_way_back_is_not_yet_a_loss() {
    let mut watch = DropWatch::default();
    connected(&mut watch, 0);
    assert_eq!(watch.read(Reading::Probing, Choice::Warning, 1_000), None);
    assert_eq!(watch.read(Reading::Probing, Choice::Warning, 90_000), None);
    assert_eq!(
        watch.read(Reading::Failed, Choice::Warning, 91_000),
        Some(Notice::Dropped(Reading::Failed))
    );
}

#[test]
fn never_connected_means_nothing_to_lose() {
    let mut watch = DropWatch::default();
    assert_eq!(watch.read(Reading::Failed, Choice::Warning, 0), None);
    assert_eq!(watch.read(Reading::Failed, Choice::Warning, 60_000), None);
}

#[test]
fn what_the_person_asked_for_is_not_a_drop_even_if_a_late_reading_still_says_connected() {
    let mut watch = DropWatch::default();
    connected(&mut watch, 0);
    watch.asked_off(1_000);
    // The service has accepted the request and not yet taken the tunnel down.
    connected(&mut watch, 1_500);
    assert_eq!(watch.read(Reading::Off, Choice::Warning, 3_000), None);
    assert_eq!(watch.read(Reading::Off, Choice::Warning, 60_000), None);
    // Connected again later: watched again.
    connected(&mut watch, 1_000 + ASKED_SETTLE_MS);
    assert_eq!(watch.read(Reading::Failed, Choice::Warning, 50_000), None);
    assert!(watch
        .read(Reading::Failed, Choice::Warning, 50_000 + GRACE_MS)
        .is_some());
}

#[test]
fn asking_to_connect_again_watches_at_once() {
    let mut watch = DropWatch::default();
    connected(&mut watch, 0);
    watch.asked_off(1_000);
    watch.asked_on();
    connected(&mut watch, 2_000);
    assert_eq!(watch.read(Reading::Failed, Choice::Warning, 3_000), None);
    assert!(watch
        .read(Reading::Failed, Choice::Warning, 3_000 + GRACE_MS)
        .is_some());
}

#[test]
fn coming_back_after_a_told_drop_is_said_once() {
    let mut watch = DropWatch::default();
    connected(&mut watch, 0);
    watch.read(Reading::Failed, Choice::Warning, 1_000);
    watch.read(Reading::Failed, Choice::Warning, 1_000 + GRACE_MS);
    assert_eq!(
        watch.read(Reading::Connected, Choice::Warning, 40_000),
        Some(Notice::Back)
    );
    connected(&mut watch, 42_000);
}

#[test]
fn drops_are_not_told_more_often_than_the_spacing_and_one_that_waits_is_not_lost() {
    let mut watch = DropWatch::default();
    connected(&mut watch, 0);
    watch.read(Reading::Failed, Choice::Warning, 0);
    assert!(watch
        .read(Reading::Failed, Choice::Warning, GRACE_MS)
        .is_some());
    watch.read(Reading::Connected, Choice::Warning, 20_000);
    watch.read(Reading::Failed, Choice::Warning, 30_000);
    assert_eq!(watch.read(Reading::Failed, Choice::Warning, 45_000), None);
    assert!(watch
        .read(Reading::Failed, Choice::Warning, GRACE_MS + SPACING_MS)
        .is_some());
}

#[test]
fn notices_turned_off_say_nothing_and_the_other_levels_say_it() {
    let mut off = DropWatch::default();
    off.read(Reading::Connected, Choice::Off, 0);
    off.read(Reading::Failed, Choice::Off, 0);
    assert_eq!(off.read(Reading::Failed, Choice::Off, GRACE_MS), None);
    // Turning notices on later does not replay it.
    assert_eq!(
        off.read(Reading::Failed, Choice::Warning, 3 * GRACE_MS),
        None
    );

    for choice in [Choice::Critical, Choice::Warning, Choice::Notice] {
        let mut watch = DropWatch::default();
        watch.read(Reading::Connected, choice, 0);
        watch.read(Reading::Failed, choice, 0);
        assert!(watch.read(Reading::Failed, choice, GRACE_MS).is_some());
    }
}

#[test]
fn the_words_say_when_the_kill_switch_is_why_there_is_no_internet() {
    let blocked = drops::toast(Notice::Dropped(Reading::Failed), Some(true));
    assert!(blocked.body.contains("kill switch"), "{}", blocked.body);
    for guard in [Some(false), None] {
        let open = drops::toast(Notice::Dropped(Reading::Failed), guard);
        assert!(!open.body.contains("kill switch"), "{}", open.body);
        assert!(open.body.contains("may not be protected"), "{}", open.body);
    }
    let down = drops::toast(Notice::Dropped(Reading::Unanswered), None);
    assert!(down.body.contains("background service"), "{}", down.body);
    let back = drops::toast(Notice::Back, None);
    assert!(back.title.contains("connected again"), "{}", back.title);
}

// ---------------------------------------------------------------------- flags and pages

fn folder(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("dnet-view-prefs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn start_at_sign_in_is_on_until_the_person_turns_it_off() {
    let dir = folder("autostart");
    assert!(prefs::autostart(&dir));
    prefs::set_autostart(&dir, false).unwrap();
    assert!(!prefs::autostart(&dir));
    prefs::set_autostart(&dir, true).unwrap();
    assert!(prefs::autostart(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_the_sign_in_start_obeys_that_choice() {
    assert!(prefs::starts(false, false), "a start by hand always runs");
    assert!(prefs::starts(false, true));
    assert!(prefs::starts(true, true));
    assert!(!prefs::starts(true, false));
}

#[test]
fn the_notice_is_not_accepted_until_the_window_says_so() {
    let dir = folder("ack");
    assert!(!prefs::acknowledged(&dir));
    prefs::set_acknowledged(&dir).unwrap();
    assert!(prefs::acknowledged(&dir));
    // A damaged file is not an acceptance.
    std::fs::write(dir.join("acknowledged.json"), "nonsense").unwrap();
    assert!(!prefs::acknowledged(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_the_three_named_pages_can_be_opened() {
    assert_eq!(
        pages::url("help"),
        Some("https://github.com/nikhlgoel/dnet-engine/issues")
    );
    assert_eq!(
        pages::url("releases"),
        Some("https://github.com/nikhlgoel/dnet-engine/releases")
    );
    assert_eq!(
        pages::url("readme"),
        Some("https://github.com/nikhlgoel/dnet-engine#readme")
    );
    for other in ["", "Help", "https://example.com", "help "] {
        assert_eq!(pages::url(other), None, "{other:?}");
    }
}
