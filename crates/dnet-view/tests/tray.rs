// SPDX-License-Identifier: GPL-3.0-or-later
//! The tray menu's words, for every state the window can be in, read from the same fixtures the window is tested
//! with: what the tray says is what the window says (ADR-0007 R1).

use std::path::PathBuf;

use dnet_view::tray::{text, Control, Lamp};
use serde_json::{json, Value};

fn fixture(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(format!("{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn connected_offers_to_turn_off() {
    let t = text(Some(&fixture("snapshot-connected")));
    assert_eq!(t.state, "Connected");
    assert_eq!(
        (t.control.as_str(), t.action),
        ("Disconnect", Control::Disconnect)
    );
}

#[test]
fn a_slow_connection_says_so_in_the_menu_too() {
    let t = text(Some(&fixture("snapshot-degraded")));
    assert_eq!(t.state, "Connected, but slow");
    assert_eq!(t.action, Control::Disconnect);
}

#[test]
fn disconnected_offers_to_stabilize() {
    let t = text(Some(&fixture("snapshot-disconnected")));
    assert_eq!(t.state, "Not connected");
    assert_eq!(
        (t.control.as_str(), t.action),
        ("Connect", Control::Connect)
    );
}

#[test]
fn probing_has_nothing_to_press() {
    let t = text(Some(&json!({ "status": "Probing" })));
    assert_eq!(t.state, "Finding a way through");
    assert_eq!(
        (t.control.as_str(), t.action),
        ("Connecting…", Control::None)
    );
}

#[test]
fn a_failure_is_named_by_its_own_title_and_can_be_retried() {
    let view = fixture("snapshot-failed-noendpointreachable");
    let t = text(Some(&view));
    assert_eq!(t.state, view["failure"]["title"].as_str().unwrap());
    assert_eq!(t.action, Control::Connect);
}

#[test]
fn a_long_or_hostile_title_is_bounded_and_cleaned() {
    let view = json!({ "status": "Failed", "failure": { "title": format!("bad\u{202e}{}", "x".repeat(200)) } });
    let t = text(Some(&view));
    assert!(t.state.starts_with("bad?x"), "{}", t.state);
    assert_eq!(t.state.chars().count(), 81);
}

#[test]
fn no_answer_and_an_unreadable_answer_are_not_called_not_connected() {
    for t in [
        text(None),
        text(Some(&json!({ "status": "Wobbling" }))),
        text(Some(&json!({}))),
    ] {
        assert_eq!(t.state, "The background service did not answer.");
    }
}

/// T214: when the service does not answer, the one control is to start it; an answer that cannot be read is not
/// "the service is down", so nothing is offered for it.
#[test]
fn no_answer_offers_to_start_the_service_and_an_unreadable_one_offers_nothing() {
    let t = text(None);
    assert_eq!(
        (t.control.as_str(), t.action),
        ("Start DNet Engine", Control::StartService)
    );
    for odd in [json!({ "status": "Wobbling" }), json!({})] {
        assert_eq!(text(Some(&odd)).action, Control::None);
    }
}

#[test]
fn the_menu_always_offers_open_close_and_quitting_completely_and_each_says_what_it_does() {
    for t in [
        text(None),
        text(Some(&fixture("snapshot-connected"))),
        text(Some(&json!({ "status": "Probing" }))),
    ] {
        assert_eq!(t.open, "Open DNet Engine");
        assert_eq!(t.quit, "Close (stay connected)");
        assert_eq!(t.quit_all, "Quit completely (back to my normal network)");
    }
}

/// The tray icon shows the state by shape, and the picture follows the same view-model as the words.
#[test]
fn every_state_has_its_own_picture() {
    assert_eq!(text(Some(&fixture("snapshot-connected"))).lamp, Lamp::Ok);
    assert_eq!(text(Some(&fixture("snapshot-degraded"))).lamp, Lamp::Warn);
    assert_eq!(
        text(Some(&fixture("snapshot-disconnected"))).lamp,
        Lamp::Off
    );
    assert_eq!(
        text(Some(&json!({ "status": "Probing" }))).lamp,
        Lamp::Probe
    );
    assert_eq!(
        text(Some(&fixture("snapshot-failed-noendpointreachable"))).lamp,
        Lamp::Fail
    );
}

#[test]
fn no_answer_and_an_unreadable_answer_show_the_crossed_doorway_not_an_empty_one() {
    for t in [
        text(None),
        text(Some(&json!({ "status": "Wobbling" }))),
        text(Some(&json!({}))),
    ] {
        assert_eq!(t.lamp, Lamp::Down);
    }
}

/// T219: the menu says which version this is, so that an upgrade can be seen in the one place that is always on screen.
#[test]
fn the_menu_names_the_version_in_every_state() {
    for t in [
        text(None),
        text(Some(&fixture("snapshot-connected"))),
        text(Some(&fixture("snapshot-disconnected"))),
        text(Some(&json!({ "status": "Probing" }))),
        text(Some(&json!({ "status": "Wobbling" }))),
    ] {
        assert_eq!(t.title, format!("DNet Engine {}", dnet_view::tray::VERSION));
        assert!(
            t.tooltip.contains(dnet_view::tray::VERSION),
            "{}",
            t.tooltip
        );
    }
    // The version is the build's, in the form 1.2.3: nothing else could ever be put on that line.
    assert_eq!(dnet_view::tray::VERSION.split('.').count(), 3);
}

/// The line under the state is the facts of it: the method, the server and how long, from the same view-model.
#[test]
fn a_live_connection_says_how_it_is_carried_and_for_how_long() {
    let t = text(Some(&fixture("snapshot-connected")));
    assert_eq!(t.detail, "Hysteria 2 · oracle-mumbai · 3 h 12 min");
    assert!(t
        .tooltip
        .ends_with("Hysteria 2 · oracle-mumbai · 3 h 12 min"));
    let slow = text(Some(&fixture("snapshot-degraded")));
    assert!(slow.detail.starts_with("Hysteria 2"), "{}", slow.detail);
}

#[test]
fn a_connection_with_no_facts_still_has_a_line_and_never_an_empty_one() {
    let t = text(Some(&json!({ "status": "Connected" })));
    assert_eq!(t.state, "Connected");
    assert!(!t.detail.is_empty());
}

#[test]
fn a_hostile_server_name_is_cleaned_and_bounded_in_the_facts() {
    let mut view = fixture("snapshot-connected");
    view["activeEndpoint"]["label"] = json!(format!("evil\u{202e}\n{}", "x".repeat(500)));
    let t = text(Some(&view));
    assert!(t.detail.chars().count() < 100, "{}", t.detail);
    assert!(!t.detail.contains('\u{202e}') && !t.detail.contains('\n'));
    assert!(t.tooltip.chars().count() <= 120, "{}", t.tooltip);
}

#[test]
fn every_other_state_says_what_to_do_next() {
    assert_eq!(
        text(Some(&fixture("snapshot-disconnected"))).detail,
        "Your normal network is in use"
    );
    assert_eq!(
        text(Some(&json!({ "status": "Probing" }))).detail,
        "Trying the best way through"
    );
    assert_eq!(
        text(Some(&fixture("snapshot-failed-noendpointreachable"))).detail,
        "Choose Connect to try again"
    );
    assert_eq!(text(None).detail, "Choose Start to bring it back");
    assert_eq!(
        text(Some(&json!({ "status": "Wobbling" }))).detail,
        "The service's answer could not be read"
    );
}

#[test]
fn a_length_of_time_is_said_the_way_a_person_says_it() {
    use dnet_view::tray::duration;
    assert_eq!(duration(0), "0 s");
    assert_eq!(duration(59), "59 s");
    assert_eq!(duration(60), "1 min");
    assert_eq!(duration(3599), "59 min");
    assert_eq!(duration(3600), "1 h 00 min");
    assert_eq!(duration(3600 + 5 * 60 + 59), "1 h 05 min");
    assert_eq!(duration(86_400 * 2), "48 h 00 min");
}
