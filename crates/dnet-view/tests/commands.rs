// SPDX-License-Identifier: GPL-3.0-or-later
//! What each command sends to the service, and what the window is told of the answer.

mod support;

use dnet_ipc::client::ClientError;
use dnet_ipc::protocol::Request;
use dnet_view::Bridge;
use serde_json::{json, Value};
use support::*;

const ENDPOINT: &str = "5b1f0c1e-8a43-4c51-9a79-0f6d1a9c2f10";

fn echo_ok(extra: Value) -> FakeLink {
    FakeLink::new(move |_| done(extra.clone()))
}

// ---------------------------------------------------------------------- the one control

#[tokio::test]
async fn turning_on_asks_the_service_to_choose_and_claims_no_consent() {
    let link = echo_ok(json!({ "accepted": true }));
    let seen = link.seen.clone();
    let out = Bridge::new(link).stabilize(true, false).await;
    assert_eq!(out, json!({ "ok": true }));
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Request::Connect {
            acknowledge_tier2: false,
            profile: None,
            endpoint: None
        }]
    );
}

#[tokio::test]
async fn consent_is_sent_only_when_the_person_gave_it() {
    let link = echo_ok(json!({}));
    let seen = link.seen.clone();
    Bridge::new(link).stabilize(true, true).await;
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Request::Connect {
            acknowledge_tier2: true,
            profile: None,
            endpoint: None
        }]
    );
}

#[tokio::test]
async fn turning_off_is_a_disconnect() {
    let link = echo_ok(json!({}));
    let seen = link.seen.clone();
    assert_eq!(
        Bridge::new(link).stabilize(false, false).await,
        json!({ "ok": true })
    );
    assert_eq!(*seen.lock().unwrap(), vec![Request::Disconnect]);
}

#[tokio::test]
async fn a_tier_two_method_is_refused_until_the_person_agrees() {
    let link = FakeLink::new(|_| {
        refusal(
            "TierDowngradeRequiresConsent",
            "a method that breaks connections would be used",
        )
    });
    let out = Bridge::new(link).stabilize(true, false).await;
    assert_eq!(out["ok"], json!(false));
    assert_eq!(out["code"], json!("TierConsentRequired"));
    assert_eq!(
        out["reason"],
        json!("a method that breaks connections would be used")
    );
}

#[tokio::test]
async fn each_refusal_keeps_its_code_and_the_services_own_words() {
    for (wire, window) in [
        ("ServiceBusy", "ServiceBusy"),
        ("NotConnected", "NotConnected"),
        ("InvalidRequest", "Refused"),
        ("Unauthorized", "Refused"),
        ("InternalError", "Refused"),
        ("ApprovalRequired", "ApprovalRequired"),
    ] {
        let link = FakeLink::new(move |_| refusal(wire, "the reason in the service's words"));
        let out = Bridge::new(link).stabilize(true, false).await;
        assert_eq!(out["code"], json!(window), "{wire}");
        assert_eq!(out["reason"], json!("the reason in the service's words"));
    }
}

/// A change that waits for approval is shown to the person whole, with the command that approves it:
/// even with the longest label and address the service lets through, nothing is cut.
#[tokio::test]
async fn a_change_that_waits_for_approval_is_shown_whole() {
    let longest = "a".repeat(67);
    let held = dnet_ipc::protocol::IpcError::ApprovalRequired {
        id: "a1b2c3d4".into(),
        what: format!("Adding the server \"{longest}\" at {longest} made by the setup guide"),
    }
    .to_string();
    assert!(held.chars().count() <= 400, "{}", held.chars().count());
    let wording = held.clone();
    let link = FakeLink::new(move |_| refusal("ApprovalRequired", &wording));
    let out = Bridge::new(link).stabilize(true, false).await;
    // Its own code, so the window can say "waiting for your approval" instead of showing a refusal (T160 a).
    assert_eq!(out["code"], json!("ApprovalRequired"));
    assert_eq!(out["reason"], json!(held));
    assert!(out["reason"]
        .as_str()
        .unwrap()
        .contains("dnetctl approve a1b2c3d4"));
}

#[tokio::test]
async fn a_refusal_with_no_reason_still_says_something() {
    let link = FakeLink::new(|_| refusal("InternalError", ""));
    let out = Bridge::new(link).stabilize(true, false).await;
    assert_eq!(
        out["reason"],
        json!("The service declined, and gave no reason.")
    );
}

#[tokio::test]
async fn a_service_that_is_not_there_says_so_in_the_clients_own_words() {
    let link = FakeLink::new(|_| {
        Err(ClientError::Unreachable(
            "the DNet Engine service is not running".into(),
        ))
    });
    let out = Bridge::new(link).stabilize(true, false).await;
    assert_eq!(
        out,
        json!({ "ok": false, "reason": "the DNet Engine service is not running", "code": "ServiceBusy" })
    );
}

#[tokio::test]
async fn a_reason_is_cleaned_and_bounded_before_it_reaches_the_web_view() {
    let hostile = format!("pay\u{202e}load\u{7}{}", "x".repeat(1000));
    let link = FakeLink::new(move |_| refusal("InternalError", &hostile));
    let out = Bridge::new(link).stabilize(true, false).await;
    let reason = out["reason"].as_str().unwrap();
    assert!(reason.starts_with("pay?load?x"), "{reason}");
    assert_eq!(
        reason.chars().count(),
        401,
        "400 characters and an ellipsis"
    );
    assert!(reason.ends_with('…'));
}

// ---------------------------------------------------------------------- endpoints

#[tokio::test]
async fn adding_an_endpoint_sends_it_and_returns_only_its_id() {
    let link = echo_ok(json!({ "endpoint": ENDPOINT }));
    let seen = link.seen.clone();
    let out = Bridge::new(link)
        .add_endpoint("home", "203.0.113.9", &credentials_text())
        .await;
    assert_eq!(out, json!({ "ok": true, "id": ENDPOINT }));
    let requests = seen.lock().unwrap();
    assert!(
        matches!(requests.as_slice(), [Request::AddEndpoint(new)] if new.label() == "home" && new.host() == "203.0.113.9")
    );
}

#[tokio::test]
async fn a_byte_order_mark_from_a_windows_editor_is_tolerated() {
    let link = echo_ok(json!({ "endpoint": ENDPOINT }));
    let text = format!("\u{feff}{}", credentials_text());
    assert_eq!(
        Bridge::new(link)
            .add_endpoint("home", "203.0.113.9", &text)
            .await["ok"],
        json!(true)
    );
}

#[tokio::test]
async fn a_mistake_is_caught_before_anything_is_sent() {
    let cases = [
        ("an empty label", "", "203.0.113.9", credentials_text()),
        (
            "a label with an accent",
            "café",
            "203.0.113.9",
            credentials_text(),
        ),
        (
            "a host with a scheme",
            "home",
            "https://203.0.113.9",
            credentials_text(),
        ),
        (
            "a host with a port",
            "home",
            "203.0.113.9:443",
            credentials_text(),
        ),
        (
            "the unspecified address",
            "home",
            "0.0.0.0",
            credentials_text(),
        ),
        (
            "not JSON",
            "home",
            "203.0.113.9",
            "this is not json".to_owned(),
        ),
        (
            "a file that is no credentials",
            "home",
            "203.0.113.9",
            "{}".to_owned(),
        ),
        ("too large", "home", "203.0.113.9", " ".repeat(20_000)),
    ];
    for (what, label, host, credentials) in cases {
        let link = FakeLink::new(|_| panic!("nothing may be sent"));
        let out = Bridge::new(link)
            .add_endpoint(label, host, &credentials)
            .await;
        assert_eq!(out["ok"], json!(false), "{what}");
        assert_eq!(out["code"], json!("Refused"), "{what}");
    }
}

#[tokio::test]
async fn what_went_wrong_is_named_but_the_file_is_never_repeated() {
    let link = FakeLink::new(|_| panic!("nothing may be sent"));
    let bad = format!("{{\"version\":1,\"reality\":\"{SENTINEL_UUID}\"}}");
    let out = Bridge::new(link)
        .add_endpoint("home", "203.0.113.9", &bad)
        .await;
    assert!(!out.to_string().contains(SENTINEL_UUID), "{out}");
}

#[tokio::test]
async fn the_credentials_never_come_back() {
    let link = echo_ok(json!({ "endpoint": ENDPOINT }));
    let out = Bridge::new(link)
        .add_endpoint("home", "203.0.113.9", &credentials_text())
        .await;
    assert!(!out.to_string().contains(SENTINEL_UUID), "{out}");
}

#[tokio::test]
async fn an_answer_that_does_not_say_which_endpoint_is_not_success() {
    let link = echo_ok(json!({}));
    let out = Bridge::new(link)
        .add_endpoint("home", "203.0.113.9", &credentials_text())
        .await;
    assert_eq!(out["ok"], json!(false));
}

#[tokio::test]
async fn removing_and_switching_name_the_endpoint_by_the_services_own_grammar() {
    let link = echo_ok(json!({ "applied": true }));
    let seen = link.seen.clone();
    let bridge = Bridge::new(link);
    assert_eq!(
        bridge.remove_endpoint(ENDPOINT).await,
        json!({ "ok": true })
    );
    assert_eq!(
        bridge.set_endpoint_enabled(ENDPOINT, false).await,
        json!({ "ok": true })
    );
    let requests = seen.lock().unwrap();
    assert!(matches!(requests[0], Request::RemoveEndpoint { .. }));
    assert!(matches!(
        requests[1],
        Request::SetEndpointEnabled { enabled: false, .. }
    ));
}

#[tokio::test]
async fn an_id_that_is_not_an_id_is_refused_without_asking() {
    for bad in [
        "",
        "not-a-uuid",
        "../../etc",
        "5b1f0c1e-8a43-4c51-9a79-0f6d1a9c2f10; drop",
    ] {
        let link = FakeLink::new(|_| panic!("nothing may be sent"));
        let out = Bridge::new(link).remove_endpoint(bad).await;
        assert_eq!(out["ok"], json!(false), "{bad:?}");
    }
}

#[tokio::test]
async fn a_change_the_service_did_not_confirm_is_not_reported_as_made() {
    let link = echo_ok(json!({ "applied": false }));
    assert_eq!(
        Bridge::new(link).remove_endpoint(ENDPOINT).await["ok"],
        json!(false)
    );
    let link = echo_ok(json!({}));
    assert_eq!(
        Bridge::new(link).set_endpoint_enabled(ENDPOINT, true).await["ok"],
        json!(false)
    );
}

#[tokio::test]
async fn changing_endpoints_while_connected_shows_the_services_reason() {
    let link = FakeLink::new(|_| refusal("InvalidRequest", "disconnect before changing endpoints"));
    let out = Bridge::new(link).remove_endpoint(ENDPOINT).await;
    assert_eq!(out["reason"], json!("disconnect before changing endpoints"));
}

// ---------------------------------------------------------------------- encrypted name lookups

#[tokio::test]
async fn blocking_needs_no_consent_and_says_nothing_more() {
    let link = echo_ok(json!({ "block": true }));
    let seen = link.seen.clone();
    assert_eq!(
        Bridge::new(link).set_encrypted_dns(true).await,
        json!({ "ok": true })
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Request::SetEncryptedDnsHandling { block: true }]
    );
}

#[tokio::test]
async fn opting_out_returns_what_it_costs_in_the_services_words() {
    let link = echo_ok(
        json!({ "block": false, "consequence": "Rules for sites will not apply to those programs." }),
    );
    let out = Bridge::new(link).set_encrypted_dns(false).await;
    assert_eq!(
        out,
        json!({ "ok": true, "consequence": "Rules for sites will not apply to those programs." })
    );
}

#[tokio::test]
async fn the_ad_blocking_switch_sends_the_choice_and_believes_only_an_echo_of_it() {
    let link = echo_ok(json!({ "block": false }));
    let seen = link.seen.clone();
    assert_eq!(
        Bridge::new(link).set_ad_blocking(false).await,
        json!({ "ok": true })
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Request::SetAdBlocking { block: false }]
    );

    for reply in [json!({}), json!({ "block": true }), json!("yes")] {
        let out = Bridge::new(echo_ok(reply.clone()))
            .set_ad_blocking(false)
            .await;
        assert_eq!(out["ok"], json!(false), "{reply}");
    }
}

#[tokio::test]
async fn an_opt_out_with_no_consequence_is_malformed_and_is_not_dressed_as_explained() {
    for reply in [
        json!({ "block": false }),
        json!({ "block": false, "consequence": "" }),
    ] {
        let out = Bridge::new(echo_ok(reply)).set_encrypted_dns(false).await;
        assert_eq!(out["ok"], json!(false));
        assert!(out.get("consequence").is_none());
    }
}

// ---------------------------------------------------------------------- updates

#[tokio::test]
async fn checking_for_updates_says_which_network_it_uses() {
    for route in ["tunnel", "physical"] {
        let link = echo_ok(json!({ "started": true, "route": route }));
        assert_eq!(
            Bridge::new(link).check_updates().await,
            json!({ "ok": true, "route": route })
        );
    }
}

#[tokio::test]
async fn a_check_that_did_not_start_or_did_not_say_where_is_not_success() {
    for reply in [
        json!({ "started": false, "route": "tunnel" }),
        json!({ "started": true }),
        json!({ "started": true, "route": "somewhere" }),
    ] {
        assert_eq!(
            Bridge::new(echo_ok(reply)).check_updates().await["ok"],
            json!(false)
        );
    }
}

#[tokio::test]
async fn a_build_with_no_trust_anchor_says_so() {
    let link = FakeLink::new(|_| refusal("InternalError", "not available in this build yet"));
    let out = Bridge::new(link).check_updates().await;
    assert_eq!(out["reason"], json!("not available in this build yet"));
}

// ---------------------------------------------------------------------- questions

#[tokio::test]
async fn the_state_is_required_but_paths_and_stats_may_be_unavailable() {
    let link = service(state_disconnected(), None, None);
    let seen = link.seen.clone();
    let view = Bridge::new(link).snapshot(None, 5).await.unwrap();
    assert_eq!(view["status"], json!("Disconnected"));
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Request::GetState, Request::GetPaths, Request::GetStats]
    );

    let link =
        FakeLink::new(|_| refusal("Unauthorized", "this account may not use the control pipe"));
    assert_eq!(
        Bridge::new(link).snapshot(None, 5).await.unwrap_err(),
        "this account may not use the control pipe"
    );

    let link = FakeLink::new(|_| Err(ClientError::Closed));
    assert!(Bridge::new(link).snapshot(None, 5).await.is_err());
}

#[tokio::test]
async fn a_state_that_contradicts_itself_is_refused_not_drawn() {
    // Connected with nothing carrying.
    let mut state = state_connected("Tier2", &[]);
    state["active_profile"] = Value::Null;
    let link = service(
        state,
        Some(paths_not_watching()),
        Some(stats_not_connected()),
    );
    let err = Bridge::new(link).snapshot(None, 5).await.unwrap_err();
    assert!(err.contains("could not be read"), "{err}");
}

#[tokio::test]
async fn a_paths_reply_that_is_not_believable_is_treated_as_no_answer() {
    // A network that was not measured, claiming a figure: the decoder refuses it, so nothing is drawn from it.
    let mut paths = paths_two_networks(false);
    paths["paths"][2]["rtt_ms"] = json!(1.0);
    let link = service(
        state_connected("Tier2", &[]),
        Some(paths),
        Some(stats_connected()),
    );
    let view = Bridge::new(link).snapshot(None, 5).await.unwrap();
    assert_eq!(view["paths"]["watching"], json!(false));
    assert_eq!(view["paths"]["paths"], json!([]));
}

#[tokio::test]
async fn the_lists_refuse_what_is_not_a_list() {
    let link = echo_ok(json!({ "endpoints": "many" }));
    assert!(Bridge::new(link).endpoints().await.is_err());
    let link = echo_ok(json!({ "rules": [] }));
    assert!(
        Bridge::new(link).rules().await.is_err(),
        "no encrypted-name setting"
    );
    let link = echo_ok(
        json!({ "endpoints": [{ "id": "a", "label": "b", "address": "c", "enabled": true, "health": "Splendid" }] }),
    );
    assert!(Bridge::new(link).endpoints().await.is_err());
}

#[tokio::test]
async fn what_the_build_can_do_is_said_plainly() {
    let caps = Bridge::new(echo_ok(json!({}))).capabilities();
    assert_eq!(caps, json!({ "provisioning": false, "updates": false }));
}

/// The sign-in page the window opens is the operating system's own probe address, which a portal sends a browser
/// away from. It is the same every time: nothing the network said is ever opened, so a hostile network cannot
/// choose what the person's browser is sent to. The built-in rules let that address through while fail-closed.
#[tokio::test]
async fn the_login_page_is_the_systems_own_probe_address_and_nothing_the_network_chose() {
    let opened = std::cell::RefCell::new(Vec::new());
    let out = Bridge::new(echo_ok(json!({}))).open_login_page_with(|url| {
        opened.borrow_mut().push(url.to_owned());
        Ok(())
    });
    assert_eq!(out, json!({ "ok": true }));
    assert_eq!(
        *opened.borrow(),
        ["http://www.msftconnecttest.com/redirect"]
    );
}

#[tokio::test]
async fn the_address_opened_is_one_the_built_in_rules_let_through_and_is_plain_http() {
    let opened = std::cell::RefCell::new(String::new());
    let _ = Bridge::new(echo_ok(json!({}))).open_login_page_with(|url| {
        *opened.borrow_mut() = url.to_owned();
        Ok(())
    });
    let url = opened.borrow().clone();
    assert!(url.starts_with("http://"), "{url}");
    assert!(dnet_core::portal::login_url(&url).is_some(), "{url}");
    let host = url.trim_start_matches("http://").split('/').next().unwrap();
    assert!(
        dnet_core::builtin_rules::CAPTIVE_PORTAL_PROBE_SUFFIXES
            .iter()
            .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}"))),
        "{host} is not bypassed, so fail-closed would stop the page from loading"
    );
    assert!(
        !url.contains('@') && !url.contains('?') && !url.contains('#'),
        "{url}"
    );
}

#[tokio::test]
async fn when_the_browser_cannot_be_started_the_person_is_told_what_to_do_instead() {
    let out = Bridge::new(echo_ok(json!({})))
        .open_login_page_with(|_| Err(std::io::Error::other("no default browser")));
    assert_eq!(out["ok"], json!(false));
    let reason = out["reason"].as_str().unwrap();
    assert!(reason.contains("Open any web page"), "{reason}");
    assert!(!reason.contains("no default browser"), "{reason}");
}

// ---------------------------------------------------------------------- Brutal (T105)

const REVISION: u32 = dnet_core::profile::BRUTAL_WARNING_REVISION;

#[tokio::test]
async fn brutal_is_turned_on_with_both_directions_and_the_warning_that_was_shown() {
    let link = echo_ok(json!({ "applied": true }));
    let seen = link.seen.clone();
    let bridge = Bridge::new(link);
    assert_eq!(
        bridge
            .set_brutal("hy2-default", Some((50, 200)), REVISION)
            .await,
        json!({ "ok": true })
    );
    assert_eq!(
        bridge.set_brutal("hy2-default", None, REVISION).await,
        json!({ "ok": true })
    );
    let requests = seen.lock().unwrap();
    assert_eq!(
        requests[0],
        Request::EnableBrutal {
            profile: dnet_core::ids::ProfileId::new("hy2-default"),
            up_mbps: 50,
            down_mbps: 200,
            warning_revision: REVISION,
        }
    );
    assert!(matches!(requests[1], Request::DisableBrutal { .. }));
}

/// A zero, a figure no link has, an old warning or a bad id is the window's mistake: nothing is sent.
#[tokio::test]
async fn a_brutal_request_the_service_would_refuse_is_not_sent() {
    for (profile, pair, revision) in [
        ("hy2-default", Some((0, 200)), REVISION),
        ("hy2-default", Some((50, 0)), REVISION),
        ("hy2-default", Some((2_000_000, 1)), REVISION),
        ("hy2-default", Some((50, 200)), REVISION + 1),
        ("HY2 default", Some((50, 200)), REVISION),
        ("", None, REVISION),
    ] {
        let link = FakeLink::new(|_| panic!("nothing may be sent"));
        let out = Bridge::new(link).set_brutal(profile, pair, revision).await;
        assert_eq!(out["ok"], json!(false), "{profile:?} {pair:?} {revision}");
    }
}

#[tokio::test]
async fn a_brutal_change_the_service_did_not_confirm_is_not_reported_as_made() {
    let link = echo_ok(json!({}));
    let out = Bridge::new(link)
        .set_brutal("hy2-default", Some((50, 200)), REVISION)
        .await;
    assert_eq!(out["ok"], json!(false));
}

#[tokio::test]
async fn the_profile_list_carries_only_what_the_window_draws() {
    let link = FakeLink::new(|_| {
        Ok(dnet_ipc::client::Reply::Done(json!({ "profiles": [
            { "id": "hy2-default", "kind": "Hysteria2", "tier": "Tier2", "carrier": "Udp",
              "brutal": true, "surprise": "x" },
            { "id": "reality-default", "kind": "VlessReality", "tier": "Tier2", "carrier": "Tcp",
              "brutal": false },
        ]})))
    });
    let profiles = Bridge::new(link).profiles().await.unwrap();
    assert_eq!(
        profiles,
        json!({ "profiles": [
            { "id": "hy2-default", "kind": "Hysteria2", "tier": "Tier2", "brutal": true },
            { "id": "reality-default", "kind": "VlessReality", "tier": "Tier2", "brutal": false },
        ]})
    );
}

#[tokio::test]
async fn a_profile_list_this_program_cannot_read_is_an_error_not_an_empty_list() {
    for reply in [
        json!({}),
        json!({ "profiles": [ { "id": "x", "kind": "Telepathy", "tier": "Tier2", "brutal": false } ] }),
        json!({ "profiles": [ { "id": "x", "kind": "Hysteria2", "tier": "Tier9", "brutal": false } ] }),
        json!({ "profiles": [ { "kind": "Hysteria2", "tier": "Tier2", "brutal": false } ] }),
    ] {
        let link = FakeLink::new(move |_| Ok(dnet_ipc::client::Reply::Done(reply.clone())));
        assert!(Bridge::new(link).profiles().await.is_err());
    }
}

// ---------------------------------------------------------------------- rules (T108)

#[tokio::test]
async fn a_rule_is_added_by_what_it_matches_and_removed_by_id() {
    let link = FakeLink::new(|request| match request {
        Request::AddRule { .. } => done(json!({ "rule": "31111111-2222-4333-8444-555555555555" })),
        Request::RemoveRule { .. } => done(json!({ "applied": true })),
        other => panic!("unexpected {other:?}"),
    });
    let seen = link.seen.clone();
    let bridge = Bridge::new(link);
    assert_eq!(
        bridge
            .add_rule("domain_suffix", "example.com", "bypass")
            .await,
        json!({ "ok": true, "id": "31111111-2222-4333-8444-555555555555" })
    );
    assert_eq!(
        bridge
            .remove_rule("31111111-2222-4333-8444-555555555555")
            .await,
        json!({ "ok": true })
    );
    let requests = seen.lock().unwrap();
    assert!(matches!(
        &requests[0],
        Request::AddRule {
            matcher: dnet_core::rule::RuleMatcher::DomainSuffix(d),
            action: dnet_core::rule::RuleAction::Bypass
        } if d == "example.com"
    ));
    assert!(matches!(requests[1], Request::RemoveRule { .. }));
}

#[tokio::test]
async fn a_rule_the_service_would_refuse_is_not_sent_and_not_repeated() {
    for (kind, value, action) in [
        ("domain", "SENTINEL bad", "tunnel"),
        ("ip_cidr", "198.18.0.0/16", "bypass"),
        ("dns_port", "53", "bypass"),
        ("domain", "example.com", "reject"),
    ] {
        let link = FakeLink::new(|_| panic!("nothing may be sent"));
        let out = Bridge::new(link).add_rule(kind, value, action).await;
        assert_eq!(out["ok"], json!(false), "{kind} {value} {action}");
        assert!(!out.to_string().contains("SENTINEL"), "{out}");
    }
    let link = FakeLink::new(|_| panic!("nothing may be sent"));
    assert_eq!(
        Bridge::new(link).remove_rule("not-an-id").await["ok"],
        json!(false)
    );
}

// ---------------------------------------------------------------------- the person's own server (T150)

fn prepared_reply() -> Value {
    json!({
        "arch": "arm64",
        "script": "#!/bin/sh\necho hi\n",
        "ports": [
            { "protocol": "udp", "port": 51820 },
            { "protocol": "udp", "port": 443 },
            { "protocol": "tcp", "port": 443 },
            { "protocol": "udp", "port": 32768, "last_port": 60999 },
        ],
        "valid_for_s": 3600,
    })
}

#[tokio::test]
async fn setting_up_a_server_asks_for_a_script_for_the_kind_of_server() {
    let link = FakeLink::new(|request| match request {
        Request::PrepareServer { .. } => done(prepared_reply()),
        other => panic!("unexpected {other:?}"),
    });
    let seen = link.seen.clone();
    let out = Bridge::new(link).prepare_server("arm64").await;
    assert_eq!(out["ok"], json!(true), "{out}");
    assert_eq!(out["script"], json!("#!/bin/sh\necho hi\n"));
    assert_eq!(out["arch"], json!("arm64"));
    assert_eq!(
        out["ports"],
        json!([
            { "protocol": "udp", "port": 51820 },
            { "protocol": "udp", "port": 443 },
            { "protocol": "tcp", "port": 443 },
            { "protocol": "udp", "port": 32768, "lastPort": 60999 },
        ])
    );
    assert_eq!(out["validForMinutes"], json!(60));
    assert!(matches!(
        seen.lock().unwrap()[0],
        Request::PrepareServer {
            arch: dnet_ipc::server_setup::ServerKind::Arm64
        }
    ));
}

#[tokio::test]
async fn a_kind_of_server_the_service_would_refuse_is_not_sent() {
    for bad in ["", "x86_64", "AMD64", "SENTINEL"] {
        let link = FakeLink::new(|_| panic!("nothing may be sent"));
        let out = Bridge::new(link).prepare_server(bad).await;
        assert_eq!(out["ok"], json!(false), "{bad}");
        assert!(!out.to_string().contains("SENTINEL"), "{out}");
    }
}

/// The window shows the script and offers it for copying; a reply that is not what was promised is an
/// error the person can read, not a script that might be anything.
#[tokio::test]
async fn a_script_reply_that_is_not_what_was_promised_is_never_shown() {
    for reply in [
        json!({}),
        json!({ "arch": "arm64", "script": "", "ports": [], "valid_for_s": 1 }),
        json!({ "arch": "sparc", "script": "x", "ports": [{"protocol":"udp","port":1}], "valid_for_s": 1 }),
        json!({ "arch": "arm64", "script": "x", "ports": [{"protocol":"icmp","port":1}], "valid_for_s": 1 }),
    ] {
        let link = FakeLink::new(move |_| done(reply.clone()));
        let out = Bridge::new(link).prepare_server("arm64").await;
        assert_eq!(out["ok"], json!(false));
        assert!(out.get("script").is_none(), "{out}");
    }
}

#[tokio::test]
async fn the_pasted_result_finishes_it_and_names_the_new_server() {
    let link = FakeLink::new(|request| match request {
        Request::FinishServer {
            label,
            host,
            report,
        } => {
            assert_eq!(label, "my server");
            assert_eq!(host, "203.0.113.10");
            assert!(report.contains("DNET-BOOTSTRAP-REPORT"));
            done(json!({ "endpoint": "31111111-2222-4333-8444-555555555555" }))
        }
        other => panic!("unexpected {other:?}"),
    });
    let out = Bridge::new(link)
        .finish_server("my server", "203.0.113.10", "x\nDNET-BOOTSTRAP-REPORT {}\n")
        .await;
    assert_eq!(
        out,
        json!({ "ok": true, "id": "31111111-2222-4333-8444-555555555555" })
    );
}

#[tokio::test]
async fn a_result_or_address_the_service_would_refuse_is_not_sent_and_not_repeated() {
    for (label, host, report) in [
        ("", "203.0.113.10", "r"),
        ("a", "http://x", "r"),
        ("a", "203.0.113.10", ""),
        ("a", "203.0.113.10", "SENTINEL\u{0}"),
        ("SENTINEL\u{202e}", "203.0.113.10", "r"),
    ] {
        let link = FakeLink::new(|_| panic!("nothing may be sent"));
        let out = Bridge::new(link).finish_server(label, host, report).await;
        assert_eq!(out["ok"], json!(false));
        assert!(!out.to_string().contains("SENTINEL"), "{out}");
    }
}

// ---------------------------------------------------------------------- a friend's device (T188)

const SERVER_ID: &str = "31111111-2222-4333-8444-555555555555";

#[tokio::test]
async fn a_friend_asks_to_join_and_gets_the_text_to_send() {
    let link = FakeLink::new(|request| match request {
        Request::RequestJoin { name } => {
            assert_eq!(name, "Ravi laptop");
            done(json!({
                "name": "Ravi laptop",
                "text": "DNET-DEVICE-REQUEST {\"version\":1}",
                "valid_for_s": 7200,
            }))
        }
        other => panic!("unexpected {other:?}"),
    });
    let out = Bridge::new(link).request_join("Ravi laptop").await;
    assert_eq!(
        out,
        json!({
            "ok": true, "name": "Ravi laptop",
            "text": "DNET-DEVICE-REQUEST {\"version\":1}", "validForMinutes": 120,
        })
    );
}

#[tokio::test]
async fn an_invite_is_sent_as_pasted_and_names_the_new_server() {
    let link = FakeLink::new(|request| match request {
        Request::AcceptInvite { invite, label } => {
            assert_eq!(&**invite, "DNET-INVITE-1:abc");
            assert_eq!(label.as_deref(), Some("Ravi server"));
            done(json!({ "endpoint": SERVER_ID }))
        }
        other => panic!("unexpected {other:?}"),
    });
    let out = Bridge::new(link)
        .accept_invite("DNET-INVITE-1:abc", Some("Ravi server"))
        .await;
    assert_eq!(out, json!({ "ok": true, "id": SERVER_ID }));
}

#[tokio::test]
async fn the_owner_prepares_and_finishes_a_device_and_gets_an_invite() {
    let link = FakeLink::new(|request| match request {
        Request::PrepareDevice { endpoint, request } => {
            assert_eq!(endpoint.to_string(), SERVER_ID);
            assert!(request.starts_with("DNET-DEVICE-REQUEST"));
            done(json!({ "name": "Ravi laptop", "script": "#!/bin/sh\n", "valid_for_s": 21600 }))
        }
        Request::FinishDevice { report, .. } => {
            assert!(report.contains("DNET-DEVICE-REPORT"));
            done(json!({
                "name": "Ravi laptop", "address": "10.9.0.3", "invite": "DNET-INVITE-1:abc-_1",
            }))
        }
        other => panic!("unexpected {other:?}"),
    });
    let bridge = Bridge::new(link);
    let prepared = bridge
        .prepare_device(SERVER_ID, "DNET-DEVICE-REQUEST {}")
        .await;
    assert_eq!(
        prepared,
        json!({ "ok": true, "name": "Ravi laptop", "script": "#!/bin/sh\n", "validForMinutes": 360 })
    );
    let invited = bridge
        .finish_device(
            SERVER_ID,
            "DNET-DEVICE-REQUEST {}",
            "x\nDNET-DEVICE-REPORT {}\n",
        )
        .await;
    assert_eq!(
        invited,
        json!({
            "ok": true, "name": "Ravi laptop", "address": "10.9.0.3",
            "invite": "DNET-INVITE-1:abc-_1",
        })
    );
}

#[tokio::test]
async fn what_the_service_would_refuse_is_not_sent_and_not_repeated() {
    let nothing = || FakeLink::new(|_| panic!("nothing may be sent"));
    for out in [
        Bridge::new(nothing()).request_join("SENTINEL'x").await,
        Bridge::new(nothing()).request_join("").await,
        Bridge::new(nothing())
            .accept_invite("SENTINEL\u{0}", None)
            .await,
        Bridge::new(nothing()).accept_invite("   ", None).await,
        Bridge::new(nothing())
            .accept_invite("DNET-INVITE-1:a", Some("SENTINEL\u{202e}"))
            .await,
        Bridge::new(nothing())
            .prepare_device("not-an-id", "SENTINEL")
            .await,
        Bridge::new(nothing()).prepare_device(SERVER_ID, "").await,
        Bridge::new(nothing())
            .finish_device(SERVER_ID, "t", "SENTINEL\u{7}")
            .await,
        Bridge::new(nothing())
            .finish_device(SERVER_ID, "t", "")
            .await,
    ] {
        assert_eq!(out["ok"], json!(false), "{out}");
        assert!(!out.to_string().contains("SENTINEL"), "{out}");
    }
}

/// The window shows what these replies carry and offers it for copying: one that is not what was promised is an
/// error the person can read, not something that might be anything.
#[tokio::test]
async fn a_reply_that_is_not_what_was_promised_is_never_shown() {
    for reply in [
        json!({}),
        json!({ "name": "x", "text": "nope", "valid_for_s": 60 }),
        json!({ "name": "x", "script": "", "valid_for_s": 60 }),
        json!({ "name": "x", "address": "10.9.0.3", "invite": "nope" }),
        json!({ "name": "x\u{202e}", "address": "10.9.0.3", "invite": "DNET-INVITE-1:abc" }),
    ] {
        let answering = |reply: &Value| {
            let reply = reply.clone();
            FakeLink::new(move |_| done(reply.clone()))
        };
        for out in [
            Bridge::new(answering(&reply)).request_join("x").await,
            Bridge::new(answering(&reply))
                .prepare_device(SERVER_ID, "t")
                .await,
            Bridge::new(answering(&reply))
                .finish_device(SERVER_ID, "t", "r")
                .await,
        ] {
            assert_eq!(out["ok"], json!(false), "{out}");
            for shown in ["text", "script", "invite", "address"] {
                assert!(out.get(shown).is_none(), "{out}");
            }
        }
    }
}

// ---------------------------------------------------------------------- held changes (T160)

#[tokio::test]
async fn dropping_a_waiting_change_sends_exactly_that_and_nothing_else() {
    let link = echo_ok(json!({ "applied": true }));
    let seen = link.seen.clone();
    let out = Bridge::new(link).reject_change("a1b2c3d4").await;
    assert_eq!(out, json!({ "ok": true }));
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Request::RejectChange {
            id: "a1b2c3d4".to_string()
        }]
    );
}

/// A name that is not a plain short name is refused here, before anything is sent.
#[tokio::test]
async fn a_change_name_the_service_would_refuse_is_not_sent() {
    for bad in ["", "A1", "a b", "../x", &"a".repeat(33)] {
        let link = echo_ok(json!({ "applied": true }));
        let seen = link.seen.clone();
        let out = Bridge::new(link).reject_change(bad).await;
        assert_eq!(out["ok"], json!(false), "{bad:?}");
        assert!(seen.lock().unwrap().is_empty(), "{bad:?} was sent");
    }
}

#[tokio::test]
async fn a_drop_the_service_does_not_confirm_is_not_reported_as_done() {
    let link = echo_ok(json!({}));
    let out = Bridge::new(link).reject_change("a1b2c3d4").await;
    assert_eq!(out["ok"], json!(false));
}

#[tokio::test]
async fn the_waiting_list_refuses_what_is_not_a_list() {
    let link = echo_ok(json!({ "pending": "none" }));
    assert!(Bridge::new(link).pending().await.is_err());
    let link = echo_ok(json!({ "pending": [{ "id": "a1", "what": "x" }] }));
    assert!(
        Bridge::new(link).pending().await.is_err(),
        "a change with no deadline is not one this program draws"
    );
}

// ---------------------------------------------------------------------- the live map of parts (T170)

/// The wire shape is the service's own (`encode_components`), so the test builds the reply with it.
fn written(
    parts: &[(
        dnet_core::registry::ComponentKind,
        &str,
        dnet_core::registry::ComponentState,
        &str,
    )],
) -> Value {
    use dnet_core::registry::{Evidence, Observation, Registry};
    let mut registry = Registry::new();
    for (kind, id, state, reason) in parts {
        registry
            .report(
                *kind,
                id,
                Observation::new(*state, reason).with_evidence(Evidence::default()),
                std::time::Duration::from_secs(1),
            )
            .unwrap();
    }
    serde_json::from_str(&dnet_ipc::componentview::encode_components(
        &registry.snapshot(),
        std::time::Duration::from_secs(5),
        1_730_000_000_000,
    ))
    .unwrap()
}

#[tokio::test]
async fn the_parts_are_asked_for_read_only_and_shown_with_their_age_and_evidence() {
    use dnet_core::registry::{ComponentKind::*, ComponentState::*};
    let link = FakeLink::new(|request| match request {
        Request::GetComponents => done(written(&[
            (
                NetworkPath,
                "wi-fi",
                Degraded,
                "Lossy: 8% of probes were lost.",
            ),
            (Session, "session", Ok, "Carrying traffic."),
        ])),
        other => panic!("unexpected {other:?}"),
    });
    let seen = link.seen.clone();
    let out = Bridge::new(link).components().await.unwrap();
    assert!(matches!(seen.lock().unwrap()[0], Request::GetComponents));
    assert_eq!(out["supported"], json!(true));
    assert_eq!(out["overall"], json!("Degraded"));
    let parts = out["parts"].as_array().unwrap();
    assert_eq!(parts.len(), 2);
    let wifi = parts.iter().find(|p| p["id"] == "wi-fi").unwrap();
    assert_eq!(wifi["kind"], json!("NetworkPath"));
    assert_eq!(wifi["state"], json!("Degraded"));
    assert_eq!(wifi["reason"], json!("Lossy: 8% of probes were lost."));
    assert!(wifi["ageSeconds"].is_u64());
    assert!(
        wifi.get("latencyMs").is_none(),
        "a measurement that was not taken is absent, not zero"
    );
}

/// An older service has no such request: that is "not supported", which the window shows as such, and never
/// as "no parts" or "all fine".
#[tokio::test]
async fn an_older_service_is_told_apart_from_an_empty_answer() {
    let link = FakeLink::new(|_| refusal("InvalidRequest", "unknown request"));
    let old = Bridge::new(link).components().await.unwrap();
    assert_eq!(old["supported"], json!(false));
    assert_eq!(old["parts"], json!([]));
    assert_eq!(
        old["overall"],
        json!("Unknown"),
        "nothing is claimed about parts nobody reported"
    );

    let link = FakeLink::new(|_| done(written(&[])));
    let empty = Bridge::new(link).components().await.unwrap();
    assert_eq!(empty["supported"], json!(true));
    assert_eq!(empty["parts"], json!([]));
}

#[tokio::test]
async fn any_other_refusal_or_an_unreadable_answer_is_an_error_and_repeats_nothing() {
    let link = FakeLink::new(|_| refusal("InternalError", "the pipe broke; SENTINEL"));
    assert!(Bridge::new(link).components().await.is_err());

    for broken in [
        json!({}),
        json!({ "as_of_unix_ms": 1, "overall": "Ok", "components": [{ "kind": "SENTINEL", "id": "x", "state": "Ok",
                 "reason": "", "changed_ago_ms": 0 }] }),
        json!({ "as_of_unix_ms": 1, "overall": "Ok", "components": "SENTINEL" }),
        json!("SENTINEL"),
    ] {
        let link = FakeLink::new(move |_| done(broken.clone()));
        let err = Bridge::new(link).components().await.unwrap_err();
        assert!(!err.contains("SENTINEL"), "{err}");
    }
}

/// What a part says about itself reaches the window whole, with nothing that could hide or reorder text.
#[tokio::test]
async fn a_reason_arrives_whole_and_clean() {
    use dnet_core::registry::{ComponentKind::*, ComponentState::*};
    let long = "x".repeat(500);
    let link = FakeLink::new(move |_| {
        done(written(&[(
            Endpoint,
            "e\u{202e}1",
            Failed,
            &format!("{long}\u{200b}\u{7}end"),
        )]))
    });
    let out = Bridge::new(link).components().await.unwrap();
    let part = &out["parts"][0];
    assert_eq!(part["id"], json!("e1"));
    let reason = part["reason"].as_str().unwrap();
    assert!(
        reason.ends_with("end") && reason.len() >= 500,
        "cut or altered: {reason}"
    );
    assert!(!reason
        .chars()
        .any(|c| c.is_control() || c == '\u{200b}' || c == '\u{202e}'));
}

// ---------------------------------------------------------------------- the kill switch (T161)

#[tokio::test]
async fn the_guard_state_is_read_for_the_window() {
    let link = echo_ok(json!({ "kill_switch": true, "guard_in": false }));
    let seen = link.seen.clone();
    let out = Bridge::new(link).guard().await.unwrap();
    assert_eq!(
        out,
        json!({ "supported": true, "killSwitch": true, "guardIn": false })
    );
    assert_eq!(*seen.lock().unwrap(), vec![Request::GetGuard]);
}

#[tokio::test]
async fn a_firewall_that_could_not_be_asked_is_unknown_not_false() {
    let link = echo_ok(json!({ "kill_switch": false, "guard_in": null }));
    let out = Bridge::new(link).guard().await.unwrap();
    assert_eq!(
        out,
        json!({ "supported": true, "killSwitch": false, "guardIn": null })
    );
}

#[tokio::test]
async fn an_older_service_is_not_supported_and_nothing_else_is_claimed() {
    let link = FakeLink::new(|_| refusal("InvalidRequest", "unknown request"));
    let out = Bridge::new(link).guard().await.unwrap();
    assert_eq!(
        out,
        json!({ "supported": false, "killSwitch": false, "guardIn": null })
    );
}

#[tokio::test]
async fn a_guard_reply_that_is_not_what_was_promised_is_an_error_that_repeats_nothing() {
    for reply in [
        json!({}),
        json!({ "kill_switch": "yes", "guard_in": false }),
        json!({ "kill_switch": true, "guard_in": "SENTINEL" }),
        json!({ "kill_switch": true }),
    ] {
        let err = Bridge::new(echo_ok(reply)).guard().await.unwrap_err();
        assert!(!err.contains("SENTINEL"), "{err}");
        assert!(!err.is_empty());
    }
}

#[tokio::test]
async fn turning_the_kill_switch_on_sends_the_choice_and_shows_what_the_service_says_it_does() {
    let link = echo_ok(json!({
        "kill_switch": true, "saved": true, "guard_in": false,
        "effect": "The guard goes in at the next connection."
    }));
    let seen = link.seen.clone();
    let out = Bridge::new(link).set_kill_switch(true).await;
    assert_eq!(
        out,
        json!({ "ok": true, "effect": "The guard goes in at the next connection.", "saved": true })
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Request::SetKillSwitch { enabled: true }]
    );
}

#[tokio::test]
async fn an_unsaved_choice_is_reported_unsaved() {
    let link = echo_ok(json!({
        "kill_switch": true, "saved": false, "guard_in": false,
        "effect": "The guard goes in at the next connection. The choice could not be saved, so it stands only until the service stops."
    }));
    let out = Bridge::new(link).set_kill_switch(true).await;
    assert_eq!(out["saved"], json!(false));
    assert!(out["effect"]
        .as_str()
        .unwrap()
        .contains("until the service stops"));
}

#[tokio::test]
async fn an_answer_to_a_different_question_is_not_taken_as_a_yes() {
    // The window asked for on; the service says it is off. The person is not told it worked.
    let link = echo_ok(json!({
        "kill_switch": false, "saved": true, "guard_in": false, "effect": "The guard is out."
    }));
    let out = Bridge::new(link).set_kill_switch(true).await;
    assert_eq!(out["ok"], json!(false), "{out}");
    // And a reply that does not say what happened.
    let out = Bridge::new(echo_ok(json!({ "kill_switch": true, "saved": true })))
        .set_kill_switch(true)
        .await;
    assert_eq!(out["ok"], json!(false), "{out}");
}

#[tokio::test]
async fn releasing_the_guard_says_it_is_out_only_when_the_service_says_so() {
    let link = echo_ok(json!({
        "kill_switch": true, "guard_in": false, "effect": "The guard is out."
    }));
    let seen = link.seen.clone();
    let out = Bridge::new(link).release_guard().await;
    assert_eq!(out, json!({ "ok": true, "effect": "The guard is out." }));
    assert_eq!(*seen.lock().unwrap(), vec![Request::ReleaseGuard]);

    let still_in = echo_ok(json!({ "kill_switch": true, "guard_in": true, "effect": "x" }));
    assert_eq!(
        Bridge::new(still_in).release_guard().await["ok"],
        json!(false)
    );
}

#[tokio::test]
async fn quitting_everything_is_accepted_only_when_the_service_says_so_and_asks_for_nothing_else() {
    let link = echo_ok(json!({ "accepted": true }));
    let seen = link.seen.clone();
    let out = Bridge::new(link).quit_everything().await;
    assert_eq!(out["ok"], json!(true), "{out}");
    assert_eq!(*seen.lock().unwrap(), vec![Request::Shutdown]);
    // A reply that is not an acceptance is not taken as one, and a refusal shows the service's words whole.
    assert_eq!(
        Bridge::new(echo_ok(json!({}))).quit_everything().await["ok"],
        json!(false)
    );
    let words = "the connection could not be stopped";
    let link = FakeLink::new(move |_| refusal("InternalError", words));
    let out = Bridge::new(link).quit_everything().await;
    assert_eq!(
        (out["ok"].clone(), out["reason"].clone()),
        (json!(false), json!(words))
    );
}

#[tokio::test]
async fn a_guard_that_will_not_come_out_shows_the_services_words_whole() {
    let words = "the guard could not be taken out: access denied. Run `dnetctl guard-release` from an elevated prompt, or restart the DNet Engine service";
    let link = FakeLink::new(move |_| refusal("InternalError", words));
    let out = Bridge::new(link).release_guard().await;
    assert_eq!(out["ok"], json!(false));
    assert_eq!(out["reason"], json!(words));
}

// ------------------------------------------------------------------ T222: what was noticed

fn two_signals() -> Value {
    use dnet_core::security_signal::{SecuritySignal, SignalKind, SignalLevel};
    let signals = vec![
        SecuritySignal {
            id: 4,
            kind: SignalKind::GatewayImpersonation,
            level: SignalLevel::Critical,
            first_at_unix_ms: 1_730_000_000_000,
            last_at_unix_ms: 1_730_000_030_000,
            count: 3,
            title: "Another device is answering for your router".into(),
            facts: vec![
                ("Router's address".into(), "192.168.1.1".into()),
                (
                    "Remembered hardware address".into(),
                    "aa:bb:cc:00:00:01".into(),
                ),
                ("Now claimed by".into(), "aa:bb:cc:00:00:99".into()),
            ],
        },
        SecuritySignal {
            id: 2,
            kind: SignalKind::InboundProbe,
            level: SignalLevel::Notice,
            first_at_unix_ms: 1_729_999_000_000,
            last_at_unix_ms: 1_729_999_000_000,
            count: 1,
            title: "A device on this network tried several ports on this computer".into(),
            facts: vec![("From".into(), "192.168.1.77".into())],
        },
    ];
    serde_json::from_str(&dnet_ipc::signals::encode_signals(&signals, &[])).unwrap()
}

#[tokio::test]
async fn what_was_noticed_reaches_the_window_in_its_own_words_and_in_order() {
    let wire = two_signals();
    let link = FakeLink::new(move |_| done(wire.clone()));
    let out = Bridge::new(link).signals().await.unwrap();
    assert_eq!(out["supported"], json!(true));
    let list = out["signals"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(
        list[0]["id"],
        json!(4),
        "newest first, as the service sent it"
    );
    assert_eq!(list[0]["level"], json!("Critical"));
    assert_eq!(list[0]["count"], json!(3));
    assert_eq!(list[0]["facts"][2]["label"], json!("Now claimed by"));
    assert_eq!(list[1]["kind"], json!("InboundProbe"));
}

/// An older service has no such request: that is "not supported", and never "nothing was noticed".
#[tokio::test]
async fn an_older_service_is_not_shown_as_having_noticed_nothing() {
    let link = FakeLink::new(|_| refusal("InvalidRequest", "unknown request"));
    let old = Bridge::new(link).signals().await.unwrap();
    assert_eq!(old["supported"], json!(false));
    assert_eq!(old["signals"], json!([]));

    let link = FakeLink::new(|_| done(json!({ "signals": [], "watchers": [] })));
    let empty = Bridge::new(link).signals().await.unwrap();
    assert_eq!(empty["supported"], json!(true));
    assert_eq!(empty["signals"], json!([]));
}

#[tokio::test]
async fn an_unreadable_notice_list_is_an_error_that_repeats_nothing() {
    let link = FakeLink::new(|_| refusal("InternalError", "the pipe broke; SENTINEL"));
    assert!(Bridge::new(link).signals().await.is_err());
    for broken in [
        json!({}),
        json!({ "signals": "SENTINEL", "watchers": [] }),
        json!({ "signals": [{ "id": 1, "kind": "SENTINEL", "level": "Info", "first_at_unix_ms": 1,
                 "last_at_unix_ms": 1, "count": 1, "title": "t", "facts": [] }], "watchers": [] }),
    ] {
        let link = FakeLink::new(move |_| done(broken.clone()));
        let err = Bridge::new(link).signals().await.unwrap_err();
        assert!(!err.contains("SENTINEL"), "{err}");
    }
}

/// What each watcher can see reaches the window beside the notices, so "nothing noticed" is never shown without it.
#[tokio::test]
async fn what_each_watcher_can_see_reaches_the_window() {
    use dnet_core::security_signal::{Health, Watcher};
    let wire: Value = serde_json::from_str(&dnet_ipc::signals::encode_signals(
        &[],
        &[
            (Watcher::Router, Health::Running),
            (
                Watcher::Probes,
                Health::Degraded("most of a scan will go unseen"),
            ),
        ],
    ))
    .unwrap();
    let link = FakeLink::new(move |_| done(wire.clone()));
    let out = Bridge::new(link).signals().await.unwrap();
    assert_eq!(
        out["watchers"][0],
        json!({ "watcher": "Router", "state": "Running", "note": "" })
    );
    assert_eq!(out["watchers"][1]["state"], json!("Degraded"));
    assert_eq!(
        out["watchers"][1]["note"],
        json!("most of a scan will go unseen")
    );
    // A service too old to know the request has no watchers to speak of, and says so.
    let link = FakeLink::new(|_| refusal("InvalidRequest", "unknown request"));
    assert_eq!(
        Bridge::new(link).signals().await.unwrap()["watchers"],
        json!([])
    );
}

/// The toast reader says why it read nothing, instead of seeming to have no notices.
#[tokio::test]
async fn the_toast_reader_reports_why_it_could_not_read() {
    let link = FakeLink::new(|_| done(json!({ "signals": "SENTINEL" })));
    let err = Bridge::new(link).signals_list().await.unwrap_err();
    assert!(!err.contains("SENTINEL"), "{err}");
    let link = FakeLink::new(|_| refusal("InvalidRequest", "unknown request"));
    assert!(Bridge::new(link).signals_list().await.is_err());
}

// ---------------------------------------------------------------------- T262: join codes

#[tokio::test]
async fn a_code_is_collected_with_the_secret_it_was_asked_for_with() {
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = calls.clone();
    let link = FakeLink::new(move |_| {
        if counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            refusal("ApprovalRequired", "waiting for approval")
        } else {
            done(json!({ "pass": "DNET-PASS-1:a2V5.aW52aXRl", "can_invite": false }))
        }
    });
    let seen = link.seen.clone();
    let bridge = Bridge::new(link);
    bridge.create_join_code(ENDPOINT, "Ravi phone", false).await;
    let made = bridge.create_join_code(ENDPOINT, "Ravi phone", false).await;
    assert_eq!(made["ok"], json!(true), "{made}");
    bridge.create_join_code(ENDPOINT, "Ravi phone", false).await;

    let claims: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|request| match request {
            Request::CreateJoinCode { claim, .. } => claim.clone(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(claims[0].len(), 32);
    assert_eq!(claims[0], claims[1], "asked again after the approval");
    assert_ne!(claims[1], claims[2], "a new code has a new secret");
    assert!(
        !made.to_string().contains(&claims[0]),
        "it stays off the page"
    );
}
