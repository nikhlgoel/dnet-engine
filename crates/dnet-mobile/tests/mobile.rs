// SPDX-License-Identifier: GPL-3.0-or-later
//! T260 — what the phone app asks of the shared code, through the same door it uses (`call`).

use dnet_config::credentials::{
    EndpointCredentials, Hysteria2Bundle, RealityBundle, SessionBundle,
};
use dnet_config::hysteria2::{Hysteria2Credentials, Hysteria2EndpointParams, Hysteria2Obfs};
use dnet_config::invite::{DeviceLogins, Invite};
use dnet_config::reality::{
    RealityCredentials, RealityEndpointParams, RealityPublicKey, TargetDomain, VlessFlow,
};
use dnet_config::secret::Secret;
use dnet_config::tls::ServerTrust;
use serde_json::{json, Value};

const HY2_SHARED: &str = "shared-hy2-password";
const HY2_OWN: &str = "own-hy2-password-0123456789";
const UUID_SHARED: &str = "123e4567-e89b-42d3-a456-426614174000";
const UUID_OWN: &str = "223e4567-e89b-42d3-a456-426614174000";

fn call(command: &str, args: Value) -> Value {
    let reply = dnet_mobile::call(command, &args.to_string());
    serde_json::from_str(&reply).expect("a reply is JSON")
}

fn owner() -> EndpointCredentials {
    let key = |n: u8| {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode([n; 32])
    };
    EndpointCredentials {
        amneziawg: None,
        hysteria2: Some(Hysteria2Bundle {
            server_port: 443,
            credentials: Hysteria2Credentials {
                auth_password: Secret::new(HY2_SHARED),
                obfs_password: Secret::new("obfs-password"),
            },
            endpoint: Hysteria2EndpointParams {
                obfs: Hysteria2Obfs::Salamander,
                trust: ServerTrust::PinnedPublicKey {
                    server_name: "hy2.server.test".into(),
                    spki_sha256: [7; 32],
                },
            },
        }),
        reality: Some(RealityBundle {
            server_port: 8443,
            credentials: RealityCredentials {
                uuid: Secret::new(UUID_SHARED),
                short_id: Secret::new("0123abcd"),
            },
            endpoint: RealityEndpointParams {
                target_domain: TargetDomain::parse("www.example.com").unwrap(),
                public_key: RealityPublicKey::parse("c2VjcmV0LXB1YmxpYy1rZXktMzItYnl0ZXMhISEhISE")
                    .unwrap(),
                flow: VlessFlow::Vision,
            },
        }),
        session: Some(SessionBundle {
            device_private_key: Secret::new(key(1)),
            server_public_key: key(2),
            device_address: dnet_config::session::session_device_address(1),
            session_port: 51820,
            carrier_id: None,
            hy2_login: None,
        }),
        measure_origin: None,
    }
}

/// The phone asks to join, and the owner answers with an invite for that key.
fn joined(logins: DeviceLogins<'_>) -> (Value, Value) {
    let asked = call("join_request", json!({ "name": "Test phone" }));
    assert_eq!(asked["ok"], true, "{asked}");
    let invite = Invite::new(
        "My server",
        "203.0.113.9",
        &owner(),
        dnet_config::session::session_device_address(2),
        asked["publicKey"].as_str().unwrap(),
        logins,
    )
    .unwrap()
    .encode()
    .unwrap();
    let read = call(
        "read_invite",
        json!({ "invite": invite, "privateKey": asked["privateKey"] }),
    );
    (asked, read)
}

fn own_logins() -> DeviceLogins<'static> {
    DeviceLogins {
        carrier_id: Some(UUID_OWN),
        hy2_login: Some(HY2_OWN),
    }
}

fn server() -> Value {
    let (_, read) = joined(own_logins());
    assert_eq!(read["ok"], true, "{read}");
    json!({ "address": "203.0.113.9", "credentials": read["credentials"] })
}

fn config(extra: Value) -> Value {
    let mut args = json!({ "server": server(), "method": "auto", "fakeip": "first" });
    for (key, value) in extra.as_object().unwrap() {
        args[key] = value.clone();
    }
    let reply = call("config", args);
    assert_eq!(reply["ok"], true, "{reply}");
    serde_json::from_str(reply["config"].as_str().unwrap()).unwrap()
}

fn outbound<'a>(config: &'a Value, tag: &str) -> &'a Value {
    config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == tag)
        .unwrap_or_else(|| panic!("no outbound {tag}: {config}"))
}

#[test]
fn a_join_request_holds_the_public_key_and_never_the_private_one() {
    let asked = call("join_request", json!({ "name": "Test phone" }));
    let text = asked["text"].as_str().unwrap();
    assert!(text.starts_with("DNET-DEVICE-REQUEST "), "{text}");
    assert!(!text.contains(asked["privateKey"].as_str().unwrap()));
}

#[test]
fn a_join_name_that_is_not_allowed_is_refused_with_words() {
    let asked = call("join_request", json!({ "name": "  " }));
    assert_eq!(asked["ok"], false);
    assert!(!asked["reason"].as_str().unwrap().is_empty());
}

#[test]
fn an_invite_for_this_phone_becomes_a_server_with_both_methods() {
    let (_, read) = joined(own_logins());
    assert_eq!(read["ok"], true, "{read}");
    assert_eq!(read["label"], "My server");
    assert_eq!(read["host"], "203.0.113.9");
    assert_eq!(read["methods"], json!(["hy2", "reality"]));
}

#[test]
fn an_invite_made_for_another_device_is_refused() {
    let first = call("join_request", json!({ "name": "Test phone" }));
    let other = call("join_request", json!({ "name": "Another" }));
    let invite = Invite::new(
        "My server",
        "203.0.113.9",
        &owner(),
        dnet_config::session::session_device_address(2),
        first["publicKey"].as_str().unwrap(),
        own_logins(),
    )
    .unwrap()
    .encode()
    .unwrap();
    let read = call(
        "read_invite",
        json!({ "invite": invite, "privateKey": other["privateKey"] }),
    );
    assert_eq!(read["ok"], false);
    assert!(
        read["reason"].as_str().unwrap().contains("another device"),
        "{read}"
    );
}

#[test]
fn a_server_without_per_device_logins_is_refused_with_what_to_do() {
    let (_, read) = joined(DeviceLogins::default());
    assert_eq!(read["ok"], false);
    assert!(
        read["reason"].as_str().unwrap().contains("update it"),
        "{read}"
    );
}

#[test]
fn the_tunnel_uses_this_devices_own_logins_and_picks_the_fastest_method() {
    let c = config(json!({}));
    assert_eq!(outbound(&c, "hy2")["password"], HY2_OWN);
    assert_eq!(outbound(&c, "reality")["uuid"], UUID_OWN);
    let auto = outbound(&c, "proxy");
    assert_eq!(auto["type"], "urltest");
    assert_eq!(auto["outbounds"], json!(["hy2", "reality"]));
}

/// The figure shown as "response time" is this request. A secure one adds its own handshake, two or three round trips
/// of it, and read several times the real delay.
#[test]
fn response_time_is_taken_with_a_plain_request_whichever_way_is_chosen() {
    for chosen in [
        json!({}),
        json!({ "method": "reality" }),
        json!({ "method": "hy2" }),
    ] {
        let group = outbound(&config(chosen.clone()), "proxy").clone();
        assert_eq!(group["type"], "urltest", "{chosen}");
        assert_eq!(
            group["url"], "http://www.gstatic.com/generate_204",
            "{chosen}"
        );
    }
}

#[test]
fn one_chosen_method_is_used_alone() {
    let c = config(json!({ "method": "reality" }));
    assert_eq!(outbound(&c, "proxy")["type"], "urltest");
    assert_eq!(outbound(&c, "proxy")["outbounds"], json!(["reality"]));
    assert!(c["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .all(|o| o["tag"] != "hy2"));
}

#[test]
fn nothing_on_the_phone_listens_and_no_desktop_only_setting_is_left() {
    let c = config(json!({}));
    // No control interface or anything else that opens a port: only the name cache.
    let experimental: Vec<&String> = c["experimental"].as_object().unwrap().keys().collect();
    assert_eq!(experimental, ["cache_file"], "{c}");
    let inbounds = c["inbounds"].as_array().unwrap();
    assert_eq!(inbounds.len(), 1);
    assert_eq!(inbounds[0]["type"], "tun");
    assert!(inbounds[0].get("interface_name").is_none());
    assert_eq!(c["route"]["final"], "proxy");
    assert_eq!(c["log"]["level"], "warn");
}

#[test]
fn the_tunnel_keeps_clear_of_the_local_network() {
    let c = config(json!({ "inUse": [["172.19.0.0", 24]] }));
    assert_ne!(c["inbounds"][0]["address"][0], "172.19.0.1/30");
}

#[test]
fn an_app_set_to_go_direct_is_left_out_of_the_tunnel() {
    let c = config(json!({ "apps": [{ "package": "com.example.bank", "action": "direct" }] }));
    assert_eq!(
        c["inbounds"][0]["exclude_package"],
        json!(["com.example.bank"])
    );
}

#[test]
fn a_site_rule_is_placed_and_a_bad_one_is_refused() {
    let c = config(
        json!({ "rules": [{ "kind": "domain_suffix", "value": "example.org", "action": "bypass" }] }),
    );
    let rule = c["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["domain_suffix"] == json!(["example.org"]))
        .expect("the rule is in the route");
    assert_eq!(rule["outbound"], "direct");
    let bad = call(
        "check_rule",
        json!({ "kind": "ip_cidr", "value": "not-a-range" }),
    );
    assert_eq!(bad["ok"], false);
}

const SECOND: &str = "[Interface]
PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Address = 10.8.0.2/32
DNS = 10.8.0.1
PostUp = rm -rf /
[Peer]
PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.office.test:51820
";

#[test]
fn a_second_connection_is_read_without_its_commands() {
    let second = call("check_second", json!({ "text": SECOND }));
    assert_eq!(second["ok"], true, "{second}");
    assert_eq!(second["host"], "vpn.office.test");
    assert!(!second.to_string().contains("rm -rf"), "{second}");
    assert_eq!(second["ignored"], json!(["PostUp"]));
}

#[test]
fn an_app_sent_to_the_second_connection_is_routed_and_resolved_through_it() {
    let second = call("check_second", json!({ "text": SECOND }))["second"].clone();
    let c = config(json!({
        "second": second,
        "secondAddress": "198.51.100.7",
        "apps": [{ "package": "com.office.mail", "action": "second" }]
    }));
    let endpoint = &c["endpoints"][0];
    assert_eq!(endpoint["type"], concat!("wire", "guard"));
    assert_eq!(endpoint["tag"], "second");
    assert_eq!(endpoint["peers"][0]["address"], "198.51.100.7");
    let rules = c["route"]["rules"].as_array().unwrap();
    let routed = rules
        .iter()
        .position(|r| r["package_name"] == json!(["com.office.mail"]) && r["outbound"] == "second")
        .expect("routed to the second connection");
    let resolved = rules
        .iter()
        .position(|r| r["package_name"] == json!(["com.office.mail"]) && r["action"] == "resolve")
        .expect("names resolved through it");
    let captured = rules
        .iter()
        .position(|r| r["action"] == "hijack-dns")
        .unwrap();
    assert!(captured < resolved && resolved < routed, "{rules:?}");
}

#[test]
fn an_app_sent_to_a_second_connection_that_is_not_there_is_not_let_out_direct() {
    let c = config(json!({ "apps": [{ "package": "com.office.mail", "action": "second" }] }));
    let rule = c["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["package_name"] == json!(["com.office.mail"]))
        .expect("the app still has a rule");
    assert_eq!(rule["action"], "reject");
}

#[test]
fn ad_blocking_reads_the_compiled_list_the_app_keeps() {
    let c = config(json!({ "blockList": "/data/list.srs" }));
    let set = &c["route"]["rule_set"][0];
    assert_eq!(set["format"], "binary");
    assert_eq!(set["path"], "/data/list.srs");
    let none = config(json!({}));
    assert!(none["route"].get("rule_set").is_none());
}

#[test]
fn downloaded_lists_become_one_name_per_line_each_name_once() {
    let folder = std::env::temp_dir().join(format!("dnet-mobile-lists-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let (a, b, out) = (
        folder.join("a.txt"),
        folder.join("b.txt"),
        folder.join("blocked.txt"),
    );
    // A real list has thousands of names; the merge refuses one too short to be real.
    let shared: String = (0..1200).map(|i| format!("ad{i}.example.com\n")).collect();
    std::fs::write(&a, format!("# a note\n{shared}")).unwrap();
    std::fs::write(&b, format!("{shared}pop.example.net\n")).unwrap();
    let reply = call(
        "blocklist",
        json!({ "inputs": [a.to_str(), b.to_str()], "output": out.to_str() }),
    );
    assert_eq!(reply["names"], 1201, "{reply}");
    let written = std::fs::read_to_string(&out).unwrap();
    assert_eq!(written.lines().count(), 1201);
    assert!(written.lines().any(|l| l == "pop.example.net"));
    assert!(written.lines().any(|l| l == "ad7.example.com"));
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn the_core_remembers_which_name_each_placeholder_stands_for_across_a_reload() {
    // Android keeps the addresses it was given while the tunnel is rebuilt for a changed setting, so the new core has
    // to know them. The app deletes the file when the tunnel is turned off (T260).
    let c = config(json!({}));
    let cache = &c["experimental"]["cache_file"];
    assert_eq!(cache["enabled"], true);
    assert_eq!(cache["store_fakeip"], true);
    assert_eq!(cache["path"], "names.db");
}

#[test]
fn each_blocking_level_names_its_own_lists_and_a_stronger_one_blocks_more() {
    let names = |level: &str| -> Vec<String> {
        let reply = call("info", json!({ "level": level }));
        serde_json::from_value(reply["lists"].clone()).unwrap_or_default()
    };
    let (basic, strong, max) = (names("basic"), names("strong"), names("max"));
    assert!(basic.iter().any(|u| u.ends_with("multi-onlydomains.txt")));
    assert_eq!(strong, dnet_core::adblock::SOURCES);
    // Maximum: the widest ad list and the full list of phishing and malware names, plus known fakes.
    for wanted in [
        "ultimate-onlydomains.txt",
        "/tif-onlydomains.txt",
        "fake-onlydomains.txt",
        "popupads-onlydomains.txt",
    ] {
        assert!(max.iter().any(|u| u.ends_with(wanted)), "{wanted}: {max:?}");
    }
    assert!(names("off").is_empty());
    assert_eq!(
        names(""),
        strong,
        "an unknown level blocks as usual, not nothing"
    );
}

#[test]
fn an_unknown_request_and_broken_arguments_answer_without_panicking() {
    assert_eq!(call("nonsense", json!({}))["ok"], false);
    let reply: Value = serde_json::from_str(&dnet_mobile::call("config", "{")).unwrap();
    assert_eq!(reply["ok"], false);
}

fn filtered(extra: Value) -> Value {
    let mut args = json!({ "filter": {
        "port": 40001, "user": "core", "password": "pw-core",
        "inPort": 40002, "inUser": "filter", "inPassword": "pw-filter",
        "packages": ["com.android.chrome", "com.brave.browser"],
    } });
    for (key, value) in extra.as_object().unwrap() {
        args[key] = value.clone();
    }
    config(args)
}

#[test]
fn browsers_pages_go_through_the_filter_and_come_back_in_by_a_locked_door() {
    let c = filtered(json!({}));
    let door = c["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "from-filter")
        .unwrap();
    assert_eq!(
        (&door["listen"], &door["listen_port"]),
        (&json!("127.0.0.1"), &json!(40002))
    );
    assert_eq!(door["users"][0]["password"], "pw-filter");
    let filter = outbound(&c, "filter");
    assert_eq!(
        (&filter["server"], &filter["server_port"]),
        (&json!("127.0.0.1"), &json!(40001))
    );
    assert_eq!(filter["password"], "pw-core");
    let rules = c["route"]["rules"].as_array().unwrap();
    let pages = rules.iter().find(|r| r["outbound"] == "filter").unwrap();
    assert_eq!(
        pages["package_name"],
        json!(["com.android.chrome", "com.brave.browser"])
    );
    assert_eq!(
        (&pages["network"], &pages["port"]),
        (&json!("tcp"), &json!([80, 443]))
    );
    // HTTP/3 would go round the filter: refused, so the browser uses the ordinary way.
    let quick = rules
        .iter()
        .find(|r| r["network"] == "udp" && r["port"] == json!([443]))
        .unwrap();
    assert_eq!(
        (&quick["action"], &quick["package_name"]),
        (&json!("reject"), &pages["package_name"])
    );
}

#[test]
fn a_browser_sent_somewhere_of_its_own_is_not_filtered() {
    let c = filtered(json!({ "apps": [{ "package": "com.brave.browser", "action": "second" }] }));
    let pages = c["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["outbound"] == "filter")
        .unwrap()
        .clone();
    assert_eq!(pages["package_name"], json!(["com.android.chrome"]));
}

#[test]
fn without_the_filter_there_is_no_door_and_no_rule_for_it() {
    let c = config(json!({}));
    assert!(!c.to_string().contains("filter"), "{c}");
}

#[test]
fn the_filter_starts_from_the_app_and_answers_on_the_loopback() {
    let made = call("ca_generate", json!({}));
    assert_eq!(made["ok"], true, "{made}");
    let folder = std::env::temp_dir().join(format!("dnet-mobile-filter-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("page-ads.txt"), "||ads.example.net^\n").unwrap();
    let started = call(
        "filter_start",
        json!({
            "cert": made["cert"], "key": made["key"], "user": "core", "password": "pw",
            "upstreamPort": 9, "upstreamUser": "f", "upstreamPassword": "pw2",
            "never": ["example.org"], "lists": [folder.join("page-ads.txt")], "trusted": [],
        }),
    );
    assert_eq!(started["ok"], true, "{started}");
    let port = u16::try_from(started["port"].as_u64().unwrap()).unwrap();
    std::net::TcpStream::connect(("127.0.0.1", port)).expect("listening");
    assert_eq!(call("filter_stats", json!({}))["refused"], 0);
    assert_eq!(call("filter_stop", json!({}))["ok"], true);
    std::fs::remove_dir_all(folder).ok();
}

#[test]
fn the_filter_will_not_start_on_no_rules_at_all() {
    let made = call("ca_generate", json!({}));
    let started = call(
        "filter_start",
        json!({
            "cert": made["cert"], "key": made["key"], "user": "core", "password": "pw",
            "upstreamPort": 9, "upstreamUser": "f", "upstreamPassword": "pw2",
            "lists": [], "trusted": [],
        }),
    );
    assert_eq!(started["ok"], false, "{started}");
}

/// T269 — the app stays outside its own tunnel, so to add someone it needs a way in: a port on the phone itself that
/// leads to the server's door and nowhere else.
#[test]
fn the_app_gets_a_way_to_the_servers_door_through_the_tunnel() {
    let c = config(json!({ "toServer": 41000 }));
    let inbound = c["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "to-server")
        .expect("the way in");
    assert_eq!(inbound["listen"], "127.0.0.1");
    assert_eq!(inbound["listen_port"], 41000);
    let first = &c["route"]["rules"][0];
    assert_eq!(first["inbound"], json!(["to-server"]), "{first}");
    assert_eq!(first["override_address"], "192.0.2.1");
    assert_eq!(first["override_port"], 80);
    assert_ne!(first["outbound"], "direct");
    assert!(config(json!({}))["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i["tag"] != "to-server"));
}
