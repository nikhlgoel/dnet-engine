// SPDX-License-Identifier: GPL-3.0-or-later
//! T247 — the problem report: what goes in, what is taken out, and that there is one even when the service is down.

mod support;

use dnet_ipc::client::ClientError;
use dnet_ipc::protocol::Request;
use dnet_view::report::redact;
use dnet_view::Bridge;
use serde_json::{json, Value};
use support::*;

fn line(text: &str) -> String {
    redact(text, &[])
}

fn gone(text: &str, secret: &str) {
    let out = line(text);
    assert!(!out.contains(secret), "{secret:?} survived in {out:?}");
}

#[test]
fn addresses_of_every_kind_are_taken_out() {
    for (text, secret) in [
        (
            "endpoint host route installed addrs=[203.0.113.7]",
            "203.0.113.7",
        ),
        ("dial tcp 198.51.100.4:443: i/o timeout", "198.51.100.4"),
        ("route 10.20.0.0/16 added", "10.20.0.0"),
        ("via 2001:db8::1 now", "2001:db8::1"),
        (
            "dial [2001:db8:0:1:2:3:4:5]:443 failed",
            "2001:db8:0:1:2:3:4:5",
        ),
        ("link local fe80::1%12 answered", "fe80::1"),
        ("hardware de:ad:be:ef:00:01 answered", "de:ad:be:ef:00:01"),
        ("hardware DE-AD-BE-EF-00-01 answered", "DE-AD-BE-EF-00-01"),
        (
            "lookup vpn.my-server.example.com: no such host",
            "my-server",
        ),
        ("dial tcp www.example.org:443: refused", "example.org"),
        ("sni=www.example.net.", "example.net"),
        ("error=Some(\"host.example.in\")", "example.in"),
    ] {
        gone(text, secret);
    }
}

/// The bundled programs write a connection as `from:port->to:port`: both ends go.
#[test]
fn both_ends_of_an_arrow_are_taken_out() {
    let text = "write udp 192.168.1.5:52000->203.0.113.7:443: i/o timeout";
    gone(text, "192.168.1.5");
    gone(text, "203.0.113.7");
}

#[test]
fn credentials_are_taken_out() {
    for (text, secret) in [
        (
            "open hysteria2://hunter2@203.0.113.7:8443/?sni=a.example",
            "hunter2",
        ),
        ("open vless://abc@host failed", "abc@"),
        ("user alice@server refused", "alice"),
        ("password=hunter2 rejected", "hunter2"),
        ("password: hunter2", "hunter2"),
        ("password=Some(\"hunter2\")", "hunter2"),
        ("{\"auth\":\"hunter2\"}", "hunter2"),
        ("short_id=0a1b2c3d", "0a1b2c3d"),
        ("public_key = Zm9vYmFyYmF6", "Zm9vYmFyYmF6"),
        ("id 5b1f0c1e-8a43-4c51-9a79-0f6d1a9c2f10 sent", "8a43-4c51"),
        (
            "key aGVsbG8gd29ybGQgdGhpcyBpcyBhIGtleTE= used",
            "aGVsbG8gd29ybGQ",
        ),
        ("short 0123456789abcdef seen", "0123456789abcdef"),
        ("read C:\\Users\\Asha Rao\\AppData\\x failed", "Asha"),
    ] {
        gone(text, secret);
    }
}

#[test]
fn what_a_helper_needs_is_kept() {
    for text in [
        "2026-12-25T10:11:12.123456Z  WARN dnet_netstate::win_bringup: tunnel peer removed",
        "the tunnel could not follow the new gateway",
        "DNet Engine 0.2.2 started; dnetd.log opened, primary-core.exe found",
        "profile hy2-default lost 3 live checks in 15 s",
        "the password was wrong",
        "code=Some(1) kind=NotFound",
        "at dnet_core::engine engine.rs:42: retrying, dialer.go:120: closed",
    ] {
        assert_eq!(line(text), text);
    }
}

#[test]
fn known_names_are_taken_out_whatever_their_letter_case() {
    let known = vec!["Oracle Mumbai".to_owned(), "homebox".to_owned()];
    let out = redact("server ORACLE MUMBAI at HomeBox:443 is slow", &known);
    assert!(!out.to_lowercase().contains("oracle"), "{out}");
    assert!(!out.to_lowercase().contains("homebox"), "{out}");
}

#[test]
fn hostile_characters_are_cleaned() {
    let out = line("bad\u{202e}text\u{1b}[31m");
    assert!(
        !out.contains('\u{202e}') && !out.contains('\u{1b}'),
        "{out:?}"
    );
}

fn service(request: &Request) -> Result<dnet_ipc::client::Reply, ClientError> {
    match request {
        Request::GetDiagnostics => done(json!({
            "bundle_version": 1, "product_version": "0.2.2",
            "connection": { "status": "Failed" }
        })),
        Request::GetLog { .. } => done(json!({ "lines": [
            "INFO connecting to vpn.example.com (203.0.113.7)",
            "WARN server homebox refused password=hunter2",
        ] })),
        Request::ListEndpoints => done(json!({ "endpoints": [
            { "id": "x", "label": "Friend box", "address": "homebox:443" }
        ] })),
        _ => refusal("InvalidRequest", "unknown request"),
    }
}

fn text(out: &Value) -> &str {
    assert_eq!(out["ok"], json!(true), "{out}");
    out["report"].as_str().unwrap()
}

#[tokio::test]
async fn the_report_holds_the_version_the_diagnostics_and_a_cleaned_log() {
    let link = FakeLink::new(service);
    let out = Bridge::new(link).problem_report("0.2.2", "running").await;
    let report = text(&out);
    for wanted in [
        "DNet Engine problem report",
        "Window version: 0.2.2",
        "Background service (as Windows says): running",
        "\"status\": \"Failed\"",
        "INFO connecting to",
        "<removed>",
        "Nothing is sent anywhere",
    ] {
        assert!(report.contains(wanted), "no {wanted:?} in:\n{report}");
    }
    for secret in ["vpn.example.com", "203.0.113.7", "hunter2", "homebox"] {
        assert!(!report.contains(secret), "{secret:?} in:\n{report}");
    }
}

#[tokio::test]
async fn a_report_is_still_made_when_the_service_is_down() {
    let link = FakeLink::new(|_| Err(ClientError::Malformed("the pipe is gone".to_owned())));
    let out = Bridge::new(link).problem_report("0.2.2", "stopped").await;
    let report = text(&out);
    assert!(report.contains("Window version: 0.2.2"), "{report}");
    assert!(report.contains("stopped"), "{report}");
    assert!(report.contains("Not available"), "{report}");
}

#[tokio::test]
async fn refused_diagnostics_still_leave_the_log() {
    let link = FakeLink::new(|request| match request {
        Request::GetDiagnostics => refusal("InternalError", "the store is busy"),
        other => service(other),
    });
    let out = Bridge::new(link).problem_report("0.2.2", "running").await;
    let report = text(&out);
    assert!(report.contains("the store is busy"), "{report}");
    assert!(report.contains("INFO connecting to"), "{report}");
}
