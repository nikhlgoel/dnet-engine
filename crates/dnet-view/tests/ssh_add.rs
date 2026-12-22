// SPDX-License-Identifier: GPL-3.0-or-later
//! T233 — adding a friend's device over the owner's own `ssh`: what is asked of the service, what is run, and what is refused
//! before anything is run (ADR-0013).

mod support;

use std::future::Future;
use std::sync::{Arc, Mutex};

use dnet_ipc::protocol::Request;
use dnet_view::ssh_add::{Finished, Ssh, REMOTE_COMMAND};
use dnet_view::Bridge;
use serde_json::{json, Value};
use support::*;

const SERVER_ID: &str = "5b1f0c1e-8a43-4c51-9a79-0f6d1a9c2f10";
const REQUEST: &str = "DNET-DEVICE-REQUEST {}";

/// What one run was given: the arguments and the input.
type Call = (Vec<String>, Vec<u8>);

/// An `ssh` that records what it was asked to run and answers as told.
struct FakeSsh {
    calls: Arc<Mutex<Vec<Call>>>,
    answer: Finished,
}

impl FakeSsh {
    fn answering(stdout: &str, stderr: &str, code: Option<i32>, timed_out: bool) -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            answer: Finished {
                code,
                stdout: stdout.to_owned(),
                stderr: stderr.to_owned(),
                timed_out,
            },
        }
    }
}

impl Ssh for FakeSsh {
    fn run(
        &self,
        args: Vec<String>,
        input: Vec<u8>,
    ) -> impl Future<Output = Result<Finished, String>> + Send {
        self.calls.lock().unwrap().push((args, input));
        let answer = self.answer.clone();
        async move { Ok(answer) }
    }
}

/// A service that lists one server and makes a script for any request.
fn service() -> FakeLink {
    FakeLink::new(|request| match request {
        Request::ListEndpoints => done(json!({ "endpoints": [{
            "id": SERVER_ID, "label": "My server", "address": "203.0.113.9:51820",
            "enabled": true, "health": "Unknown",
        }]})),
        Request::PrepareDevice { .. } => done(
            json!({ "name": "Ravi laptop", "script": "#!/bin/sh\necho hi\n", "valid_for_s": 21600 }),
        ),
        other => panic!("unexpected {other:?}"),
    })
}

/// A key file the check accepts.
fn key_file() -> (std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!(
        "dnet-ssh-add-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("server.key");
    std::fs::write(
        &path,
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n", // agent-check: allow (a fake key header in a test)
    )
    .unwrap();
    let text = path.to_str().unwrap().to_owned();
    (dir, text)
}

#[tokio::test]
async fn the_service_makes_the_script_and_the_server_runs_exactly_that_with_the_owners_own_key() {
    let (dir, key) = key_file();
    let ssh = FakeSsh::answering("DNET-DEVICE-REPORT {\"ok\":true}\n", "", Some(0), false);
    let out = Bridge::new(service())
        .add_device_over_ssh(&ssh, SERVER_ID, REQUEST, "ubuntu", &key)
        .await;
    assert_eq!(out["ok"], json!(true), "{out}");
    assert!(out["report"]
        .as_str()
        .unwrap()
        .contains("DNET-DEVICE-REPORT"));

    let calls = ssh.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    let (args, input) = &calls[0];
    assert_eq!(
        input, b"#!/bin/sh\necho hi\n",
        "the service's script, byte for byte"
    );
    assert_eq!(args[1], key);
    assert_eq!(
        args[args.len() - 2],
        "ubuntu@203.0.113.9",
        "the host is the stored one, not the 51820 port"
    );
    assert_eq!(args[args.len() - 1], REMOTE_COMMAND);
    std::fs::remove_dir_all(dir).ok();
}

/// A page cannot make this run anything but the service's script, nor reach a host the service does not hold.
#[tokio::test]
async fn nothing_is_run_for_a_server_the_service_does_not_hold_or_a_user_or_key_that_is_not_one() {
    let (dir, key) = key_file();
    let never = FakeSsh::answering("", "", Some(0), false);
    let bridge = Bridge::new(service());
    let cases: Vec<(&str, &str, String)> = vec![
        ("another-server", "ubuntu", key.clone()),
        (SERVER_ID, "-oProxyCommand=calc", key.clone()),
        (
            SERVER_ID,
            "ubuntu",
            "C:\\Windows\\System32\\drivers\\etc\\hosts".to_owned(),
        ),
        (SERVER_ID, "ubuntu", "relative.key".to_owned()),
        (SERVER_ID, "", key.clone()),
    ];
    for (server, user, key) in cases {
        let out = bridge
            .add_device_over_ssh(&never, server, REQUEST, user, &key)
            .await;
        assert_eq!(out["ok"], json!(false), "{server} {user} {key}: {out}");
    }
    assert!(
        never.calls.lock().unwrap().is_empty(),
        "no ssh was started for any of them"
    );
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn a_request_the_service_refuses_stops_before_ssh_is_started() {
    let (dir, key) = key_file();
    let link = FakeLink::new(|request| match request {
        Request::ListEndpoints => done(json!({ "endpoints": [{
            "id": SERVER_ID, "label": "My server", "address": "203.0.113.9:51820",
            "enabled": true, "health": "Unknown",
        }]})),
        Request::PrepareDevice { .. } => {
            refusal("InvalidRequest", "That is not a request from DNet Engine.")
        }
        other => panic!("unexpected {other:?}"),
    });
    let ssh = FakeSsh::answering("", "", Some(0), false);
    let out = Bridge::new(link)
        .add_device_over_ssh(&ssh, SERVER_ID, "garbage", "ubuntu", &key)
        .await;
    assert_eq!(out["ok"], json!(false));
    assert!(out["reason"].as_str().unwrap().contains("not a request"));
    assert!(ssh.calls.lock().unwrap().is_empty());
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn a_failed_run_is_never_a_report_and_says_what_to_do() {
    let (dir, key) = key_file();
    let bridge = Bridge::new(service());
    for (ssh, wanted) in [
        (
            FakeSsh::answering("", "Host key verification failed.", Some(255), false),
            "ssh ubuntu@203.0.113.9",
        ),
        (
            FakeSsh::answering("", "Permission denied (publickey).", Some(255), false),
            "did not accept that key",
        ),
        (
            FakeSsh::answering("", "", None, true),
            "did not answer in time",
        ),
        // A script that stopped half way may have printed something: still not a result.
        (
            FakeSsh::answering("DNET-DEVICE-REPORT {}", "boom", Some(7), false),
            "code 7",
        ),
    ] {
        let out: Value = bridge
            .add_device_over_ssh(&ssh, SERVER_ID, REQUEST, "ubuntu", &key)
            .await;
        assert_eq!(out["ok"], json!(false), "{out}");
        assert!(out["reason"].as_str().unwrap().contains(wanted), "{out}");
        assert!(out.get("report").is_none());
    }
    std::fs::remove_dir_all(dir).ok();
}
