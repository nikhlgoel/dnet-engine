// SPDX-License-Identifier: GPL-3.0-or-later
//! T100 — every command the window may give, and every question it may ask.
//!
//! The web view's capability list is the minimum (ADR-0007 R4): these are the commands, and there is no
//! others. Each takes plain values, checks them with the service's own grammar before sending (so a typo is
//! caught here and nothing goes out), and answers in the window's shapes: a view-model for a question, an
//! outcome (`outcome`) for a request that changes something.
//!
//! Nothing here keeps what it is given. The credentials file's text goes into a typed value, then into one
//! request, then out of scope; it is never logged, never returned, and an error about it says what was
//! wrong with it, not what it said.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use dnet_config::credentials::EndpointCredentials;
use dnet_ipc::appupdate::{decode_app_update, AppUpdateState};
use dnet_ipc::client::{ClientError, Reply};
use dnet_ipc::netview::{decode_paths, decode_stats};
use dnet_ipc::protocol::{decode_request, decode_state_snapshot, NewEndpoint, Request};
use serde_json::{json, Value};

use crate::link::Link;
use crate::outcome::{from_reply, refused};
use crate::{app_update, lists, report, snapshot};

/// What a UTF-8 byte-order mark looks like at the start of a file a PowerShell redirect wrote.
const BOM: &str = "\u{feff}";

/// How long one question of a problem report may take, so a stuck service does not hold the report back.
const REPORT_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The commands, over a link to the service.
pub struct Bridge<L> {
    link: L,
    /// T262: for each code asked for and not yet handed over, the random text that collects it. It stays on
    /// this side of the page and is never listed by the service.
    claims: Mutex<HashMap<(String, bool), String>>,
}

impl<L: Link> Bridge<L> {
    #[must_use]
    pub fn new(link: L) -> Self {
        Self {
            link,
            claims: Mutex::default(),
        }
    }

    /// What this build can do, so the window shows a feature it lacks as unavailable and never fakes it.
    /// Setting up a server (T093 and a provider) does not exist yet. Checking for updated connection methods is **off**:
    /// this build carries no trust anchor for the signed feed (T066d, the owner's key ceremony), so the service answers "not
    /// available in this build yet", and a button that can only say so is a setting for show (found in review, 2026-12-21).
    /// Turn it on in the build that carries the anchor.
    #[must_use]
    pub fn capabilities(&self) -> Value {
        json!({ "provisioning": false, "updates": false })
    }

    // ------------------------------------------------------------------ questions

    /// The whole picture: state, networks and counters, as one view. `last_because` is the reason of the
    /// latest event, which the caller keeps. A service that cannot answer paths or stats (an older one) is
    /// shown as not measuring; one that cannot answer the state at all is an error.
    pub async fn snapshot(&self, last_because: Option<&str>, now_ms: u64) -> Result<Value, String> {
        let state_reply = self.link.call(Request::GetState).await;
        let state = match state_reply {
            Err(error) => return Err(error.to_string()),
            Ok(Reply::Refused(refusal)) => return Err(refusal_text(&refusal.detail)),
            Ok(Reply::Done(value)) => decode_state_snapshot(&value.to_string())
                .map_err(|e| format!("the service's state could not be read: {e}"))?,
        };
        let paths = self
            .optional(Request::GetPaths, |v| decode_paths(&v.to_string()))
            .await;
        let stats = self
            .optional(Request::GetStats, |v| decode_stats(&v.to_string()))
            .await;
        Ok(snapshot::view(
            &state,
            paths.as_ref(),
            stats.as_ref(),
            last_because,
            now_ms,
        ))
    }

    /// A question a service may be too old to answer (T144): an old service's `InvalidRequest`, a failure to
    /// read the answer, and a failure to ask all read as "cannot say", which is shown as not measured.
    async fn optional<T, E>(
        &self,
        request: Request,
        decode: impl FnOnce(&Value) -> Result<T, E>,
    ) -> Option<T> {
        match self.link.call(request).await {
            Ok(Reply::Done(value)) => decode(&value).ok(),
            Ok(Reply::Refused(_)) | Err(_) => None,
        }
    }

    pub async fn endpoints(&self) -> Result<Value, String> {
        match self.link.call(Request::ListEndpoints).await {
            Err(error) => Err(error.to_string()),
            Ok(Reply::Refused(refusal)) => Err(refusal_text(&refusal.detail)),
            Ok(Reply::Done(value)) => lists::endpoints(&value),
        }
    }

    /// The live map of parts (T170). An older service that does not know the request is `supported: false`;
    /// any other refusal, and anything the strict decoder refuses, is an error that repeats nothing.
    pub async fn components(&self) -> Result<Value, String> {
        match self.link.call(Request::GetComponents).await {
            Err(error) => Err(error.to_string()),
            Ok(Reply::Refused(refusal))
                if refusal.code == "InvalidRequest"
                    && refusal.detail.contains("unknown request") =>
            {
                Ok(lists::components_unsupported())
            }
            Ok(Reply::Refused(refusal)) => Err(refusal_text(&refusal.detail)),
            Ok(Reply::Done(value)) => {
                dnet_ipc::componentview::decode_components(&value.to_string())
                    .map(|reply| lists::components(&reply))
                    .map_err(|_| {
                        "The service's list of parts was not what was expected.".to_owned()
                    })
            }
        }
    }

    /// What the product noticed about an attack on the network (T222). An older service that does not know the request
    /// is `supported: false` (never shown as "nothing noticed"); any other refusal, and anything the strict decoder
    /// refuses, is an error that repeats nothing.
    pub async fn signals(&self) -> Result<Value, String> {
        match self.link.call(Request::GetSignals).await {
            Err(error) => Err(error.to_string()),
            Ok(Reply::Refused(refusal))
                if refusal.code == "InvalidRequest"
                    && refusal.detail.contains("unknown request") =>
            {
                Ok(lists::signals_unsupported())
            }
            Ok(Reply::Refused(refusal)) => Err(refusal_text(&refusal.detail)),
            Ok(Reply::Done(value)) => dnet_ipc::signals::decode_signals(&value.to_string())
                .map(|reply| lists::signals(&reply))
                .map_err(|_| "The service's list of notices was not what was expected.".to_owned()),
        }
    }

    /// The notices as typed values, for the tray program's own use (a toast), not the window's view-model. An error says why
    /// nothing could be read (the service cannot be asked, is too old, or sent something this program refuses), so the caller can
    /// say so once instead of showing nothing and seeming to have none; nothing is raised from a reading that could not be made.
    pub async fn signals_list(
        &self,
    ) -> Result<Vec<dnet_core::security_signal::SecuritySignal>, String> {
        match self.link.call(Request::GetSignals).await {
            Err(error) => Err(error.to_string()),
            Ok(Reply::Refused(refusal)) => Err(refusal_text(&refusal.detail)),
            Ok(Reply::Done(value)) => dnet_ipc::signals::decode_signals(&value.to_string())
                .map(|reply| reply.signals)
                .map_err(|_| "the service's list of notices was not what was expected".to_owned()),
        }
    }

    pub async fn profiles(&self) -> Result<Value, String> {
        match self.link.call(Request::ListProfiles).await {
            Err(error) => Err(error.to_string()),
            Ok(Reply::Refused(refusal)) => Err(refusal_text(&refusal.detail)),
            Ok(Reply::Done(value)) => lists::profiles(&value),
        }
    }

    pub async fn rules(&self) -> Result<Value, String> {
        match self.link.call(Request::ListRules).await {
            Err(error) => Err(error.to_string()),
            Ok(Reply::Refused(refusal)) => Err(refusal_text(&refusal.detail)),
            Ok(Reply::Done(value)) => lists::rules(&value),
        }
    }

    /// The changes waiting for an elevated approval (T160).
    pub async fn pending(&self) -> Result<Value, String> {
        match self.link.call(Request::ListPending).await {
            Err(error) => Err(error.to_string()),
            Ok(Reply::Refused(refusal)) => Err(refusal_text(&refusal.detail)),
            Ok(Reply::Done(value)) => lists::pending(&value),
        }
    }

    /// Drop a waiting change without applying it. Approving is not here: only an elevated client may, and
    /// the window is not one, so it opens `dnetctl approve` (the shell does), which asks Windows.
    pub async fn reject_change(&self, id: &str) -> Value {
        let wire = json!({ "request": "RejectChange", "id": id });
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            if reply.get("applied").and_then(Value::as_bool) == Some(true) {
                Ok(json!({}))
            } else {
                Err("The service did not say that the change was dropped.".to_owned())
            }
        })
    }

    // ------------------------------------------------------------------ the problem report (T247)

    /// The text a person can send to whoever is helping them. It is always made: a part the service cannot give says so
    /// instead. `service_state` is what Windows says about the service, which the caller asks.
    pub async fn problem_report(&self, window_version: &str, service_state: &str) -> Value {
        let diagnostics = self.asked_within(Request::GetDiagnostics).await;
        let log = self
            .asked_within(Request::GetLog {
                lines: report::LOG_LINES,
            })
            .await
            .and_then(|value| {
                value
                    .get("lines")
                    .and_then(Value::as_array)
                    .map(|lines| {
                        lines
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .ok_or_else(|| "the log was not in the expected form".to_owned())
            });
        let text = report::assemble(&report::Parts {
            window_version,
            service_state,
            diagnostics,
            log,
            known: self.private_names().await,
        });
        crate::outcome::done(json!({ "report": text }))
    }

    /// One answer, or why there is none, within [`REPORT_WAIT`].
    async fn asked_within(&self, request: Request) -> Result<Value, String> {
        match tokio::time::timeout(REPORT_WAIT, self.link.call(request)).await {
            Err(_) => Err("the service did not answer in time".to_owned()),
            Ok(Err(error)) => Err(error.to_string()),
            Ok(Ok(Reply::Refused(refusal))) => Err(refusal_text(&refusal.detail)),
            Ok(Ok(Reply::Done(value))) => Ok(value),
        }
    }

    /// The names of this person's servers, their addresses and their networks, so the report can take them out of the
    /// log even where their shape would not give them away. A name under three characters would take out ordinary text.
    async fn private_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        if let Ok(reply) = self.asked_within(Request::ListEndpoints).await {
            for item in reply["endpoints"].as_array().into_iter().flatten() {
                if let Some(label) = item["label"].as_str() {
                    names.push(label.to_owned());
                }
                if let Some(address) = item["address"].as_str() {
                    names.push(address.to_owned());
                    if let Some((host, _)) = address.rsplit_once(':') {
                        names.push(host.to_owned());
                    }
                }
            }
        }
        if let Ok(reply) = self.asked_within(Request::GetPaths).await {
            if let Ok(paths) = decode_paths(&reply.to_string()) {
                names.extend(paths.paths.into_iter().filter_map(|p| p.name));
            }
        }
        names.retain(|name| name.chars().count() >= 3);
        names
    }

    // ------------------------------------------------------------------ the one control

    /// Turn the connection on or off. Turning it on without `acknowledge_tier2` may come back as a request
    /// for that consent (`code: "TierConsentRequired"`); the window asks, and asks again with it.
    pub async fn stabilize(&self, on: bool, acknowledge_tier2: bool) -> Value {
        let request = if on {
            Request::Connect {
                acknowledge_tier2,
                profile: None,
                endpoint: None,
            }
        } else {
            Request::Disconnect
        };
        from_reply(self.link.call(request).await, |_| Ok(json!({})))
    }

    // ------------------------------------------------------------------ endpoints

    /// Add a server the person already runs. `credentials` is the text of the connection file; it is read
    /// with the same rules the service stores credentials under, so what passes here can always be saved.
    pub async fn add_endpoint(&self, label: &str, host: &str, credentials: &str) -> Value {
        let request = match add_endpoint_request(label, host, credentials) {
            Ok(request) => request,
            Err(why) => return refused(&why, "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            let id = reply
                .get("endpoint")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    "The service added the endpoint but did not say which.".to_owned()
                })?;
            Ok(json!({ "id": id }))
        })
    }

    pub async fn remove_endpoint(&self, id: &str) -> Value {
        self.by_id("RemoveEndpoint", id, None).await
    }

    pub async fn set_endpoint_enabled(&self, id: &str, enabled: bool) -> Value {
        self.by_id("SetEndpointEnabled", id, Some(enabled)).await
    }

    /// A request that names one endpoint, checked by the service's own grammar for an id.
    async fn by_id(&self, name: &str, id: &str, enabled: Option<bool>) -> Value {
        let mut wire = json!({ "request": name, "endpoint": id });
        if let Some(enabled) = enabled {
            wire["enabled"] = Value::Bool(enabled);
        }
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            if reply.get("applied").and_then(Value::as_bool) == Some(true) {
                Ok(json!({}))
            } else {
                Err("The service did not say that the change was made.".to_owned())
            }
        })
    }

    // ------------------------------------------------------------------ the person's own server (T150)

    /// Begin setting up a server: the script to run on it and the ports to open. `arch` is `amd64` or
    /// `arm64`. The reply is read as untrusted input; what is not as promised is never shown.
    pub async fn prepare_server(&self, arch: &str) -> Value {
        let wire = json!({ "request": "PrepareServer", "arch": arch });
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            let prepared = dnet_ipc::server_setup::decode_prepared(&reply.to_string())
                .map_err(|_| "The service's answer was not what was expected.".to_owned())?;
            Ok(json!({
                "arch": prepared.arch.as_str(),
                "script": prepared.script,
                "ports": prepared.ports.iter()
                    .map(|p| match p.last_port {
                        Some(last) => json!({ "protocol": p.protocol, "port": p.port, "lastPort": last }),
                        None => json!({ "protocol": p.protocol, "port": p.port }),
                    })
                    .collect::<Vec<_>>(),
                "validForMinutes": prepared.valid_for_s / 60,
            }))
        })
    }

    /// Finish it: `report` is the text the server printed, pasted back. Checked by the service's own
    /// grammar before anything is sent; the reply names the new server.
    pub async fn finish_server(&self, label: &str, host: &str, report: &str) -> Value {
        let wire = json!({
            "request": "FinishServer", "label": label, "host": host, "report": report,
        });
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            let id = reply
                .get("endpoint")
                .and_then(Value::as_str)
                .ok_or_else(|| "The service added the server but did not say which.".to_owned())?;
            Ok(json!({ "id": crate::text::plain(id, 64) }))
        })
    }

    // ------------------------------------------------------------------ a friend's device (T188)

    /// A friend's computer asks to join: the text to send to the owner (a name and the public half of a key
    /// made on this computer). Nothing is saved. The reply is read as untrusted input.
    pub async fn request_join(&self, name: &str) -> Value {
        let wire = json!({ "request": "RequestJoin", "name": name });
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            let asked = dnet_ipc::devices::decode_join_requested(&reply.to_string())
                .map_err(|_| "The service's answer was not what was expected.".to_owned())?;
            Ok(json!({
                "name": asked.name,
                "text": asked.text,
                "validForMinutes": asked.valid_for_s / 60,
            }))
        })
    }

    /// The owner's invite, pasted: the server is added after an approval, with this computer's own key.
    /// `label` names the server here (the invite's own name when `None`). Checked by the service's own grammar
    /// before anything is sent; the reply names the new server.
    pub async fn accept_invite(&self, invite: &str, label: Option<&str>) -> Value {
        let mut wire = json!({ "request": "AcceptInvite", "invite": invite });
        if let Some(label) = label {
            wire["label"] = Value::String(label.to_owned());
        }
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            let id = reply
                .get("endpoint")
                .and_then(Value::as_str)
                .ok_or_else(|| "The service added the server but did not say which.".to_owned())?;
            Ok(json!({ "id": crate::text::plain(id, 64) }))
        })
    }

    /// The owner adds a friend's device to `endpoint`: the script to run on that server. `text` is what the
    /// friend sent. The reply is read as untrusted input.
    pub async fn prepare_device(&self, endpoint: &str, text: &str) -> Value {
        let wire = json!({ "request": "PrepareDevice", "endpoint": endpoint, "text": text });
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            let prepared = dnet_ipc::devices::decode_device_prepared(&reply.to_string())
                .map_err(|_| "The service's answer was not what was expected.".to_owned())?;
            Ok(json!({
                "name": prepared.name,
                "script": prepared.script,
                "validForMinutes": prepared.valid_for_s / 60,
            }))
        })
    }

    /// Finish it: `report` is what the script printed, pasted back. The reply is the invite to send to the
    /// friend, read as untrusted input.
    pub async fn finish_device(&self, endpoint: &str, text: &str, report: &str) -> Value {
        let wire = json!({
            "request": "FinishDevice", "endpoint": endpoint, "text": text, "report": report,
        });
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            let invited = dnet_ipc::devices::decode_device_invited(&reply.to_string())
                .map_err(|_| "The service's answer was not what was expected.".to_owned())?;
            Ok(json!({
                "name": invited.name,
                "address": invited.address,
                "invite": invited.invite,
            }))
        })
    }

    // ------------------------------------------------------------------ join codes (T262, ADR-0018)

    /// One request made of `wire`, checked by the service's own grammar before anything is sent, and its answer
    /// read by `on_done`.
    async fn checked(
        &self,
        wire: Value,
        on_done: impl FnOnce(&Value) -> Result<Value, String>,
    ) -> Value {
        match decode_request(&wire.to_string()) {
            Ok(request) => from_reply(self.link.call(request).await, on_done),
            Err(why) => refused(&why.to_string(), "Refused"),
        }
    }

    /// The script that turns join codes on, as the service holds it.
    pub(crate) async fn door_script(&self) -> Result<String, String> {
        let reply = self.asked_within(Request::DoorScript).await?;
        reply["script"]
            .as_str()
            .filter(|s| {
                s.starts_with("#!/bin/sh") && s.len() <= dnet_ipc::server_setup::MAX_SCRIPT_CHARS
            })
            .map(str::to_owned)
            .ok_or_else(|| "The service gave no script.".to_owned())
    }

    /// A code that lets one device on to `endpoint` for ten minutes. The first time it waits for an approval;
    /// asked again after it, the code is handed over.
    pub async fn create_join_code(&self, endpoint: &str, can_invite: bool) -> Value {
        let asked = (endpoint.to_owned(), can_invite);
        let Some(claim) = self.claim_for(&asked) else {
            return refused("This computer could not make a random number.", "Refused");
        };
        let wire = json!({
            "request": "CreateJoinCode", "endpoint": endpoint, "can_invite": can_invite, "claim": claim,
        });
        self.checked(wire, |reply| {
            // Collected: the next code is a new request.
            self.claims
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&asked);
            let made = dnet_ipc::members::decode_code_made(&reply.to_string())
                .map_err(|_| "The service's answer was not what was expected.".to_owned())?;
            Ok(json!({ "code": made.code, "validForSeconds": made.valid_for_s, "canInvite": made.can_invite }))
        })
        .await
    }

    /// The claim of the code being waited for, or a new one.
    fn claim_for(&self, asked: &(String, bool)) -> Option<String> {
        let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(claim) = claims.get(asked) {
            return Some(claim.clone());
        }
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).ok()?;
        let claim: String = random.iter().map(|b| format!("{b:02x}")).collect();
        claims.insert(asked.clone(), claim.clone());
        Some(claim)
    }

    /// Join the server a code was made for, as a device called `name`.
    pub async fn join_with_code(&self, code: &str, name: &str) -> Value {
        let wire = json!({ "request": "JoinWithCode", "code": code, "name": name });
        self.checked(wire, |reply| {
            let id = reply
                .get("endpoint")
                .and_then(Value::as_str)
                .ok_or_else(|| "The service added the server but did not say which.".to_owned())?;
            Ok(json!({ "id": crate::text::plain(id, 64) }))
        })
        .await
    }

    /// Who is on `endpoint`, as far as this computer may see.
    pub async fn list_members(&self, endpoint: &str) -> Value {
        let wire = json!({ "request": "ListMembers", "endpoint": endpoint });
        self.checked(wire, |reply| {
            let list = dnet_ipc::members::decode_member_list(&reply.to_string())
                .map_err(|_| "The service's answer was not what was expected.".to_owned())?;
            let view = |m: &dnet_ipc::members::Member| {
                json!({
                    "key": m.key, "name": m.name, "owner": m.owner, "canInvite": m.can_invite,
                    "invitedBy": m.invited_by, "me": m.me,
                })
            };
            Ok(json!({ "me": view(&list.me), "members": list.members.iter().map(view).collect::<Vec<_>>() }))
        })
        .await
    }

    pub async fn remove_member(&self, endpoint: &str, key: &str) -> Value {
        let wire = json!({ "request": "RemoveMember", "endpoint": endpoint, "key": key });
        self.checked(wire, applied).await
    }

    pub async fn set_member_invite(&self, endpoint: &str, key: &str, allowed: bool) -> Value {
        let wire = json!({ "request": "SetMemberInvite", "endpoint": endpoint, "key": key, "allowed": allowed });
        self.checked(wire, applied).await
    }

    /// Take this computer off the server, and the server off this computer.
    pub async fn leave_server(&self, endpoint: &str) -> Value {
        let wire = json!({ "request": "LeaveServer", "endpoint": endpoint });
        self.checked(wire, applied).await
    }

    // ------------------------------------------------------------------ rules (T108)

    /// Add a rule: `kind` is `domain`, `domain_suffix`, `ip_cidr` or `application`; `action` is `tunnel` or
    /// `bypass`. Checked by the service's own grammar before anything is sent; the reply names the new rule.
    pub async fn add_rule(&self, kind: &str, value: &str, action: &str) -> Value {
        let wire = json!({ "request": "AddRule", "kind": kind, "value": value, "action": action });
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            let id = reply
                .get("rule")
                .and_then(Value::as_str)
                .ok_or_else(|| "The service added the rule but did not say which.".to_owned())?;
            Ok(json!({ "id": crate::text::plain(id, 64) }))
        })
    }

    pub async fn remove_rule(&self, id: &str) -> Value {
        let wire = json!({ "request": "RemoveRule", "rule": id });
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            if reply.get("applied").and_then(Value::as_bool) == Some(true) {
                Ok(json!({}))
            } else {
                Err("The service did not say that the change was made.".to_owned())
            }
        })
    }

    // ------------------------------------------------------------------ Brutal (T105)

    /// Turn Brutal on for `profile` with `(up, down)` Mbit/s, or off with `None`. `warning_revision` is the
    /// revision of the warning the window showed and the person accepted; the service records it only if it
    /// is the one in force. Checked by the service's own grammar before anything is sent.
    pub async fn set_brutal(
        &self,
        profile: &str,
        bandwidth: Option<(u32, u32)>,
        warning_revision: u32,
    ) -> Value {
        let wire = match bandwidth {
            Some((up, down)) => json!({
                "request": "EnableBrutal",
                "profile": profile,
                "up_mbps": up,
                "down_mbps": down,
                "warning_revision": warning_revision,
            }),
            None => json!({ "request": "DisableBrutal", "profile": profile }),
        };
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |reply| {
            if reply.get("applied").and_then(Value::as_bool) == Some(true) {
                Ok(json!({}))
            } else {
                Err("The service did not say that the change was made.".to_owned())
            }
        })
    }

    // ------------------------------------------------------------------ encrypted name lookups

    /// Block programs' own encrypted name lookups, or stop blocking them. Stopping is the one-action opt-out
    /// and its reply states what it costs, which the window shows; a reply without that is malformed
    /// (contract §Configuration requests), and is reported as such rather than as a change that was explained.
    pub async fn set_encrypted_dns(&self, block: bool) -> Value {
        from_reply(
            self.link
                .call(Request::SetEncryptedDnsHandling { block })
                .await,
            |reply| {
                if block {
                    return Ok(json!({}));
                }
                match reply.get("consequence").and_then(Value::as_str) {
                Some(consequence) if !consequence.is_empty() => {
                    Ok(json!({ "consequence": crate::text::plain(consequence, 400) }))
                }
                _ => Err("The service changed the setting but did not say what it costs. Open Settings to see where it stands."
                    .to_owned()),
            }
            },
        )
    }

    // ------------------------------------------------------------------ ad blocking (T252)

    /// Turn the blocking of ads and trackers on or off. It takes effect on a connection that is up.
    pub async fn set_ad_blocking(&self, block: bool) -> Value {
        from_reply(
            self.link.call(Request::SetAdBlocking { block }).await,
            |reply| {
                if reply.get("block").and_then(Value::as_bool) == Some(block) {
                    Ok(json!({}))
                } else {
                    Err("The service did not say that the change was made.".to_owned())
                }
            },
        )
    }

    // ------------------------------------------------------------------ the kill switch (T161)

    /// Whether the kill switch is on and whether a guard is in the firewall now. An older service that does not
    /// know the question is `supported: false` with nothing claimed; a firewall the service could not ask is
    /// `guardIn: null`, which is not the same as `false`. A reply that is not exactly that is an error that
    /// repeats nothing of it.
    pub async fn guard(&self) -> Result<Value, String> {
        match self.link.call(Request::GetGuard).await {
            Err(error) => Err(error.to_string()),
            Ok(Reply::Refused(refusal))
                if refusal.code == "InvalidRequest"
                    && refusal.detail.contains("unknown request") =>
            {
                Ok(json!({ "supported": false, "killSwitch": false, "guardIn": null }))
            }
            Ok(Reply::Refused(refusal)) => Err(refusal_text(&refusal.detail)),
            Ok(Reply::Done(value)) => {
                let kill_switch = value.get("kill_switch").and_then(Value::as_bool);
                let guard_in = match value.get("guard_in") {
                    Some(Value::Bool(b)) => Some(Value::Bool(*b)),
                    Some(Value::Null) => Some(Value::Null),
                    _ => None,
                };
                match (kill_switch, guard_in) {
                    (Some(kill_switch), Some(guard_in)) => Ok(json!({
                        "supported": true,
                        "killSwitch": kill_switch,
                        "guardIn": guard_in,
                    })),
                    _ => Err(
                        "The service's answer about the kill switch was not what was expected."
                            .to_owned(),
                    ),
                }
            }
        }
    }

    /// Turn the kill switch on or off. The service's own sentence about what that does is shown; an answer that
    /// names the other choice, or says nothing about what happened, is not reported as done.
    pub async fn set_kill_switch(&self, enabled: bool) -> Value {
        from_reply(
            self.link.call(Request::SetKillSwitch { enabled }).await,
            |reply| {
                if reply.get("kill_switch").and_then(Value::as_bool) != Some(enabled) {
                    return Err(
                        "The service did not report the kill switch as you asked. Open Settings to see where it stands."
                            .to_owned(),
                    );
                }
                let effect = reply
                    .get("effect")
                    .and_then(Value::as_str)
                    .filter(|e| !e.is_empty());
                let saved = reply.get("saved").and_then(Value::as_bool);
                match (effect, saved) {
                    (Some(effect), Some(saved)) => Ok(json!({
                        "effect": crate::text::plain(effect, 400),
                        "saved": saved,
                    })),
                    _ => Err("The service changed the setting but did not say what it did. Open Settings to see where it stands."
                        .to_owned()),
                }
            },
        )
    }

    /// Quit completely (T214): ask the service to turn the connection off, take the guard out and stop. Said to be
    /// accepted only when the service says so; whether it has stopped is for the caller to watch, because the control
    /// pipe goes away with it.
    pub async fn quit_everything(&self) -> Value {
        from_reply(self.link.call(Request::Shutdown).await, |reply| {
            if reply.get("accepted").and_then(Value::as_bool) == Some(true) {
                Ok(json!({}))
            } else {
                Err("The service did not say that it is quitting.".to_owned())
            }
        })
    }

    /// Tell the service this program's own process id, so that being ended from outside (Task Manager's End task, a crash) is a
    /// quit and not a program left running with the old connection (T240). Asking again is not an error; a service that does
    /// not know the request, or refuses it, is a refusal the caller may leave unanswered: the window works without it.
    pub async fn watch_app(&self, pid: u32) -> Value {
        let wire = json!({ "request": "WatchApp", "pid": pid });
        let request = match decode_request(&wire.to_string()) {
            Ok(request) => request,
            Err(why) => return refused(&why.to_string(), "Refused"),
        };
        from_reply(self.link.call(request).await, |_| Ok(json!({})))
    }

    /// Take the firewall guard out now. Said to be out only when the service says nothing is in.
    pub async fn release_guard(&self) -> Value {
        from_reply(self.link.call(Request::ReleaseGuard).await, |reply| {
            let effect = reply
                .get("effect")
                .and_then(Value::as_str)
                .filter(|e| !e.is_empty());
            match (reply.get("guard_in").and_then(Value::as_bool), effect) {
                (Some(false), Some(effect)) => {
                    Ok(json!({ "effect": crate::text::plain(effect, 400) }))
                }
                _ => Err("The service did not say that the guard is out.".to_owned()),
            }
        })
    }

    // ------------------------------------------------------------------ the program's own update (T248)
    //
    // A refusal here names the service's words `detail`, not `reason` (the agreed shape of these four).

    /// The update state for a program's own use (the tray), or `None` when the service cannot say.
    pub async fn app_update_state(&self) -> Option<AppUpdateState> {
        self.optional(Request::AppUpdateStatus, |v| {
            decode_app_update(&v.to_string())
        })
        .await
    }

    /// Where the program's own update stands.
    pub async fn app_update(&self) -> Value {
        update_reply(self.link.call(Request::AppUpdateStatus).await)
    }

    /// Look for a newer release. `install` is the person's button that downloads and installs at once; without
    /// it this is the window's or tray's own check, which the service keeps quiet and makes at most hourly.
    pub async fn check_app_update(&self, install: bool) -> Value {
        update_reply(
            self.link
                .call(Request::AppUpdateCheck {
                    install,
                    automatic: !install,
                })
                .await,
        )
    }

    /// "Restart to update".
    pub async fn install_app_update(&self) -> Value {
        named_detail(from_reply(
            self.link.call(Request::AppUpdateInstall).await,
            |_| Ok(json!({})),
        ))
    }

    /// The setting "Check for updates automatically".
    pub async fn set_automatic_updates(&self, enabled: bool) -> Value {
        named_detail(from_reply(
            self.link
                .call(Request::AppUpdateSetAutomatic { enabled })
                .await,
            |_| Ok(json!({})),
        ))
    }

    // ------------------------------------------------------------------ connection-method definitions

    /// Check for updated connection-method definitions now, because the person asked. The reply says which
    /// network the check goes over (through the tunnel, or directly while disconnected); the result arrives
    /// as an event.
    pub async fn check_updates(&self) -> Value {
        from_reply(self.link.call(Request::FetchFeed).await, |reply| {
            if reply.get("started").and_then(Value::as_bool) != Some(true) {
                return Err("The service did not start the check.".to_owned());
            }
            match reply.get("route").and_then(Value::as_str) {
                Some(route @ ("tunnel" | "physical")) => Ok(json!({ "route": route })),
                _ => Err("The service did not say which network the check uses.".to_owned()),
            }
        })
    }

    /// Open the sign-in page of a captive portal in the person's own browser, by `open` (the shell's way of
    /// starting the default browser; a test gives its own, so no test starts one).
    ///
    /// The address is always the operating system's own probe address (`portal::fallback_login_url`), which a
    /// portal sends a browser away from, and which the built-in rules let through while fail-closed. It is never
    /// an address the network chose: the service does not hand one to a client, and a hostile network must not be
    /// able to pick where the person's browser goes. With no portal in the way the page just says the connection
    /// test passed, which is also true. If the browser cannot be started, the person is told what to do instead.
    pub fn open_login_page_with(&self, open: impl FnOnce(&str) -> std::io::Result<()>) -> Value {
        let url = dnet_core::portal::fallback_login_url(dnet_core::portal::Probe::ConnectTest);
        match open(&url) {
            Ok(()) => crate::outcome::done(json!({})),
            Err(_) => refused(
                "The sign-in page could not be opened. Open any web page in your browser; the network will show its sign-in page.",
                "Refused",
            ),
        }
    }
}

/// The reply to a question about the update: the state, cleaned, or the refusal.
fn update_reply(result: Result<Reply, ClientError>) -> Value {
    named_detail(from_reply(result, |reply| {
        decode_app_update(&reply.to_string())
            .map(|state| json!({ "update": app_update::view(&state) }))
            .map_err(|_| {
                "The service's account of its updates was not what was expected.".to_owned()
            })
    }))
}

/// An outcome with its words under `detail`.
fn named_detail(mut outcome: Value) -> Value {
    if let Some(object) = outcome.as_object_mut() {
        if let Some(reason) = object.remove("reason") {
            object.insert("detail".to_owned(), reason);
        }
    }
    outcome
}

fn refusal_text(detail: &str) -> String {
    if detail.is_empty() {
        "The service declined, and gave no reason.".to_owned()
    } else {
        crate::text::plain(detail, 400)
    }
}

/// The request for a new endpoint, from what was typed and what the credentials file holds. The service's own
/// checks, applied here, so a mistake is reported at once and nothing is sent.
fn add_endpoint_request(label: &str, host: &str, credentials: &str) -> Result<Request, String> {
    // The reader refuses anything longer than a stored credential set can be, before it looks inside.
    let text = credentials.strip_prefix(BOM).unwrap_or(credentials);
    let credentials = EndpointCredentials::from_plaintext_json(text.as_bytes())
        .map_err(|e| format!("The connection file is not usable: {e}"))?;
    if credentials.is_empty() {
        return Err("The connection file holds no connection method.".to_owned());
    }
    NewEndpoint::new(label, host, credentials)
        .map(|new| Request::AddEndpoint(Box::new(new)))
        .map_err(|e| e.to_string())
}

/// A change the service says it made, or that it did not say so.
fn applied(reply: &Value) -> Result<Value, String> {
    if reply.get("applied").and_then(Value::as_bool) == Some(true) {
        Ok(json!({}))
    } else {
        Err("The service did not say that the change was made.".to_owned())
    }
}
