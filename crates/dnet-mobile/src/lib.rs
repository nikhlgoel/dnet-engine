// SPDX-License-Identifier: GPL-3.0-or-later
//! T260 — what the phone app asks of the shared code (ADR-0016). Every request is JSON in, JSON out, through [`call`].
//!
//! The app (Kotlin) does what needs the phone: storage, the network, the system's tunnel. This crate does what needs
//! to be trusted: reading an invite, building the tunnel's settings, reading a connection file and a release's signed
//! description, and running the browser filter. Apart from that filter it holds no state. The one connection it opens
//! itself is to a server's door, for join codes and the list of people (T262, ADR-0018); the only files it touches
//! are the block lists it is told to.

mod blocklist;
mod config;
mod filter;
mod join;
mod members;
mod second;
mod update;

#[cfg(target_os = "android")]
mod jni_bridge;

use serde_json::{json, Map, Value};

/// A refusal is a sentence a person can read.
pub(crate) type Answer = Result<Map<String, Value>, String>;

/// Answer one request. The reply is always a JSON object with `ok`; when `ok` is false, `reason` says why.
#[must_use]
pub fn call(command: &str, args: &str) -> String {
    let answer = serde_json::from_str::<Value>(args)
        .map_err(|_| "the app sent a request that could not be read".to_owned())
        .and_then(|args| dispatch(command, &args));
    let reply = match answer {
        Ok(mut fields) => {
            fields.insert("ok".into(), Value::Bool(true));
            Value::Object(fields)
        }
        Err(reason) => json!({ "ok": false, "reason": reason }),
    };
    reply.to_string()
}

fn dispatch(command: &str, args: &Value) -> Answer {
    match command {
        "join_request" => join::request(args),
        "read_invite" => join::read_invite(args),
        "join_code" => members::join_code(args),
        "members" => members::list(args),
        "member_code" => members::make_code(args),
        "member_change" => members::change(args),
        "config" => config::build(args),
        "check_rule" => config::check_rule(args),
        "check_second" => second::check(args),
        "blocklist" => blocklist::compile(args),
        "update" => update::offer(args),
        "info" => update::info(args),
        "ca_generate" => filter::authority(),
        "filter_start" => filter::start(args),
        "filter_stop" => filter::stop(),
        "filter_stats" => filter::stats(),
        _ => Err("this version of the app does not know that request".to_owned()),
    }
}

/// The fields of an object, for a reply.
pub(crate) fn fields(value: Value) -> Answer {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err("the app could not answer".to_owned()),
    }
}

/// A text argument, which must be there.
pub(crate) fn text<'a>(args: &'a Value, name: &str) -> Result<&'a str, String> {
    args.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("the request is missing {name}"))
}
