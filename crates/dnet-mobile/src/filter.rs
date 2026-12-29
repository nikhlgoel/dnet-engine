// SPDX-License-Identifier: GPL-3.0-or-later
//! T261 — the browser filter, held for as long as the app keeps the tunnel on (ADR-0017). The only part of this crate
//! that keeps anything between requests.

use std::sync::{Mutex, PoisonError};

use dnet_filter::{Filter, Lists, Settings};
use serde_json::{json, Value};

use crate::{fields, text, Answer};

static RUNNING: Mutex<Option<Filter>> = Mutex::new(None);

/// A new certificate authority for this phone. The app keeps the key sealed; it never leaves the phone.
pub(crate) fn authority() -> Answer {
    let ca = dnet_filter::generate_ca().map_err(|e| e.to_string())?;
    fields(json!({ "cert": ca.cert_pem, "key": ca.key_pem }))
}

pub(crate) fn start(args: &Value) -> Answer {
    let port = args["upstreamPort"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| "the request is missing upstreamPort".to_owned())?;
    let strings = |name: &str| -> Vec<String> {
        args[name]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    // A list that is not there is left out; none at all is a reason not to start.
    let read = |name: &str| -> Vec<String> {
        strings(name)
            .iter()
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .collect()
    };
    let lists = Lists {
        filters: read("lists"),
        trusted: read("trusted"),
        resources: args["scriptlets"]
            .as_str()
            .and_then(|path| std::fs::read_to_string(path).ok()),
    };
    if lists.filters.is_empty() && lists.trusted.is_empty() {
        return Err("the filter's lists are not downloaded yet".to_owned());
    }
    let settings = Settings {
        ca_cert_pem: text(args, "cert")?.to_owned(),
        ca_key_pem: text(args, "key")?.to_owned(),
        user: text(args, "user")?.to_owned(),
        password: text(args, "password")?.to_owned(),
        upstream_port: port,
        upstream_user: text(args, "upstreamUser")?.to_owned(),
        upstream_password: text(args, "upstreamPassword")?.to_owned(),
        never: strings("never"),
        extra_roots_pem: None,
    };
    let mut running = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
    *running = None;
    let filter = Filter::start(settings, lists).map_err(|e| e.to_string())?;
    let port = filter.port();
    *running = Some(filter);
    fields(json!({ "port": port }))
}

/// What the running filter has stopped since it started.
pub(crate) fn stats() -> Answer {
    let running = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
    fields(json!({ "refused": running.as_ref().map_or(0, Filter::refused) }))
}

pub(crate) fn stop() -> Answer {
    *RUNNING.lock().unwrap_or_else(PoisonError::into_inner) = None;
    fields(json!({}))
}
