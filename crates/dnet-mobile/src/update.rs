// SPDX-License-Identifier: GPL-3.0-or-later
//! T260 — whether a newer release of the phone app is to be believed (ADR-0014, ADR-0016). The signature is the
//! project's own, checked here; the phone also refuses a package signed by anyone but the one installed.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dnet_config::update_manifest::{is_newer, package_name, verify_named, PROJECT_KEY};
use serde_json::{json, Value};

use crate::{fields, text, Answer};

pub(crate) fn offer(args: &Value) -> Answer {
    let manifest = text(args, "manifest")?;
    let signature = STANDARD
        .decode(text(args, "signature")?)
        .map_err(|_| "the release could not be checked".to_owned())?;
    let current = text(args, "current")?;
    let offer = verify_named(manifest.as_bytes(), &signature, PROJECT_KEY, package_name)
        .map_err(|why| format!("the newest release was not believed: {why}"))?;
    if !is_newer(&offer.version, current) {
        return fields(json!({ "offer": null }));
    }
    let sha256: String = offer.sha256.iter().map(|b| format!("{b:02x}")).collect();
    fields(json!({
        "offer": { "version": offer.version, "file": offer.file, "size": offer.size, "sha256": sha256 },
    }))
}

/// What the app needs to know that the shared code decides.
pub(crate) fn info(args: &Value) -> Answer {
    let level = args
        .get("level")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let page: Vec<Value> = PAGE_LISTS
        .iter()
        .map(|(file, url, trusted)| json!({ "file": file, "url": url, "trusted": trusted }))
        .collect();
    fields(json!({ "lists": dnet_core::adblock::sources_for(level), "pageLists": page }))
}

/// T261 — the rules for inside web pages: the name to keep each under, where it is published, and whether it may call
/// the scripts that change anything in a page (uBlock Origin's own only).
const PAGE_LISTS: [(&str, &str, bool); 7] = [
    (
        "easylist.txt",
        "https://easylist.to/easylist/easylist.txt",
        false,
    ),
    (
        "easyprivacy.txt",
        "https://easylist.to/easylist/easyprivacy.txt",
        false,
    ),
    (
        "ubo-filters.txt",
        "https://ublockorigin.github.io/uAssets/filters/filters.min.txt",
        true,
    ),
    (
        "ubo-quick-fixes.txt",
        "https://ublockorigin.github.io/uAssets/filters/quick-fixes.min.txt",
        true,
    ),
    (
        "ubo-unbreak.txt",
        "https://ublockorigin.github.io/uAssets/filters/unbreak.min.txt",
        true,
    ),
    (
        "ubo-badware.txt",
        "https://ublockorigin.github.io/uAssets/filters/badware.min.txt",
        true,
    ),
    (
        "ubo-privacy.txt",
        "https://ublockorigin.github.io/uAssets/filters/privacy.min.txt",
        true,
    ),
];
