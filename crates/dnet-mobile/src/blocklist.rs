// SPDX-License-Identifier: GPL-3.0-or-later
//! T260 — the downloaded lists of ad, tracker and phishing names, merged into the one file the app compiles.
//! One name per line: compiled from JSON, half a million names cost four times the memory.

use dnet_core::adblock::{merge, parse_list, MAX_LIST_BYTES};
use serde_json::{json, Value};

use crate::{fields, text, Answer};

pub(crate) fn compile(args: &Value) -> Answer {
    let inputs = args
        .get("inputs")
        .and_then(Value::as_array)
        .ok_or_else(|| "no lists were given".to_owned())?;
    let output = text(args, "output")?;
    let mut lists = Vec::new();
    for input in inputs.iter().filter_map(Value::as_str) {
        let size = std::fs::metadata(input).map_err(|e| e.to_string())?.len();
        if size > MAX_LIST_BYTES as u64 {
            return Err("a list is too large".to_owned());
        }
        let text = std::fs::read_to_string(input).map_err(|e| e.to_string())?;
        lists.push(parse_list(&text).map_err(|e| e.to_string())?);
    }
    if lists.is_empty() {
        return Err("no lists were given".to_owned());
    }
    let names = merge(lists, &[]);
    // Written beside the old one and renamed over it, so half a list is never compiled.
    let part = format!("{output}.part");
    std::fs::write(&part, names.join("\n")).map_err(|e| e.to_string())?;
    std::fs::rename(&part, output).map_err(|e| e.to_string())?;
    fields(json!({ "names": names.len() }))
}
