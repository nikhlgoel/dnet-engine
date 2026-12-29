// SPDX-License-Identifier: GPL-3.0-or-later
//! T260 — a second connection: a connection file (.conf) from a workplace or another provider, carried by the core in
//! user space. The commands such a file can hold are never run, and are named back to the person.

use std::net::IpAddr;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};

use crate::{fields, text, Answer};

/// Far more than a real connection file.
const MAX_BYTES: usize = 16 * 1024;

pub(crate) fn check(args: &Value) -> Answer {
    let file = text(args, "text")?;
    if file.len() > MAX_BYTES {
        return Err("that file is too large to be a connection file".to_owned());
    }
    let (mut section, mut peers) = (String::new(), 0);
    let (mut private, mut public, mut preshared, mut endpoint) = (None, None, None, None);
    let (mut address, mut dns, mut allowed) = (Vec::new(), Vec::new(), Vec::new());
    let (mut mtu, mut keepalive) = (1280u32, 25u32);
    let mut ignored: Vec<String> = Vec::new();
    for line in file.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line.to_ascii_lowercase();
            if section == "[peer]" {
                peers += 1;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err("that is not a connection file".to_owned());
        };
        let (key, value) = (key.trim(), value.trim());
        match (section.as_str(), key.to_ascii_lowercase().as_str()) {
            ("[interface]", "privatekey") => private = Some(checked_key(value)?),
            ("[interface]", "address") => {
                for item in list(value) {
                    address.push(range(item)?);
                }
            }
            // A search domain may sit beside the resolvers; only addresses are resolvers.
            ("[interface]", "dns") => dns.extend(
                list(value)
                    .filter_map(|item| item.parse::<IpAddr>().ok())
                    .map(|ip| ip.to_string()),
            ),
            ("[interface]", "mtu") => {
                mtu = value
                    .parse()
                    .ok()
                    .filter(|mtu| (576..=9000).contains(mtu))
                    .ok_or_else(|| "the file's MTU is not believable".to_owned())?;
            }
            ("[peer]", "publickey") => public = Some(checked_key(value)?),
            ("[peer]", "presharedkey") => preshared = Some(checked_key(value)?),
            ("[peer]", "endpoint") => endpoint = Some(host_port(value)?),
            ("[peer]", "allowedips") => {
                for item in list(value) {
                    allowed.push(range(item)?);
                }
            }
            ("[peer]", "persistentkeepalive") => keepalive = value.parse().unwrap_or(keepalive),
            (_, "jc" | "jmin" | "jmax" | "s1" | "s2" | "h1" | "h2" | "h3" | "h4") => {
                return Err("this file is for a connection with hidden traffic, which the phone app cannot make yet".to_owned());
            }
            _ => ignored.push(key.to_owned()),
        }
    }
    if peers != 1 {
        return Err("the file must name exactly one server".to_owned());
    }
    let (Some(private), Some(public), Some((host, port))) = (private, public, endpoint) else {
        return Err("the file is missing a key or the server's address".to_owned());
    };
    if address.is_empty() {
        return Err("the file gives this device no address".to_owned());
    }
    if allowed.is_empty() {
        allowed.push("0.0.0.0/0".to_owned());
    }
    fields(json!({
        "host": host,
        "ignored": ignored,
        "second": {
            "privateKey": private,
            "publicKey": public,
            "presharedKey": preshared,
            "host": host,
            "port": port,
            "address": address,
            "dns": dns,
            "allowedIps": allowed,
            "mtu": mtu,
            "keepalive": keepalive,
        },
    }))
}

fn list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

fn checked_key(value: &str) -> Result<String, String> {
    match STANDARD.decode(value) {
        Ok(bytes) if bytes.len() == 32 => Ok(value.to_owned()),
        _ => Err("one of the file's keys is not a key".to_owned()),
    }
}

/// An address with or without a prefix length, always written with one.
fn range(value: &str) -> Result<String, String> {
    let bad = || "one of the file's addresses is not an address".to_owned();
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (value, None),
    };
    let address: IpAddr = address.parse().map_err(|_| bad())?;
    let most = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(prefix) => prefix
            .parse::<u8>()
            .ok()
            .filter(|p| *p <= most)
            .ok_or_else(bad)?,
        None => most,
    };
    Ok(format!("{address}/{prefix}"))
}

fn host_port(value: &str) -> Result<(String, u16), String> {
    let bad = || "the file's server address is not valid".to_owned();
    let (host, port) = value.rsplit_once(':').ok_or_else(bad)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port.parse().ok().filter(|p| *p != 0).ok_or_else(bad)?;
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':');
    if host.is_empty() || host.len() > 253 || !host.chars().all(name) {
        return Err(bad());
    }
    Ok((host.to_owned(), port))
}
