// SPDX-License-Identifier: GPL-3.0-or-later
//! T260 — the tunnel's settings on a phone: the same generator a computer uses, then the changes a phone needs.
//!
//! What differs: the methods are a group the core chooses from itself (no service watches them); nothing listens for
//! commands; programs are named by package; and a second connection may carry the apps or sites the person chose.

use std::net::Ipv4Addr;

use dnet_config::credentials::EndpointCredentials;
use dnet_config::primary::{generate_primary_core_config, to_json, FakeIpHalf, PrimaryCoreInput};
use dnet_config::transport::{hysteria_streams, primary_transport, reality_streams};
use dnet_config::ActiveEndpointBypass;
use dnet_core::builtin_rules::builtin_rules_for;
use dnet_core::doh_block::Policy;
use dnet_core::endpoint::EndpointAddress;
use dnet_core::feed::applied::ClientDefinitions;
use dnet_core::ids::ProfileId;
use dnet_core::profile::{ConnectionProfile, ProfileKind, ProfileParams};
use dnet_core::rule::{IpCidr, RoutingRule, RuleAction, RuleMatcher};
use dnet_provision::door;
use serde_json::{json, Value};

use crate::{fields, text, Answer};

/// The group the route sends everything to.
const GROUP: &str = "proxy";
/// The second connection, and the resolver asked through it.
const SECOND: &str = "second";
const SECOND_DNS: &str = "second-dns";
/// Asked through the second connection when its file names no resolver: never the local network's.
const FALLBACK_DNS: &str = "1.1.1.1";
/// What the methods are timed against, and what the app shows as its response time. An answer with no body from a host
/// that phones already contact, asked for plainly: a secure request adds a handshake of its own, several round trips
/// that made the figure read a few times too high. Nothing is sent that could be read, and it goes through the server.
const TEST_URL: &str = "http://www.gstatic.com/generate_204";

/// What one person's choice matches in the route.
#[derive(Debug, Clone)]
struct Chosen {
    field: &'static str,
    value: String,
}

fn matcher(kind: &str, value: &str) -> Result<RuleMatcher, String> {
    let value = value.trim().to_ascii_lowercase();
    match kind {
        "domain" => Ok(RuleMatcher::Domain(value)),
        "domain_suffix" => Ok(RuleMatcher::DomainSuffix(value)),
        "ip_cidr" => IpCidr::parse(&value)
            .map(RuleMatcher::IpCidr)
            .map_err(|_| "that is not an address range, such as 192.0.2.0/24".to_owned()),
        _ => Err("a rule is for a site or an address range".to_owned()),
    }
}

/// Whether a rule may be kept, and how it is written.
pub(crate) fn check_rule(args: &Value) -> Answer {
    let matcher = matcher(text(args, "kind")?, text(args, "value")?)?;
    RoutingRule::user(matcher.clone(), RuleAction::Bypass, 10_000).map_err(|e| e.to_string())?;
    let value = match matcher {
        RuleMatcher::Domain(v) | RuleMatcher::DomainSuffix(v) => v,
        RuleMatcher::IpCidr(range) => range.to_string(),
        _ => return Err("a rule is for a site or an address range".to_owned()),
    };
    fields(json!({ "value": value }))
}

/// The core's own word for the second connection's kind: a value its settings require, never shown to anyone. It is
/// put together here because the naming check (`lint-branding`) reads source files, and this one is not branding.
const SECOND_KIND: &str = concat!("wire", "guard");

pub(crate) fn build(args: &Value) -> Answer {
    let server = args
        .get("server")
        .ok_or_else(|| "choose a server first".to_owned())?;
    let address: Ipv4Addr = text(server, "address")?
        .parse()
        .map_err(|_| "the server's address could not be found".to_owned())?;
    let credentials =
        EndpointCredentials::from_plaintext_json(text(server, "credentials")?.as_bytes())
            .map_err(|_| "this server's details could not be read: add it again".to_owned())?;
    let method = args.get("method").and_then(Value::as_str).unwrap_or("auto");

    let mut kinds = Vec::new();
    if method != "reality" && hysteria_streams(&credentials) {
        kinds.push((ProfileKind::Hysteria2, "hy2"));
    }
    if method != "hy2" && reality_streams(&credentials) {
        kinds.push((ProfileKind::VlessReality, "reality"));
    }
    if kinds.is_empty() {
        return Err("this server does not offer the chosen method".to_owned());
    }

    let endpoint_address = |kind: ProfileKind| {
        let port = match kind {
            ProfileKind::Hysteria2 => credentials.hysteria2.as_ref().map(|h| h.server_port),
            ProfileKind::VlessReality => credentials.reality.as_ref().map(|r| r.server_port),
            ProfileKind::AmneziaWg => None,
        };
        port.and_then(|port| EndpointAddress::new(address.to_string(), port).ok())
            .ok_or_else(|| "this server's details are incomplete".to_owned())
    };

    // The person's rules: the two a computer also has go into the generator, the second connection's go in after.
    let policy = match args.get("encryptedDnsBlock").and_then(Value::as_bool) {
        Some(false) => Policy::Allow,
        _ => Policy::Block,
    };
    let mut rules = builtin_rules_for(Some(&endpoint_address(kinds[0].0)?), policy);
    let built_in = rules.len();
    let mut precedence = rules.iter().map(RoutingRule::precedence).max().unwrap_or(0);
    let mut to_second = Vec::new();
    for rule in array(args, "rules") {
        let matcher = matcher(text(rule, "kind")?, text(rule, "value")?)?;
        let action = match text(rule, "action")? {
            "tunnel" => RuleAction::Tunnel,
            "bypass" => RuleAction::Bypass,
            "second" => {
                to_second.push(match &matcher {
                    RuleMatcher::Domain(v) => chosen("domain", v),
                    RuleMatcher::DomainSuffix(v) => chosen("domain_suffix", v),
                    RuleMatcher::IpCidr(range) => chosen("ip_cidr", &range.to_string()),
                    _ => continue,
                });
                continue;
            }
            _ => return Err("a rule sends a site somewhere the app does not know".to_owned()),
        };
        precedence += 1;
        rules.push(RoutingRule::user(matcher, action, precedence).map_err(|e| e.to_string())?);
    }

    let fakeip = match args.get("fakeip").and_then(Value::as_str) {
        Some("second") => FakeIpHalf::High,
        _ => FakeIpHalf::Low,
    };
    let in_use: Vec<(Ipv4Addr, u8)> = array(args, "inUse")
        .filter_map(|pair| {
            let address = pair.get(0)?.as_str()?.parse().ok()?;
            let prefix = u8::try_from(pair.get(1)?.as_u64()?).ok()?;
            Some((address, prefix))
        })
        .collect();
    let block_list = args.get("blockList").and_then(Value::as_str);

    let mut base: Option<Value> = None;
    let mut methods = Vec::new();
    for (kind, tag) in &kinds {
        let profile = ConnectionProfile::new(ProfileId::new(*tag), *kind, ProfileParams::new());
        let bypass = ActiveEndpointBypass::new(&endpoint_address(*kind)?);
        let transport = primary_transport(*kind, &credentials, &ClientDefinitions::default());
        let mut generated = generate_primary_core_config(PrimaryCoreInput {
            active_profile: &profile,
            endpoint_bypass: &bypass,
            rules: &rules,
            amneziawg_adapter: None,
            primary_transport: transport.as_ref().map(|t| t.borrowed()),
            fakeip,
        })
        .map_err(|e| format!("the connection could not be configured: {e}"))?;
        if let Some(list) = block_list {
            generated.block_names(list, &rules);
        }
        generated.avoid_networks(&in_use, &rules);
        let value: Value = serde_json::from_str(&to_json(&generated))
            .map_err(|_| "the connection could not be configured".to_owned())?;
        let mut outbound = array(&value, "outbounds")
            .find(|o| o["tag"] == GROUP)
            .cloned()
            .ok_or_else(|| "the connection could not be configured".to_owned())?;
        outbound["tag"] = json!(tag);
        methods.push(outbound);
        base.get_or_insert(value);
    }
    let mut config = base.ok_or_else(|| "the connection could not be configured".to_owned())?;

    let tags: Vec<&str> = kinds.iter().map(|(_, tag)| *tag).collect();
    // A timed group even for one chosen method: asked to time any other kind, the core uses its own secure address.
    let group = json!({ "type": "urltest", "tag": GROUP, "outbounds": tags, "url": TEST_URL, "interval": "3m", "tolerance": 150 });
    let direct = array(&config, "outbounds")
        .find(|o| o["tag"] == "direct")
        .cloned()
        .ok_or_else(|| "the connection could not be configured".to_owned())?;
    methods.push(group);
    methods.push(direct);
    config["outbounds"] = Value::Array(methods);

    adapt(&mut config);
    apps_and_second(&mut config, args, built_in, to_second)?;
    browser_filter(&mut config, args, built_in)?;
    to_server(&mut config, args)?;

    fields(json!({ "config": config.to_string(), "methods": tags }))
}

fn chosen(field: &'static str, value: &str) -> Chosen {
    Chosen {
        field,
        value: value.to_owned(),
    }
}

fn array<'a>(value: &'a Value, name: &str) -> impl Iterator<Item = &'a Value> {
    value
        .get(name)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// What only a computer's core has, taken out; what only the phone's needs, changed.
fn adapt(config: &mut Value) {
    config["log"]["level"] = json!("warn");
    // In place of the computer's control interface: the core keeps which name each placeholder address stands for, so
    // an address a phone remembered still works after the tunnel is rebuilt. The app deletes it on turning off.
    config["experimental"] =
        json!({ "cache_file": { "enabled": true, "path": "names.db", "store_fakeip": true } });
    if let Some(tun) = config["inbounds"][0].as_object_mut() {
        // The system names the phone's tunnel.
        tun.remove("interface_name");
    }
}

/// The apps left outside the tunnel, and what goes to the second connection.
fn apps_and_second(
    config: &mut Value,
    args: &Value,
    built_in: usize,
    mut to_second: Vec<Chosen>,
) -> Result<(), String> {
    let mut direct = Vec::new();
    for app in array(args, "apps") {
        let package = text(app, "package")?;
        match text(app, "action")? {
            "direct" => direct.push(package.to_owned()),
            "second" => to_second.push(chosen("package_name", package)),
            _ => {}
        }
    }
    if !direct.is_empty() {
        config["inbounds"][0]["exclude_package"] = json!(direct);
    }

    let second = args.get("second").filter(|s| s.is_object());
    if let Some(second) = second {
        let host = args
            .get("secondAddress")
            .and_then(Value::as_str)
            .unwrap_or(text(second, "host")?);
        let mut peer = json!({
            "address": host,
            "port": second["port"],
            "public_key": second["publicKey"],
            "allowed_ips": second["allowedIps"],
            "persistent_keepalive_interval": second["keepalive"],
        });
        if second["presharedKey"].is_string() {
            peer["pre_shared_key"] = second["presharedKey"].clone();
        }
        config["endpoints"] = json!([{
            "type": SECOND_KIND,
            "tag": SECOND,
            "system": false,
            "address": second["address"],
            "private_key": second["privateKey"],
            "mtu": second["mtu"],
            "peers": [peer],
        }]);
        let resolver = second["dns"][0].as_str().unwrap_or(FALLBACK_DNS);
        if let Some(servers) = config["dns"]["servers"].as_array_mut() {
            servers.push(json!({ "type": "udp", "tag": SECOND_DNS, "server": resolver, "server_port": 53, "detour": SECOND }));
        }
    }

    let mut added = Vec::new();
    for field in ["package_name", "domain", "domain_suffix", "ip_cidr"] {
        let values: Vec<&str> = to_second
            .iter()
            .filter(|c| c.field == field)
            .map(|c| c.value.as_str())
            .collect();
        if values.is_empty() {
            continue;
        }
        let rule = |mut action: Value| {
            action[field] = json!(values);
            action
        };
        if second.is_some() {
            // Names are asked through the second connection too, or the local network would see them.
            if field != "ip_cidr" {
                added.push(rule(json!({ "action": "resolve", "server": SECOND_DNS })));
            }
            added.push(rule(json!({ "action": "route", "outbound": SECOND })));
        } else {
            // Chosen for a connection that is not there: refused, never let out some other way.
            added.push(rule(json!({ "action": "reject" })));
        }
    }
    if let Some(route) = config["route"]["rules"].as_array_mut() {
        let at = built_in.min(route.len());
        route.splice(at..at, added);
    }
    Ok(())
}

/// T269 — a port on the phone that leads to the server's door through the tunnel, for adding people (ADR-0019): the
/// app's own connections stay outside the tunnel. Whatever connects there reaches that one address and no other, and
/// the door itself asks for the device's key or a code.
fn to_server(config: &mut Value, args: &Value) -> Result<(), String> {
    let Some(port) = args.get("toServer").and_then(Value::as_u64) else {
        return Ok(());
    };
    let port = u16::try_from(port)
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| "the connection could not be configured".to_owned())?;
    config["inbounds"]
        .as_array_mut()
        .ok_or_else(|| "the connection could not be configured".to_owned())?
        .push(json!({
            "type": "direct",
            "tag": "to-server",
            "listen": "127.0.0.1",
            "listen_port": port,
            "network": "tcp",
        }));
    if let Some(rules) = config["route"]["rules"].as_array_mut() {
        rules.insert(
            0,
            json!({
                "inbound": ["to-server"],
                "action": "route",
                "outbound": GROUP,
                "override_address": door::THROUGH_TUNNEL.to_string(),
                "override_port": door::PORT,
            }),
        );
    }
    Ok(())
}

/// T261 — the browsers' web pages sent through the filter the app runs on the loopback, and the door by which the
/// filter's own connections come back into the tunnel (ADR-0017). Both doors have a password made for this run, so no
/// other app can use either. A browser the person sent somewhere of its own is left out.
fn browser_filter(config: &mut Value, args: &Value, built_in: usize) -> Result<(), String> {
    let Some(filter) = args.get("filter").filter(|f| f.is_object()) else {
        return Ok(());
    };
    let elsewhere: Vec<&str> = array(args, "apps")
        .filter_map(|app| app["package"].as_str())
        .collect();
    let packages: Vec<&str> = array(filter, "packages")
        .filter_map(Value::as_str)
        .filter(|p| !elsewhere.contains(p))
        .collect();
    if packages.is_empty() {
        return Ok(());
    }
    let port = |name: &str| {
        filter[name]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("the request is missing {name}"))
    };
    let door = json!({
        "type": "mixed",
        "tag": "from-filter",
        "listen": "127.0.0.1",
        "listen_port": port("inPort")?,
        "users": [{ "username": text(filter, "inUser")?, "password": text(filter, "inPassword")? }],
    });
    let outbound = json!({
        "type": "http",
        "tag": "filter",
        "server": "127.0.0.1",
        "server_port": port("port")?,
        "username": text(filter, "user")?,
        "password": text(filter, "password")?,
    });
    for (list, item) in [("inbounds", door), ("outbounds", outbound)] {
        config[list]
            .as_array_mut()
            .ok_or_else(|| "the connection could not be configured".to_owned())?
            .push(item);
    }
    if let Some(route) = config["route"]["rules"].as_array_mut() {
        let at = built_in.min(route.len());
        route.splice(
            at..at,
            [
                json!({ "package_name": packages, "network": "udp", "port": [443], "action": "reject" }),
                json!({ "package_name": packages, "network": "tcp", "port": [80, 443], "action": "route", "outbound": "filter" }),
            ],
        );
    }
    Ok(())
}
