// SPDX-License-Identifier: GPL-3.0-or-later
//! T252 — where the list of blocked names sits in a generated configuration, and that the pinned core takes it.

use std::path::PathBuf;
use std::process::Command;

use dnet_config::primary::{
    blocklist_source, generate_primary_core_config, to_json, FakeIpHalf, PrimaryCoreConfig,
    PrimaryCoreInput,
};
use dnet_config::reality::{
    RealityClientParams, RealityCredentials, RealityEndpointParams, RealityPublicKey,
    RealitySettings, RealityTransport, TargetDomain, UtlsFingerprint, VlessFlow,
};
use dnet_config::secret::Secret;
use dnet_config::{ActiveEndpointBypass, PrimaryTransport};
use dnet_core::builtin_rules::builtin_rules_for;
use dnet_core::doh_block::Policy;
use dnet_core::endpoint::EndpointAddress;
use dnet_core::ids::ProfileId;
use dnet_core::profile::{ConnectionProfile, ProfileKind, ProfileParams};
use dnet_core::rule::{RoutingRule, RuleAction, RuleMatcher};
use serde_json::{json, Value};

fn config(rules: &[RoutingRule]) -> PrimaryCoreConfig {
    let address = EndpointAddress::new("203.0.113.7", 443).unwrap();
    let transport = RealityTransport {
        settings: RealitySettings {
            client: RealityClientParams {
                utls_fingerprint: UtlsFingerprint::Chrome,
            },
            endpoint: RealityEndpointParams {
                public_key: RealityPublicKey::parse("jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0")
                    .unwrap(),
                target_domain: TargetDomain::parse("www.example.com").unwrap(),
                flow: VlessFlow::Vision,
            },
        },
        credentials: RealityCredentials {
            uuid: Secret::new("bf000d23-0752-40b4-affe-68f7707a9661"),
            short_id: Secret::new("0123456789abcdef"),
        },
    };
    let profile = ConnectionProfile::new(
        ProfileId::new("reality"),
        ProfileKind::VlessReality,
        ProfileParams::default(),
    );
    let mut all = builtin_rules_for(Some(&address), Policy::Block);
    all.extend_from_slice(rules);
    let mut config = generate_primary_core_config(PrimaryCoreInput {
        active_profile: &profile,
        endpoint_bypass: &ActiveEndpointBypass::new(&address),
        rules: &all,
        amneziawg_adapter: None,
        primary_transport: Some(PrimaryTransport::VlessReality(&transport)),
        fakeip: FakeIpHalf::Low,
    })
    .unwrap();
    config.block_names(r"C:\lists\blocked.srs", &all);
    config
}

fn value(config: &PrimaryCoreConfig) -> Value {
    serde_json::from_str(&to_json(config)).unwrap()
}

fn rule(matcher: RuleMatcher, action: RuleAction, precedence: u32) -> RoutingRule {
    RoutingRule::user(matcher, action, precedence).unwrap()
}

fn position(chain: &[Value], found: impl Fn(&Value) -> bool) -> usize {
    chain.iter().position(found).expect("the rule is there")
}

#[test]
fn a_listed_name_is_answered_empty_before_any_address_is_given_out() {
    let out = value(&config(&[]));
    assert_eq!(
        out["route"]["rule_set"],
        json!([{ "type": "local", "tag": "blocked-names", "format": "binary", "path": r"C:\lists\blocked.srs" }])
    );
    let chain = out["dns"]["rules"].as_array().unwrap();
    let block = position(chain, |r| r["rule_set"] == json!(["blocked-names"]));
    assert_eq!(chain[block]["action"], "predefined");
    assert_eq!(chain[block]["rcode"], "NOERROR");
    for (at, r) in chain.iter().enumerate() {
        if r["server"] == "fakeip" || r["server"] == "real-address-dns" {
            assert!(block < at, "the block comes before {r}");
        }
    }
}

#[test]
fn a_bypassed_name_is_decided_first_and_a_tunnelled_one_is_excepted() {
    let out = value(&config(&[
        rule(
            RuleMatcher::Domain("bypassed.example".into()),
            RuleAction::Bypass,
            200,
        ),
        rule(
            RuleMatcher::DomainSuffix("needed.example".into()),
            RuleAction::Tunnel,
            201,
        ),
    ]));
    let chain = out["dns"]["rules"].as_array().unwrap();
    let bypass = position(chain, |r| r["domain"] == json!(["bypassed.example"]));
    let block = position(chain, |r| r["type"] == "logical");
    assert!(bypass < block);
    assert_eq!(
        chain[block],
        json!({
            "type": "logical",
            "mode": "and",
            "rules": [
                { "rule_set": ["blocked-names"] },
                { "domain_suffix": ["needed.example"], "invert": true }
            ],
            "action": "predefined",
            "rcode": "NOERROR"
        })
    );
}

#[test]
fn without_a_list_nothing_about_lists_is_written() {
    let out = to_json(&{
        let mut plain = config(&[]);
        plain.route.rule_set.clear();
        plain.dns.rules.retain(|r| r.rule_set.is_empty());
        plain
    });
    assert!(!out.contains("rule_set"));
}

#[test]
fn the_source_lists_every_name_as_a_suffix() {
    let source: Value = serde_json::from_str(&blocklist_source(&[
        "ads.example".to_owned(),
        "t.example".to_owned(),
    ]))
    .unwrap();
    assert_eq!(
        source,
        json!({ "version": 3, "rules": [{ "domain_suffix": ["ads.example", "t.example"] }] })
    );
}

/// The real core compiles the source and accepts a configuration that names the result.
#[test]
fn the_pinned_core_compiles_the_list_and_accepts_the_configuration() {
    let core = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vendor/primary-core/primary-core.exe");
    if !(cfg!(windows) && core.is_file()) {
        eprintln!("skipped: the pinned core has not been fetched");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("list.json");
    let compiled = dir.path().join("list.srs");
    std::fs::write(&source, blocklist_source(&["ads.example".to_owned()])).unwrap();
    let out = Command::new(&core)
        .args(["rule-set", "compile", "--output"])
        .arg(&compiled)
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut with_list = config(&[rule(
        RuleMatcher::Domain("needed.example".into()),
        RuleAction::Tunnel,
        200,
    )]);
    with_list.route.rule_set[0].path = compiled.to_string_lossy().into_owned();
    let path = dir.path().join("core.json");
    std::fs::write(&path, to_json(&with_list)).unwrap();
    let out = Command::new(&core)
        .args(["check", "--disable-color", "-c"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
