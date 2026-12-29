// SPDX-License-Identifier: GPL-3.0-or-later
//! T234 — keep private addresses out of the tunnel's **routes**, so they never reach its shared UDP session.
//!
//! # Why this exists
//!
//! A program that finds its peer by hole punching (remote-desktop tools, WebRTC, games) sends from **one** UDP socket to many
//! addresses: its STUN server, the peer's public address, and the peer's private (LAN) addresses. The tunnel must
//! keep one public port per socket, whatever the destination, or the address STUN reports is useless to the peer
//! (T218). So the core maps all of a socket's traffic to **one session** on the server, and decides the route of
//! that session once, from the first packet.
//!
//! A packet for a private address then joins the same session. The server refuses private destinations (so a
//! tunnel user cannot reach the server's own network), and refusing one **ends the session**. The next STUN
//! request starts a new session on a new public port, and its reply arrives for a session that is already gone.
//! Such a tool reports "failed to connect to the STUN servers" (-6024) or "peer-to-peer failed" (-6023).
//! Measured on 2026-12-17: one socket, STUN every 0.4 s plus one packet per round to the destination below:
//! `10.x`, `172.16/12`, `192.168.x` and `100.64.x` gave 0 replies out of 6; public, multicast, link-local,
//! broadcast and loopback gave 6 out of 6. A packet for a private address is carried to the server as one
//! datagram per round, and every STUN request left the server from a new source port.
//!
//! # What this does
//!
//! The private ranges are removed from the routes the tunnel installs (`route_exclude_address`), so the system
//! sends those packets out of the local network as it would without a tunnel, and they never enter the core.
//! That is also what the built-in "private ranges bypass" rule says; it just says it at the one place it can be
//! honoured for a packet that shares a session.
//!
//! Three things are carved back out, because they must stay in the tunnel:
//!
//! - every address a rule sends **through** the tunnel (the built-in origin hosts inside `10.0.0.0/8`, and any
//!   rule a person made), however large or small;
//! - the tunnel's own subnet, so its gateway and the DNS capture keep working;
//! - nothing else: the stand-in (FakeIP) pool `198.18.0.0/15` is not private and is never touched.
//!
//! A person's own bypass rules for address ranges get the same treatment, since a bypassed range that shares a
//! session with tunnelled traffic is carried through the tunnel for the same reason.
//!
//! IPv4 only: the tunnel carries no IPv6. Pure logic: no I/O.

use std::net::{IpAddr, Ipv4Addr};

use dnet_core::rule::{RoutingRule, RuleAction, RuleMatcher};

/// Private and shared-address ranges that are never sent into the tunnel.
///
/// `100.64.0.0/10` (carrier-grade NAT space) is not in the built-in bypass list, but the server refuses it as
/// private too and it ends the shared session the same way; a mobile hotspot's own addresses live there.
pub const NEVER_TUNNELLED_V4: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
];

/// An IPv4 prefix: network address (host bits zero) and length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct V4 {
    net: u32,
    len: u8,
}

impl V4 {
    fn new(addr: Ipv4Addr, len: u8) -> Self {
        let mask = Self::mask(len);
        Self {
            net: u32::from(addr) & mask,
            len,
        }
    }

    fn mask(len: u8) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
    }

    fn parse(text: &str) -> Option<Self> {
        let (addr, len) = text.split_once('/')?;
        let len: u8 = len.parse().ok()?;
        (len <= 32).then_some(())?;
        Some(Self::new(addr.parse().ok()?, len))
    }

    /// Whether `self` holds every address of `other`.
    fn contains(&self, other: &V4) -> bool {
        self.len <= other.len && other.net & Self::mask(self.len) == self.net
    }

    fn overlaps(&self, other: &V4) -> bool {
        self.contains(other) || other.contains(self)
    }

    fn halves(&self) -> (V4, V4) {
        let len = self.len + 1;
        (
            V4 { net: self.net, len },
            V4 {
                net: self.net | (1u32 << (32 - u32::from(len))),
                len,
            },
        )
    }

    fn show(&self) -> String {
        format!("{}/{}", Ipv4Addr::from(self.net), self.len)
    }
}

/// `prefix` with every hole cut out of it, as the fewest whole prefixes that cover the rest.
fn cut(prefix: V4, holes: &[V4], out: &mut Vec<V4>) {
    if !holes.iter().any(|h| h.overlaps(&prefix)) {
        out.push(prefix);
        return;
    }
    if holes.iter().any(|h| h.contains(&prefix)) || prefix.len >= 32 {
        return;
    }
    let (low, high) = prefix.halves();
    cut(low, holes, out);
    cut(high, holes, out);
}

fn v4_cidr(rule: &RoutingRule) -> Option<V4> {
    match rule.matcher() {
        RuleMatcher::IpCidr(cidr) => match cidr.addr() {
            IpAddr::V4(addr) => Some(V4::new(addr, cidr.prefix_len())),
            IpAddr::V6(_) => None,
        },
        _ => None,
    }
}

/// The IPv4 ranges to remove from the tunnel's routes for `rules`, as `a.b.c.d/n` text, sorted.
///
/// `tun_subnet` is the tunnel's own address with its length (`172.19.0.1/30`); it is never excluded.
pub fn route_excludes(rules: &[RoutingRule], tun_subnet: &str) -> Vec<String> {
    let mut include: Vec<V4> = NEVER_TUNNELLED_V4
        .iter()
        .filter_map(|c| V4::parse(c))
        .collect();
    // A person's own bypass of an address range. The built-in ones are the private ranges above, and the active
    // endpoint's own address has its host route; neither is added twice.
    include.extend(
        rules
            .iter()
            .filter(|r| !r.is_builtin() && r.action() == RuleAction::Bypass)
            .filter_map(v4_cidr),
    );

    let mut holes: Vec<V4> = rules
        .iter()
        .filter(|r| r.action() == RuleAction::Tunnel)
        .filter_map(v4_cidr)
        .collect();
    holes.extend(V4::parse(tun_subnet));

    let mut out = Vec::new();
    for prefix in include {
        cut(prefix, &holes, &mut out);
    }
    out.sort();
    out.dedup();
    // A range another range already holds adds nothing.
    let all = out.clone();
    out.retain(|p| !all.iter().any(|q| q != p && q.contains(p)));
    out.iter().map(V4::show).collect()
}

/// The addresses the tunnel adapter can take, in order of preference: four corners of the private ranges.
pub const TUN_ADDRESS_CHOICES: [&str; 4] = [
    "172.19.0.1/30",
    "172.29.207.1/30",
    "10.207.207.1/30",
    "192.168.207.1/30",
];

/// The tunnel's address for a machine whose networks are `in_use` (each an address and a prefix length; a
/// gateway is a `/32`). A network's router sharing the tunnel's own address leaves the tunnel no way out, and
/// these ranges are the ones campus and office networks hand out (T258).
///
/// Only a `/16` or narrower counts: a wider route is another program's catch-all, which covers every address
/// without using any. With every choice taken, the usual one.
pub fn pick_tun_address(in_use: &[(Ipv4Addr, u8)]) -> &'static str {
    let taken: Vec<V4> = in_use
        .iter()
        .filter(|(_, bits)| (16..=32).contains(bits))
        .filter_map(|(address, bits)| V4::parse(&format!("{address}/{bits}")))
        .collect();
    TUN_ADDRESS_CHOICES
        .iter()
        .copied()
        .find(|choice| V4::parse(choice).is_some_and(|c| !taken.iter().any(|t| t.overlaps(&c))))
        .unwrap_or(TUN_ADDRESS_CHOICES[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use dnet_core::builtin_rules::builtin_rules;
    use dnet_core::rule::IpCidr;

    const TUN: &str = "172.19.0.1/30";

    fn covered(list: &[String], ip: &str) -> bool {
        let ip: Ipv4Addr = ip.parse().unwrap();
        list.iter()
            .any(|p| V4::parse(p).unwrap().contains(&V4::new(ip, 32)))
    }

    fn user(rule: &str, action: RuleAction, precedence: u32) -> RoutingRule {
        RoutingRule::user(
            RuleMatcher::IpCidr(IpCidr::parse(rule).unwrap()),
            action,
            precedence,
        )
        .unwrap()
    }

    #[test]
    fn the_private_ranges_are_kept_out_of_the_tunnel() {
        let list = route_excludes(&builtin_rules(None), TUN);
        for ip in [
            "10.77.7.7",
            "10.255.255.255",
            "172.16.0.1",
            "172.20.5.5",
            "172.31.255.254",
            "192.168.77.5",
            "192.168.0.1",
            "100.64.9.9",
            "100.127.255.254",
        ] {
            assert!(covered(&list, ip), "{ip} should be kept out of the tunnel");
        }
    }

    #[test]
    fn public_and_stand_in_addresses_stay_in_the_tunnel() {
        let list = route_excludes(&builtin_rules(None), TUN);
        for ip in [
            "8.8.8.8",
            "3.228.228.84",
            "1.1.1.1",
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "198.18.5.5",
            "198.19.255.255",
            "11.0.0.1",
            "192.169.0.1",
        ] {
            assert!(!covered(&list, ip), "{ip} must stay in the tunnel");
        }
    }

    #[test]
    fn the_origin_hosts_inside_the_private_range_stay_in_the_tunnel() {
        let list = route_excludes(&builtin_rules(None), TUN);
        for host in dnet_core::origin::TUNNEL_ORIGIN_HOSTS {
            assert!(!covered(&list, host), "{host} is sent through the tunnel");
        }
        // The rest of the same /8 is still local.
        assert!(covered(&list, "10.9.0.253"));
        assert!(covered(&list, "10.66.0.2"));
    }

    #[test]
    fn the_tunnels_own_subnet_is_never_excluded() {
        let list = route_excludes(&builtin_rules(None), TUN);
        for ip in ["172.19.0.0", "172.19.0.1", "172.19.0.2", "172.19.0.3"] {
            assert!(!covered(&list, ip), "{ip} is the tunnel's own");
        }
        assert!(covered(&list, "172.19.0.4"));
        assert!(covered(&list, "172.18.255.255"));
    }

    #[test]
    fn a_rule_that_tunnels_a_private_range_keeps_it_in_the_tunnel() {
        let mut rules = builtin_rules(None);
        rules.push(user("192.168.50.0/24", RuleAction::Tunnel, 500));
        let list = route_excludes(&rules, TUN);
        assert!(!covered(&list, "192.168.50.7"));
        assert!(!covered(&list, "192.168.50.255"));
        assert!(covered(&list, "192.168.49.255"));
        assert!(covered(&list, "192.168.51.0"));
    }

    #[test]
    fn a_rule_that_tunnels_everything_private_excludes_nothing_of_it() {
        let mut rules = builtin_rules(None);
        rules.push(user("10.0.0.0/8", RuleAction::Tunnel, 500));
        let list = route_excludes(&rules, TUN);
        assert!(!covered(&list, "10.1.2.3"));
        assert!(covered(&list, "192.168.1.1"));
    }

    #[test]
    fn a_persons_bypass_of_a_public_range_is_kept_out_of_the_tunnel_too() {
        let mut rules = builtin_rules(None);
        rules.push(user("203.0.113.0/24", RuleAction::Bypass, 500));
        let list = route_excludes(&rules, TUN);
        assert!(covered(&list, "203.0.113.9"));
        assert!(!covered(&list, "203.0.114.9"));
    }

    #[test]
    fn a_tunnel_rule_inside_a_persons_bypass_is_carved_out_of_it() {
        let mut rules = builtin_rules(None);
        rules.push(user("203.0.113.0/24", RuleAction::Bypass, 500));
        rules.push(user("203.0.113.128/25", RuleAction::Tunnel, 501));
        let list = route_excludes(&rules, TUN);
        assert!(covered(&list, "203.0.113.5"));
        assert!(covered(&list, "203.0.113.127"));
        assert!(!covered(&list, "203.0.113.128"));
        assert!(!covered(&list, "203.0.113.200"));
    }

    #[test]
    fn the_list_is_sorted_has_no_overlaps_and_is_small() {
        let list = route_excludes(&builtin_rules(None), TUN);
        let parsed: Vec<V4> = list.iter().map(|p| V4::parse(p).unwrap()).collect();
        let mut sorted = parsed.clone();
        sorted.sort();
        assert_eq!(parsed, sorted);
        for (i, a) in parsed.iter().enumerate() {
            for b in &parsed[i + 1..] {
                assert!(!a.overlaps(b), "{} overlaps {}", a.show(), b.show());
            }
        }
        assert!(list.len() <= 80, "{} entries", list.len());
        // Every entry is inside one of the four ranges.
        let always: Vec<V4> = NEVER_TUNNELLED_V4
            .iter()
            .map(|c| V4::parse(c).unwrap())
            .collect();
        assert!(parsed.iter().all(|p| always.iter().any(|r| r.contains(p))));
    }

    #[test]
    fn the_same_rules_always_give_the_same_list() {
        let rules = builtin_rules(None);
        assert_eq!(route_excludes(&rules, TUN), route_excludes(&rules, TUN));
    }

    #[test]
    fn host_bits_in_a_rule_are_ignored() {
        let mut rules = builtin_rules(None);
        rules.push(user("192.168.50.77/24", RuleAction::Tunnel, 500));
        let list = route_excludes(&rules, TUN);
        assert!(!covered(&list, "192.168.50.1"));
    }

    #[test]
    fn a_tunnel_subnet_that_is_not_an_address_is_ignored_not_fatal() {
        let list = route_excludes(&builtin_rules(None), "nonsense");
        assert!(covered(&list, "192.168.1.1"));
    }

    fn net(address: &str, bits: u8) -> (Ipv4Addr, u8) {
        (address.parse().unwrap(), bits)
    }

    /// T258: a network that already uses the usual range (its router may be 172.19.0.1) must not meet the
    /// tunnel's own address, or nothing works on it.
    #[test]
    fn t258_the_tunnel_takes_an_address_the_local_network_does_not_use() {
        assert_eq!(pick_tun_address(&[]), TUN);
        assert_eq!(pick_tun_address(&[net("192.168.1.0", 24)]), TUN);
        assert_eq!(pick_tun_address(&[net("172.19.4.0", 24)]), TUN);
        for taken in [
            net("172.19.0.0", 24),
            net("172.19.0.0", 16),
            net("172.19.0.1", 32), // a router with the tunnel's own address
        ] {
            assert_eq!(pick_tun_address(&[taken]), "172.29.207.1/30", "{taken:?}");
        }
        assert_eq!(
            pick_tun_address(&[net("172.19.0.0", 16), net("172.29.0.0", 16)]),
            "10.207.207.1/30"
        );
    }

    /// Another program's catch-all routes cover every address without using any of them.
    #[test]
    fn t258_a_catch_all_route_does_not_count_as_a_network_in_use() {
        let catch_all = [
            net("0.0.0.0", 1),
            net("128.0.0.0", 1),
            net("172.16.0.0", 12),
        ];
        assert_eq!(pick_tun_address(&catch_all), TUN);
    }

    #[test]
    fn t258_with_every_choice_taken_the_usual_one_is_used() {
        let all = [
            net("172.19.0.0", 16),
            net("172.29.0.0", 16),
            net("10.207.0.0", 16),
            net("192.168.207.0", 24),
        ];
        assert_eq!(pick_tun_address(&all), TUN);
    }
}
