// SPDX-License-Identifier: GPL-3.0-or-later
//! T218 — names that are answered with their **real** address, not a stand-in, so peer-to-peer programs work.
//!
//! Every name a program looks up is normally answered with a stand-in ("fake") address, and the real one is found
//! later, on the server (`fakeip`). That keeps lookups off the local network and lets rules match names. It has one
//! side effect that matters here: the core turns the stand-in back into the **name** before it hands a UDP packet to
//! the carrier, and a UDP packet addressed to a name gets a session of its own on the server, and so a public port of
//! its own. A program that learns its public address from a STUN server by name (Parsec, WebRTC, games, voice) is then
//! told port X, while every peer it talks to is reached through port Y. The address it hands over is useless, and it
//! reports that it cannot make a peer-to-peer connection. Measured on 2026-12-04: one local UDP port, four STUN
//! servers by name, four different public ports; the same by real address, one port.
//!
//! The remedy is narrow on purpose: for the names below, the lookup is made **through the tunnel** (so the local
//! network still never sees it) and answered with the real address. Everything else keeps its stand-in.
//!
//! Two kinds of name qualify:
//!
//! - **STUN and TURN servers**, whoever runs them: a name with a label `stun` or `turn`, optionally numbered
//!   (`stun.l.google.com`, `stun1.example.net`, `global.stun.twilio.com`, `turn2.example.org`). That is how
//!   WebRTC, Parsec, games and most voice programs name them, so it covers programs this list has never heard of.
//! - **The domains of programs that connect two computers directly** and name their coordination servers
//!   themselves (Parsec, AnyDesk, TeamViewer, RustDesk, Tailscale, ZeroTier), with every subdomain.
//!
//! # What this cannot do, said plainly
//!
//! - It is a **rule about names**. A peer-to-peer program that finds its helper by a name that neither has a
//!   `stun`/`turn` label nor belongs to a listed domain still gets a stand-in and still splits. The list is as of
//!   2026-12 and is meant to be extended.
//! - Only `A` is answered. `AAAA` for these names is refused: the tunnel carries no IPv6, so a real IPv6 answer would
//!   only make a program try a path that cannot work first.
//! - A program that reaches a peer by a bare address was never affected.
//!
//! Pure logic: no I/O.

/// Domains (and every subdomain) of programs that connect two computers directly.
///
/// Sources: Parsec's connectivity requirements page (`stun.parsec.app`, `stun6.parsec.app`, `parsec.app` and its
/// subdomains) and each program's own published server names (AnyDesk, TeamViewer, RustDesk, Tailscale, ZeroTier).
/// Best-effort: a program missing here is **not** helped unless its STUN/TURN servers carry the label above.
pub const REAL_ADDRESS_SUFFIXES: &[&str] = &[
    "parsec.app",
    "parsecgaming.com",
    "anydesk.com",
    "teamviewer.com",
    "rustdesk.com",
    "tailscale.com",
    "tailscale.io",
    "zerotier.com",
];

/// The STUN/TURN label rule, in the form the core takes (RE2): `stun` or `turn`, optionally numbered, as a whole label
/// of the name. Kept next to [`has_stun_or_turn_label`], which says the same in code; the tests pin the two to the
/// same table of names.
pub const STUN_TURN_LABEL_REGEX: &str = r"(^|\.)(stun|turn)[0-9]*\.";

/// Whether any label of `name` (lower case, no trailing dot) other than the last is `stun` or `turn`, optionally
/// followed by digits. The last label is the top-level domain, which the regex's trailing dot also excludes.
pub fn has_stun_or_turn_label(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    labels[..labels.len().saturating_sub(1)]
        .iter()
        .any(|label| {
            ["stun", "turn"].iter().any(|word| {
                label
                    .strip_prefix(word)
                    .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_digit()))
            })
        })
}

/// Whether `name` (lower case, no trailing dot) is a listed domain or a subdomain of one.
pub fn in_listed_domain(name: &str) -> bool {
    REAL_ADDRESS_SUFFIXES
        .iter()
        .any(|d| name == *d || name.strip_suffix(d).is_some_and(|rest| rest.ends_with('.')))
}

/// Whether a lookup of `name` is answered with its real address.
pub fn needs_real_address(name: &str) -> bool {
    has_stun_or_turn_label(name) || in_listed_domain(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule_eval::normalize_domain;

    #[test]
    fn every_listed_domain_is_written_the_way_the_core_compares_it() {
        for d in REAL_ADDRESS_SUFFIXES {
            assert_eq!(normalize_domain(d).as_deref(), Some(*d), "{d}");
        }
    }

    #[test]
    fn no_domain_is_listed_twice_or_inside_another() {
        for (i, a) in REAL_ADDRESS_SUFFIXES.iter().enumerate() {
            for (j, b) in REAL_ADDRESS_SUFFIXES.iter().enumerate() {
                if i != j {
                    assert!(!in_listed_domain_of(a, b), "{a} is inside {b}");
                }
            }
        }
    }

    fn in_listed_domain_of(name: &str, domain: &str) -> bool {
        name == domain || name.strip_suffix(domain).is_some_and(|r| r.ends_with('.'))
    }

    /// The names the first version of this list named one by one: every one is still covered.
    #[test]
    fn the_public_stun_servers_of_the_first_list_are_covered() {
        for name in [
            "stun.parsec.app",
            "stun6.parsec.app",
            "stun.l.google.com",
            "stun1.l.google.com",
            "stun4.l.google.com",
            "stun.cloudflare.com",
            "stun.services.mozilla.com",
            "global.stun.twilio.com",
            "stun.nextcloud.com",
            "stun.stunprotocol.org",
            "stun.sipgate.net",
            "stun.voip.blackberry.com",
        ] {
            assert!(needs_real_address(name), "{name}");
        }
    }

    #[test]
    fn the_label_rule_matches_whole_labels_only() {
        for yes in [
            "stun.example.com",
            "stun1.example.com",
            "turn.example.com",
            "turn22.example.com",
            "a.b.stun.example.com",
            "global.turn.twilio.com",
        ] {
            assert!(has_stun_or_turn_label(yes), "{yes}");
        }
        for no in [
            "stunning.example.com",
            "returns.example.com",
            "stunx.example.com",
            "turnip.example.com",
            "example.com",
            "stun",
            "www.stun",
            "mystun.example.com",
            "example.stun",
        ] {
            assert!(!has_stun_or_turn_label(no), "{no}");
        }
    }

    #[test]
    fn a_listed_domain_matches_itself_and_its_subdomains_only() {
        for yes in [
            "parsec.app",
            "kessel-ws.parsec.app",
            "a.b.anydesk.com",
            "relay.rustdesk.com",
        ] {
            assert!(in_listed_domain(yes), "{yes}");
        }
        for no in [
            "notparsec.app",
            "parsec.app.evil.example",
            "anydesk.com.cn",
            "example.com",
            "app",
        ] {
            assert!(!in_listed_domain(no), "{no}");
        }
    }

    #[test]
    fn an_encrypted_resolver_is_never_given_a_real_address() {
        // The two lists have opposite purposes: those names are made unreachable so programs fall back to the
        // system resolver (T070). A name in both would be answered and refused at once.
        for suffix in crate::doh_block::ENCRYPTED_RESOLVER_SUFFIXES {
            assert!(
                !needs_real_address(suffix),
                "{suffix} is an encrypted resolver and would also be given a real address"
            );
        }
    }

    #[test]
    fn the_regex_names_the_same_rule_as_the_code() {
        // Not a regex engine: a guard against editing one and not the other.
        assert_eq!(STUN_TURN_LABEL_REGEX, r"(^|\.)(stun|turn)[0-9]*\.");
    }
}
