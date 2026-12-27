// SPDX-License-Identifier: GPL-3.0-or-later
//! T226 — noticing that a device on the network is trying this computer's ports (ADR-0011 §3.2).
//!
//! On a shared network the first thing an attacker does is look for a door: many connection attempts, to many different ports,
//! from one address. The firewall already refuses them; this counts what it refused, so the person can know it was tried.
//! A pure state machine over "an inbound connection was refused" events. It decides nothing about the connection and sends
//! nothing to anyone: what it finds becomes a signal (ADR-0011 §2).
//!
//! **What counts.** Only an inbound attempt to this computer's own unicast address. Broadcast and multicast chatter (name
//! lookups, printer and media discovery, DHCP) is refused constantly on every shared network and is not an attempt on this
//! computer, so it is ignored. So are attempts on the ports this computer's own connections use ([`REPLY_PORTS_FROM`]).
//! **What it says.** One address that tried [`SCAN_PORTS`] different ports inside [`WINDOW`] is a *Notice* ("tried several
//! ports"); [`SWEEP_PORTS`] is a *Warning* ("swept"); and [`SENSITIVE_HITS`] attempts on ports that carry remote access or file
//! sharing (445, 3389, 135, 139, 22, 5985 ...) is a *Notice* however few ports in all: they are what a person looking for a way
//! in tries first. Each tier is reported once per address until it has been quiet for [`QUIET`].
//! **What it will not say.** The address is the other device's, which on a shared network is shared by anything behind it, and a
//! source address can be forged. It is shown as what was seen, not as who.
//! **Bounds.** At most [`MAX_SOURCES`] addresses are followed (the least recently seen is let go first), each keeps at most
//! [`MAX_PORTS_KEPT`] ports, so an attacker who sends from many forged addresses or to many ports cannot grow memory.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::security_signal::SignalLevel;

/// Distinct ports from one address inside the window for a Notice.
pub const SCAN_PORTS: usize = 10;
/// ... for a Warning.
pub const SWEEP_PORTS: usize = 100;
/// Attempts on sensitive ports from one address for a Notice, however few ports in all.
pub const SENSITIVE_HITS: usize = 3;
/// How far back attempts are counted.
pub const WINDOW: Duration = Duration::from_secs(60);
/// How long an address must be silent before a tier can be reported for it again.
pub const QUIET: Duration = Duration::from_secs(600);
/// The most addresses followed at once.
pub const MAX_SOURCES: usize = 256;
/// The most distinct ports kept per address.
pub const MAX_PORTS_KEPT: usize = 128;

/// The ports the system hands to this computer's own outgoing connections start here. A packet arriving there after the
/// connection has closed is refused like a probe, so these are not counted (T254). Nothing an intruder looks for first
/// listens this high; the firewall refuses them all the same.
pub const REPLY_PORTS_FROM: u16 = 49_152;

/// Ports that carry remote access or file sharing, which an attacker tries first.
pub const SENSITIVE_PORTS: [u16; 9] = [21, 22, 23, 135, 139, 445, 3389, 5900, 5985];

/// The transport of an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    Tcp,
    Udp,
}

/// One inbound attempt the firewall refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub remote: IpAddr,
    /// The address on this computer that was tried.
    pub local: IpAddr,
    pub local_port: u16,
    pub transport: Transport,
}

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// Several ports, or a few sensitive ones.
    Several,
    /// A sweep.
    Sweep,
}

/// A device that has been trying this computer's ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub remote: IpAddr,
    pub tier: Tier,
    /// Distinct ports tried inside the window.
    pub ports: usize,
    /// The first few, in order, for the person to see what was looked for.
    pub examples: Vec<(Transport, u16)>,
    /// The sensitive ones among them.
    pub sensitive: Vec<u16>,
}

impl Finding {
    /// How serious, a title fixed for the tier (the address and ports go in the facts), and the details to keep.
    pub fn describe(&self) -> (SignalLevel, &'static str, Vec<(&'static str, String)>) {
        let (level, title) = match self.tier {
            Tier::Several => (
                SignalLevel::Notice,
                "A device on this network tried several ports on this computer",
            ),
            Tier::Sweep => (
                SignalLevel::Warning,
                "A device on this network swept this computer's ports",
            ),
        };
        let list = |ports: &[u16]| {
            ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let tried = self
            .examples
            .iter()
            .map(|(t, p)| format!("{}{}", p, if *t == Transport::Udp { "/udp" } else { "" }))
            .collect::<Vec<_>>()
            .join(", ");
        let mut facts = vec![
            ("From", self.remote.to_string()),
            ("Different ports tried", self.ports.to_string()),
            ("Some of them", tried),
        ];
        if !self.sensitive.is_empty() {
            facts.push((
                "Remote access and sharing ports among them",
                list(&self.sensitive),
            ));
        }
        facts.push((
            "What was done",
            "The firewall refused every attempt".to_owned(),
        ));
        (level, title, facts)
    }
}

#[derive(Debug, Clone)]
struct Source {
    /// Distinct (transport, port) tried, with when each was last tried.
    ports: HashMap<(Transport, u16), Instant>,
    last_seen: Instant,
    /// The highest tier reported for this address since it was last quiet.
    reported: Option<Tier>,
    /// Whether the sensitive-ports finding has been reported since it was last quiet.
    reported_sensitive: bool,
}

/// Counts refused inbound attempts per address.
#[derive(Debug, Clone, Default)]
pub struct ProbeWatch {
    sources: HashMap<IpAddr, Source>,
}

/// Whether `ip` is a broadcast or multicast address, which no one "tries" on this computer in particular.
fn is_chatter(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

impl ProbeWatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many addresses are being followed.
    pub fn len(&self) -> usize {
        self.sources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    /// Apply one refused attempt seen at `now`. `Some` the first time an address reaches a tier since it was last quiet.
    pub fn observe(&mut self, attempt: Attempt, now: Instant) -> Option<Finding> {
        // Attempts at a broadcast or multicast address, or from one, are discovery chatter, not an attempt on this computer.
        if is_chatter(attempt.local)
            || is_chatter(attempt.remote)
            || attempt.remote.is_unspecified()
            || attempt.remote.is_loopback()
            || attempt.local_port >= REPLY_PORTS_FROM
        {
            return None;
        }
        if !self.sources.contains_key(&attempt.remote) && self.sources.len() >= MAX_SOURCES {
            // Full: the address seen least recently makes room, so a flood of forged sources cannot grow the table.
            let stalest = self
                .sources
                .iter()
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(ip, _)| *ip)?;
            self.sources.remove(&stalest);
        }
        let source = self
            .sources
            .entry(attempt.remote)
            .or_insert_with(|| Source {
                ports: HashMap::new(),
                last_seen: now,
                reported: None,
                reported_sensitive: false,
            });
        // Silent for long enough: a new episode.
        if now.saturating_duration_since(source.last_seen) >= QUIET {
            source.reported = None;
            source.reported_sensitive = false;
        }
        source.last_seen = now;
        source
            .ports
            .retain(|_, at| now.saturating_duration_since(*at) <= WINDOW);
        let key = (attempt.transport, attempt.local_port);
        if source.ports.contains_key(&key) || source.ports.len() < MAX_PORTS_KEPT {
            source.ports.insert(key, now);
        }
        let count = source.ports.len();
        let sensitive: Vec<u16> = source
            .ports
            .keys()
            .filter(|(_, p)| SENSITIVE_PORTS.contains(p))
            .map(|(_, p)| *p)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let tier = if count >= SWEEP_PORTS {
            Some(Tier::Sweep)
        } else if count >= SCAN_PORTS {
            Some(Tier::Several)
        } else {
            None
        };
        let new_tier = tier.filter(|t| source.reported.is_none_or(|r| *t > r));
        let new_sensitive = tier.is_none()
            && sensitive.len() >= SENSITIVE_HITS
            && !source.reported_sensitive
            && source.reported.is_none();
        if new_tier.is_none() && !new_sensitive {
            return None;
        }
        let tier = new_tier.unwrap_or(Tier::Several);
        source.reported = Some(source.reported.map_or(tier, |r| r.max(tier)));
        if new_sensitive {
            source.reported_sensitive = true;
        }
        let mut examples: Vec<(Transport, u16)> = source.ports.keys().copied().collect();
        examples.sort_unstable();
        examples.truncate(8);
        Some(Finding {
            remote: attempt.remote,
            tier,
            ports: count,
            examples,
            sensitive,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    const ME: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    const THEM: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77));

    fn tcp(remote: IpAddr, port: u16) -> Attempt {
        Attempt {
            remote,
            local: ME,
            local_port: port,
            transport: Transport::Tcp,
        }
    }

    fn at(s: u64, t0: Instant) -> Instant {
        t0 + Duration::from_secs(s)
    }

    /// Seen on the owner's computer (T254): "a device tried several ports" naming public addresses. A packet that
    /// reaches a connection this computer has just closed is refused like any other, on the port Windows picked for it.
    #[test]
    fn t254_late_replies_to_this_computers_own_connections_are_not_a_scan() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        for p in 0..200 {
            assert_eq!(w.observe(tcp(THEM, REPLY_PORTS_FROM + p), at(0, t0)), None);
        }
        assert!(w.is_empty(), "they are not even followed");
        for p in 1000..1009 {
            assert_eq!(w.observe(tcp(THEM, p), at(1, t0)), None);
        }
        let found = w.observe(tcp(THEM, 1009), at(1, t0));
        assert_eq!(
            found.map(|f| f.ports),
            Some(10),
            "only the real tries count"
        );
    }

    #[test]
    fn a_few_refused_attempts_find_nothing() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        for p in 1000..1009 {
            assert_eq!(
                w.observe(tcp(THEM, p), at(0, t0)),
                None,
                "nine ports is not a scan"
            );
        }
    }

    #[test]
    fn ten_different_ports_inside_a_minute_is_one_notice_and_only_one() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        let mut found = Vec::new();
        for (i, p) in (2000..2060).enumerate() {
            found.extend(w.observe(tcp(THEM, p), at(i as u64 / 4, t0)));
        }
        assert_eq!(
            found.len(),
            1,
            "reported once for the tier, not for every port after"
        );
        let f = &found[0];
        assert_eq!((f.tier, f.remote), (Tier::Several, THEM));
        assert_eq!(f.ports, SCAN_PORTS);
        let (level, title, facts) = f.describe();
        assert_eq!(level, SignalLevel::Notice);
        assert!(title.contains("several ports"));
        assert!(facts.contains(&("From", "192.168.1.77".to_owned())));
    }

    #[test]
    fn a_hundred_ports_is_a_sweep_reported_in_addition() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        let mut tiers = Vec::new();
        for (i, p) in (1..=150u16).enumerate() {
            tiers.extend(
                w.observe(tcp(THEM, p), at(i as u64 / 10, t0))
                    .map(|f| f.tier),
            );
        }
        assert_eq!(tiers, vec![Tier::Several, Tier::Sweep]);
    }

    #[test]
    fn the_same_port_again_and_again_is_one_port_not_a_scan() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        for i in 0..500u64 {
            assert_eq!(w.observe(tcp(THEM, 443), at(i / 10, t0)), None);
        }
    }

    #[test]
    fn a_few_attempts_on_remote_access_and_sharing_ports_are_noticed_however_few_ports() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        assert_eq!(w.observe(tcp(THEM, 445), at(0, t0)), None);
        assert_eq!(w.observe(tcp(THEM, 3389), at(1, t0)), None);
        let f = w
            .observe(tcp(THEM, 22), at(2, t0))
            .expect("three sensitive ports");
        assert_eq!(f.sensitive, vec![22, 445, 3389]);
        assert_eq!(f.tier, Tier::Several);
        assert_eq!(
            w.observe(tcp(THEM, 5985), at(3, t0)),
            None,
            "not again for the same episode"
        );
    }

    #[test]
    fn attempts_spread_over_more_than_a_minute_do_not_add_up() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        // One new port every 20 seconds: at most four are ever inside the window.
        for (i, p) in (3000..3100).enumerate() {
            assert_eq!(w.observe(tcp(THEM, p), at(i as u64 * 20, t0)), None);
        }
    }

    #[test]
    fn broadcast_and_multicast_chatter_is_not_an_attempt_on_this_computer() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        let multicast = IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250));
        let broadcast = IpAddr::V4(Ipv4Addr::BROADCAST);
        for p in 1..200 {
            let to_group = Attempt {
                local: multicast,
                ..tcp(THEM, p)
            };
            let to_all = Attempt {
                local: broadcast,
                ..tcp(THEM, p)
            };
            let v6 = Attempt {
                local: IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb)),
                ..tcp(THEM, p)
            };
            assert_eq!(w.observe(to_group, at(0, t0)), None);
            assert_eq!(w.observe(to_all, at(0, t0)), None);
            assert_eq!(w.observe(v6, at(0, t0)), None);
        }
        assert!(w.is_empty(), "chatter is not even remembered");
    }

    #[test]
    fn an_address_that_goes_quiet_can_be_reported_again() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        let first: Vec<_> = (0..20u16)
            .filter_map(|p| w.observe(tcp(THEM, 4000 + p), at(0, t0)))
            .collect();
        assert_eq!(first.len(), 1);
        let later = at(QUIET.as_secs() + 5, t0);
        let again: Vec<_> = (0..20u16)
            .filter_map(|p| w.observe(tcp(THEM, 5000 + p), later))
            .collect();
        assert_eq!(again.len(), 1, "a new episode");
    }

    #[test]
    fn many_forged_sources_and_many_ports_cannot_grow_memory() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        for i in 0..(MAX_SOURCES as u32 * 4) {
            let remote = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            w.observe(tcp(remote, 80), at(u64::from(i) / 100, t0));
        }
        assert!(w.len() <= MAX_SOURCES);
        for p in 1..=60_000u16 {
            w.observe(tcp(THEM, p), at(1_000 + u64::from(p) / 5_000, t0));
        }
        assert!(w.sources.values().all(|s| s.ports.len() <= MAX_PORTS_KEPT));
    }

    #[test]
    fn two_addresses_are_counted_apart() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        let other = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99));
        for p in 0..9u16 {
            assert_eq!(w.observe(tcp(THEM, 6000 + p), at(0, t0)), None);
            assert_eq!(w.observe(tcp(other, 7000 + p), at(0, t0)), None);
        }
    }

    #[test]
    fn udp_and_tcp_on_the_same_number_are_different_ports() {
        let t0 = Instant::now();
        let mut w = ProbeWatch::new();
        // Four numbers over both transports are eight ports, not four.
        for p in 0..4u16 {
            assert_eq!(w.observe(tcp(THEM, 9000 + p), at(0, t0)), None);
            let udp = Attempt {
                transport: Transport::Udp,
                ..tcp(THEM, 9000 + p)
            };
            assert_eq!(w.observe(udp, at(0, t0)), None);
        }
        assert_eq!(w.observe(tcp(THEM, 9100), at(0, t0)), None, "nine");
        let tenth = Attempt {
            transport: Transport::Udp,
            ..tcp(THEM, 9100)
        };
        let f = w.observe(tenth, at(0, t0)).expect("ten distinct ports");
        assert_eq!(f.ports, 10);
    }
}
