// SPDX-License-Identifier: GPL-3.0-or-later
//! T224 — noticing that something else is answering for the router (ADR-0011 §3.1).
//!
//! The classic attack on a shared network: another device on the same segment tells everyone "I am the router" (ARP
//! poisoning), so what has not yet entered the tunnel passes through it first. From this computer the only thing that shows
//! is the hardware address the neighbour table holds for the router's address: it changes, and, while the attack goes on,
//! changes back and forth as the real router answers too.
//!
//! This is a pure state machine over those readings. It decides nothing about the connection and sends nothing to anyone:
//! what it finds becomes a signal for the person to read (ADR-0011 §2: never contact the other device). No I/O, no clock.
//!
//! **What it will not say.** A changed hardware address is also what a router replaced with another, or a pair of routers
//! sharing an address (VRRP/HSRP), looks like. So a single change is a *Warning* ("looks like an attempt", with both
//! addresses shown so the person can judge), and only a gateway that keeps changing, [`FLAP_CHANGES`] times inside
//! [`FLAP_WINDOW`], is *Critical*. The same router address on another network (192.168.1.1 is everywhere) is never a
//! change: tracking starts again whenever the adapter or the router's address differs from the last reading, and
//! [`GatewayWatch::forget`] drops it when the adapter's connection ends.
//! **Silence is not a change.** A reading with no hardware address (the entry expired or was not found) tells nothing and
//! leaves what is remembered as it was.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::ids::InterfaceId;
use crate::security_signal::SignalLevel;

/// A hardware (MAC) address.
pub type Mac = [u8; 6];

/// This many changes inside [`FLAP_WINDOW`] is a gateway that is being fought over.
pub const FLAP_CHANGES: usize = 3;
/// How far back changes are counted.
pub const FLAP_WINDOW: Duration = Duration::from_secs(600);

/// One reading of the neighbour table for the router of an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub interface: InterfaceId,
    pub gateway: Ipv4Addr,
    /// Which network the adapter is joined to (the system's own identifier for it; 0 when it has none). A router address
    /// is not enough: moving from one Wi-Fi to another on the same adapter often keeps `192.168.1.1`.
    pub network: u128,
    /// The hardware address the table holds for `gateway`; `None` when it holds none that means anything.
    pub mac: Option<Mac>,
}

/// What was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    /// The router's hardware address is different from the one remembered on this connection.
    Changed,
    /// It keeps changing.
    Flapping,
}

/// A router whose hardware address is not the one it had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    pub kind: FindingKind,
    pub interface: InterfaceId,
    pub gateway: Ipv4Addr,
    /// The hardware address remembered on this connection.
    pub was: Mac,
    /// The one the table holds now.
    pub now: Mac,
    /// How many changes in the last [`FLAP_WINDOW`], this one included.
    pub changes: usize,
}

/// `aa:bb:cc:dd:ee:ff`.
pub fn mac_text(mac: Mac) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

impl Finding {
    /// How serious, a title that is fixed for the kind (variable words go in the facts: a flood of distinct titles must not
    /// push a serious signal out of the log), and the details to keep.
    pub fn describe(&self) -> (SignalLevel, &'static str, Vec<(&'static str, String)>) {
        let (level, title) = match self.kind {
            FindingKind::Changed => (
                SignalLevel::Warning,
                "The hardware address answering for your router changed",
            ),
            FindingKind::Flapping => (
                SignalLevel::Critical,
                "Two devices keep taking turns answering for your router",
            ),
        };
        let facts = vec![
            ("Router's address", self.gateway.to_string()),
            ("Remembered hardware address", mac_text(self.was)),
            ("Now answering", mac_text(self.now)),
            ("Changes in the last 10 minutes", self.changes.to_string()),
            ("Network adapter", self.interface.luid().to_string()),
        ];
        (level, title, facts)
    }
}

#[derive(Debug, Clone)]
struct Tracking {
    gateway: Ipv4Addr,
    network: u128,
    mac: Mac,
    changes: VecDeque<Instant>,
}

/// Remembers the router's hardware address on each adapter's current connection and notices when it changes. One adapter's
/// readings never disturb another's (Wi-Fi and a cable can be up together).
#[derive(Debug, Clone, Default)]
pub struct GatewayWatch {
    tracking: HashMap<InterfaceId, Tracking>,
}

impl GatewayWatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one reading taken at `now`. `Some` when the router's hardware address is not the one remembered.
    pub fn observe(&mut self, reading: Reading, now: Instant) -> Option<Finding> {
        // No hardware address: the table says nothing. Not a change, and nothing to remember.
        let mac = reading.mac?;
        // A network of 0 is "the system would not say" (no Wi-Fi name this time: a failed read, a refused permission): it is
        // compatible with any remembered network, so a name that cannot be read for a moment does not make the router a new one
        // and absorb a change that happened in that moment. A name that was unknown and is now known is adopted.
        let known = self.tracking.get_mut(&reading.interface).filter(|t| {
            t.gateway == reading.gateway
                && (t.network == reading.network || t.network == 0 || reading.network == 0)
        });
        let Some(tracking) = known else {
            // A new adapter or a different router address is a different network (or the first reading): begin again.
            self.tracking.insert(
                reading.interface,
                Tracking {
                    gateway: reading.gateway,
                    network: reading.network,
                    mac,
                    changes: VecDeque::new(),
                },
            );
            return None;
        };
        if tracking.network == 0 {
            tracking.network = reading.network;
        }
        if tracking.mac == mac {
            return None;
        }
        while tracking
            .changes
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > FLAP_WINDOW)
        {
            tracking.changes.pop_front();
        }
        tracking.changes.push_back(now);
        let was = std::mem::replace(&mut tracking.mac, mac);
        let changes = tracking.changes.len();
        Some(Finding {
            kind: if changes >= FLAP_CHANGES {
                FindingKind::Flapping
            } else {
                FindingKind::Changed
            },
            interface: reading.interface,
            gateway: reading.gateway,
            was,
            now: mac,
            changes,
        })
    }

    /// The adapter's connection ended (it went down, or joined another network): what was remembered is about a network that
    /// is no longer this one.
    pub fn forget(&mut self, interface: InterfaceId) {
        self.tracking.remove(&interface);
    }

    /// Only these adapters are still up with a router: every other one has been left, so what was remembered of it is dropped.
    pub fn keep_only(&mut self, present: &[InterfaceId]) {
        self.tracking.retain(|id, _| present.contains(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: Mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const OTHER: Mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    fn wifi() -> InterfaceId {
        InterfaceId::new(7)
    }

    fn read(mac: Option<Mac>) -> Reading {
        Reading {
            interface: wifi(),
            gateway: GW,
            network: 1,
            mac,
        }
    }

    fn at(s: u64, t0: Instant) -> Instant {
        t0 + Duration::from_secs(s)
    }

    #[test]
    fn the_first_reading_and_an_unchanged_one_find_nothing() {
        let t0 = Instant::now();
        let mut w = GatewayWatch::new();
        assert_eq!(w.observe(read(Some(ROUTER)), t0), None);
        for s in 1..50 {
            assert_eq!(w.observe(read(Some(ROUTER)), at(s * 5, t0)), None);
        }
    }

    #[test]
    fn a_different_hardware_address_for_the_same_router_is_one_warning_with_both_addresses() {
        let t0 = Instant::now();
        let mut w = GatewayWatch::new();
        w.observe(read(Some(ROUTER)), t0);
        let f = w.observe(read(Some(OTHER)), at(30, t0)).expect("a change");
        assert_eq!(
            (f.kind, f.was, f.now, f.changes),
            (FindingKind::Changed, ROUTER, OTHER, 1)
        );
        let (level, title, facts) = f.describe();
        assert_eq!(level, SignalLevel::Warning);
        assert!(title.contains("changed"));
        assert!(facts.contains(&(
            "Remembered hardware address",
            "00:11:22:33:44:55".to_owned()
        )));
        assert!(facts.contains(&("Now answering", "aa:bb:cc:dd:ee:ff".to_owned())));
        // Staying on the new address is not another finding.
        assert_eq!(w.observe(read(Some(OTHER)), at(35, t0)), None);
    }

    /// An attacker and the real router answer in turn: the third change inside ten minutes is serious.
    #[test]
    fn a_router_that_keeps_changing_is_critical() {
        let t0 = Instant::now();
        let mut w = GatewayWatch::new();
        w.observe(read(Some(ROUTER)), t0);
        let a = w.observe(read(Some(OTHER)), at(10, t0)).unwrap();
        let b = w.observe(read(Some(ROUTER)), at(20, t0)).unwrap();
        let c = w.observe(read(Some(OTHER)), at(30, t0)).unwrap();
        assert_eq!(
            [a.kind, b.kind, c.kind],
            [
                FindingKind::Changed,
                FindingKind::Changed,
                FindingKind::Flapping
            ]
        );
        assert_eq!(c.changes, FLAP_CHANGES);
        assert_eq!(c.describe().0, SignalLevel::Critical);
    }

    #[test]
    fn changes_older_than_the_window_do_not_count_towards_flapping() {
        let t0 = Instant::now();
        let mut w = GatewayWatch::new();
        w.observe(read(Some(ROUTER)), t0);
        w.observe(read(Some(OTHER)), at(10, t0)).unwrap();
        w.observe(read(Some(ROUTER)), at(20, t0)).unwrap();
        let late = at(20 + FLAP_WINDOW.as_secs() + 1, t0);
        let f = w.observe(read(Some(OTHER)), late).unwrap();
        assert_eq!((f.kind, f.changes), (FindingKind::Changed, 1));
    }

    /// 192.168.1.1 is on a great many networks: a different adapter, or a different router address, is a different
    /// network and never a change.
    #[test]
    fn another_adapter_or_another_router_address_is_a_new_network_not_a_change() {
        let t0 = Instant::now();
        let mut w = GatewayWatch::new();
        w.observe(read(Some(ROUTER)), t0);
        let ethernet = Reading {
            interface: InterfaceId::new(9),
            gateway: GW,
            network: 2,
            mac: Some(OTHER),
        };
        assert_eq!(w.observe(ethernet, at(5, t0)), None);
        let elsewhere = Reading {
            interface: InterfaceId::new(9),
            gateway: Ipv4Addr::new(10, 0, 0, 1),
            network: 2,
            mac: Some(ROUTER),
        };
        assert_eq!(w.observe(elsewhere, at(10, t0)), None);
    }

    #[test]
    fn forgetting_an_adapter_starts_again_so_the_next_network_is_not_compared_with_the_last() {
        let t0 = Instant::now();
        let mut w = GatewayWatch::new();
        w.observe(read(Some(ROUTER)), t0);
        w.forget(wifi());
        assert_eq!(
            w.observe(read(Some(OTHER)), at(60, t0)),
            None,
            "a new connection"
        );
        // Forgetting some other adapter changes nothing.
        w.forget(InterfaceId::new(99));
        assert!(w.observe(read(Some(ROUTER)), at(65, t0)).is_some());
    }

    #[test]
    fn silence_is_not_a_change_and_does_not_erase_what_is_remembered() {
        let t0 = Instant::now();
        let mut w = GatewayWatch::new();
        w.observe(read(Some(ROUTER)), t0);
        for s in 1..20 {
            assert_eq!(w.observe(read(None), at(s, t0)), None);
        }
        assert_eq!(
            w.observe(read(Some(ROUTER)), at(30, t0)),
            None,
            "the same one after the gap"
        );
        assert!(
            w.observe(read(Some(OTHER)), at(35, t0)).is_some(),
            "and a different one is still noticed"
        );
    }

    #[test]
    fn the_titles_are_fixed_per_kind_and_the_variable_words_are_in_the_facts() {
        let mk = |was, now| Finding {
            kind: FindingKind::Changed,
            interface: wifi(),
            gateway: GW,
            was,
            now,
            changes: 1,
        };
        assert_eq!(
            mk(ROUTER, OTHER).describe().1,
            mk(OTHER, ROUTER).describe().1
        );
    }

    #[test]
    fn a_mac_is_written_as_lowercase_pairs() {
        assert_eq!(
            mac_text([0, 1, 0xab, 0xcd, 0xef, 0xff]),
            "00:01:ab:cd:ef:ff"
        );
    }

    /// Wi-Fi and a cable can be up together, each with its own router: readings alternating between them never look like
    /// a change on either.
    #[test]
    fn two_adapters_up_together_are_tracked_apart() {
        let t0 = Instant::now();
        let mut w = GatewayWatch::new();
        let cable = |mac| Reading {
            interface: InterfaceId::new(9),
            gateway: Ipv4Addr::new(10, 0, 0, 1),
            network: 2,
            mac: Some(mac),
        };
        for s in 0..20 {
            assert_eq!(w.observe(read(Some(ROUTER)), at(s * 10, t0)), None);
            assert_eq!(w.observe(cable(OTHER), at(s * 10 + 1, t0)), None);
        }
        assert!(
            w.observe(read(Some(OTHER)), at(300, t0)).is_some(),
            "a change on one is still noticed"
        );
    }

    #[test]
    fn an_adapter_that_is_gone_is_forgotten_when_the_present_ones_are_listed() {
        let t0 = Instant::now();
        let mut w = GatewayWatch::new();
        w.observe(read(Some(ROUTER)), t0);
        w.keep_only(&[InterfaceId::new(99)]);
        assert_eq!(
            w.observe(read(Some(OTHER)), at(60, t0)),
            None,
            "a new connection, not a change"
        );
        w.keep_only(&[wifi()]);
        assert!(
            w.observe(read(Some(ROUTER)), at(65, t0)).is_some(),
            "still tracked while present"
        );
    }

    /// The same adapter joined to another Wi-Fi that also uses 192.168.1.1: a different router, and not a change.
    #[test]
    fn the_same_adapter_and_router_address_on_another_network_is_not_a_change() {
        let t0 = Instant::now();
        let mut w = GatewayWatch::new();
        w.observe(read(Some(ROUTER)), t0);
        let next_door = Reading {
            network: 2,
            ..read(Some(OTHER))
        };
        assert_eq!(w.observe(next_door, at(30, t0)), None);
        // And back on the first network it is compared with what was last seen there, which is the second one's router.
        assert!(
            w.observe(read(Some(ROUTER)), at(60, t0)).is_none(),
            "a different network again"
        );
    }

    /// A Wi-Fi name that cannot be read for a moment must not make the router a new network and absorb a change made then.
    #[test]
    fn an_unknown_network_name_for_a_moment_does_not_reset_what_is_remembered() {
        let t0 = Instant::now();
        let mut w = GatewayWatch::new();
        w.observe(read(Some(ROUTER)), t0);
        let unnamed = Reading {
            network: 0,
            ..read(Some(OTHER))
        };
        assert!(
            w.observe(unnamed, at(30, t0)).is_some(),
            "the change is noticed although the name was not read"
        );
        // And a name that was unknown and is now known is adopted, not treated as another network.
        let mut v = GatewayWatch::new();
        v.observe(
            Reading {
                network: 0,
                ..read(Some(ROUTER))
            },
            t0,
        );
        assert_eq!(v.observe(read(Some(ROUTER)), at(5, t0)), None);
        assert!(v.observe(read(Some(OTHER)), at(10, t0)).is_some());
    }
}
