// SPDX-License-Identifier: GPL-3.0-or-later
//! T225 — noticing that the device handing out addresses on this network is not the one that was (ADR-0011 §3.3).
//!
//! A second DHCP server on a shared network is a common way to put a device in the middle: it answers a renewal faster than
//! the real one and hands out itself as the router and as the name server. From this computer the only thing that shows is the
//! address of the server the adapter's lease came from: it changes while the adapter stays on the same network.
//!
//! A pure state machine over those readings. It decides nothing about the connection and sends nothing to anyone: what it finds
//! becomes a signal (ADR-0011 §2). Like `gateway_watch`, a different adapter or a different network starts again, a reading
//! with no server says nothing and changes nothing, and the new server becomes the remembered one.
//!
//! **What it will not say.** Two servers that share a lease database (failover pairs) and a lease renewed through a relay look
//! the same, so a change is only a *Notice* ("unusual"), with both addresses shown. **What it cannot see:** a rogue server that
//! answered the first request on this network (it becomes the remembered one), and one that only ever answers other computers.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::ids::InterfaceId;
use crate::security_signal::SignalLevel;

/// One reading of the server an adapter's lease came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub interface: InterfaceId,
    /// Which network the adapter is joined to (0 when unknown): the same meaning as in `gateway_watch`.
    pub network: u128,
    /// The DHCP server's address; `None` when the adapter has no DHCP lease (a fixed address) or the system gave none.
    pub server: Option<Ipv4Addr>,
}

/// A DHCP server that is not the one the lease came from before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    pub interface: InterfaceId,
    pub was: Ipv4Addr,
    pub now: Ipv4Addr,
}

impl Finding {
    /// How serious, a fixed title, and the details to keep.
    pub fn describe(&self) -> (SignalLevel, &'static str, Vec<(&'static str, String)>) {
        (
            SignalLevel::Notice,
            "A different device is now handing out addresses on this network",
            vec![
                ("Remembered address server", self.was.to_string()),
                ("Now", self.now.to_string()),
                ("Network adapter", self.interface.luid().to_string()),
            ],
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct Tracking {
    network: u128,
    server: Ipv4Addr,
}

/// Remembers each adapter's DHCP server on its current network.
#[derive(Debug, Clone, Default)]
pub struct DhcpWatch {
    tracking: HashMap<InterfaceId, Tracking>,
}

impl DhcpWatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one reading. `Some` when the server is not the one remembered on this network.
    pub fn observe(&mut self, reading: Reading) -> Option<Finding> {
        let server = reading.server?;
        match self.tracking.get_mut(&reading.interface) {
            // A network of 0 is "unknown": compatible with any, as in `gateway_watch`.
            Some(t) if t.network == reading.network || t.network == 0 || reading.network == 0 => {
                if t.network == 0 {
                    t.network = reading.network;
                }
                if t.server == server {
                    return None;
                }
                let was = std::mem::replace(&mut t.server, server);
                Some(Finding {
                    interface: reading.interface,
                    was,
                    now: server,
                })
            }
            _ => {
                // First reading on this adapter, or another network: begin again.
                self.tracking.insert(
                    reading.interface,
                    Tracking {
                        network: reading.network,
                        server,
                    },
                );
                None
            }
        }
    }

    /// Only these adapters are still up: every other one has been left.
    pub fn keep_only(&mut self, present: &[InterfaceId]) {
        self.tracking.retain(|id, _| present.contains(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
    const B: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 200);

    fn read(server: Option<Ipv4Addr>) -> Reading {
        Reading {
            interface: InterfaceId::new(7),
            network: 1,
            server,
        }
    }

    #[test]
    fn the_first_reading_and_the_same_server_again_find_nothing() {
        let mut w = DhcpWatch::new();
        assert_eq!(w.observe(read(Some(A))), None);
        for _ in 0..20 {
            assert_eq!(w.observe(read(Some(A))), None);
        }
    }

    #[test]
    fn a_different_server_on_the_same_network_is_one_notice_with_both_addresses() {
        let mut w = DhcpWatch::new();
        w.observe(read(Some(A)));
        let f = w.observe(read(Some(B))).expect("a change");
        assert_eq!((f.was, f.now), (A, B));
        let (level, title, facts) = f.describe();
        assert_eq!(level, SignalLevel::Notice);
        assert!(title.contains("handing out"));
        assert!(facts.contains(&("Now", "192.168.1.200".to_owned())));
        assert_eq!(w.observe(read(Some(B))), None, "not again while it stays");
    }

    #[test]
    fn no_lease_says_nothing_and_forgets_nothing() {
        let mut w = DhcpWatch::new();
        w.observe(read(Some(A)));
        assert_eq!(w.observe(read(None)), None);
        assert_eq!(w.observe(read(Some(A))), None);
        assert!(w.observe(read(Some(B))).is_some());
    }

    #[test]
    fn another_network_or_a_left_adapter_starts_again() {
        let mut w = DhcpWatch::new();
        w.observe(read(Some(A)));
        let elsewhere = Reading {
            network: 2,
            ..read(Some(B))
        };
        assert_eq!(
            w.observe(elsewhere),
            None,
            "a different network, not a change"
        );
        w.keep_only(&[]);
        assert_eq!(w.observe(read(Some(A))), None);
        assert_eq!(
            w.observe(Reading {
                interface: InterfaceId::new(9),
                ..read(Some(B))
            }),
            None,
            "another adapter"
        );
    }
}
