// SPDX-License-Identifier: GPL-3.0-or-later
//! T224 — watching the hardware address that answers for the router, and raising a signal when it changes (ADR-0011 §3.1).
//!
//! Every few seconds, for as long as the service runs and whether or not a tunnel is up (a network is hostile before the
//! tunnel exists), it reads the system's neighbour table for the router of each physical adapter and feeds
//! `dnet_core::gateway_watch`. What that finds becomes a signal in the [`SignalHub`] for the person to read.
//!
//! **It only reads.** The neighbour table is read without any privilege and nothing is sent: no probe, no packet to the router
//! or to the device that answered. The response to a finding is to record it and tell the person (ADR-0011 §2 forbids anything
//! else, for good); the tunnel and the firewall guard already keep what has not entered the tunnel from carrying anything that
//! matters.
//! **It never ends a connection or changes a route.** A wrong guess (a router that was replaced) costs one notice the person
//! can read the two addresses of and dismiss, not a dropped connection.

#![cfg_attr(not(windows), allow(dead_code))] // started on Windows; the tests drive it everywhere

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dnet_core::dhcp_watch::{DhcpWatch, Reading as DhcpReading};
use dnet_core::gateway_watch::{GatewayWatch, Reading};
use dnet_core::ids::InterfaceId;
use dnet_core::security_signal::{Health, SignalKind, Watcher};

use crate::signal_hub::SignalHub;

/// How often the neighbour table is read.
pub const EVERY: Duration = Duration::from_secs(5);

/// Where readings come from. Blocking: the table is read from the system.
pub trait RouterSource: Send + Sync + 'static {
    /// One reading per physical adapter that is up and has a router, so the adapters not listed can be forgotten. `None` when
    /// the system could not be read at all this time: that is not "no adapters" and must change nothing, or an attacker who
    /// makes a read fail would wipe what is remembered (silence is not a change).
    fn readings(&self) -> Option<Vec<Reading>>;

    /// One reading per adapter of the server its lease came from (T225). `None` when it cannot be read: like the routers, that is
    /// not "no adapters" and changes nothing (an empty list would make the watch forget every server it remembers).
    fn dhcp(&self) -> Option<Vec<DhcpReading>> {
        Some(Vec::new())
    }
}

/// Feeds readings to the watch and raises what it finds.
pub struct RouterWatcher {
    watch: GatewayWatch,
    dhcp: DhcpWatch,
    settling: Settling,
    hub: SignalHub,
}

impl RouterWatcher {
    pub fn new(hub: SignalHub) -> Self {
        Self {
            watch: GatewayWatch::new(),
            dhcp: DhcpWatch::new(),
            settling: Settling::default(),
            hub,
        }
    }

    /// Apply one round of readings taken at `now` (`now_ms` since 1970, for the signal's time). Returns how many signals were
    /// raised or merged.
    pub fn step(&mut self, readings: &[Reading], now: Instant, now_ms: u64) -> usize {
        let present: Vec<_> = readings.iter().map(|r| r.interface).collect();
        // The routers are the network's own addresses: a notice that names one says so (see `probe_signal`).
        self.hub.set_infrastructure(
            readings
                .iter()
                .map(|r| (std::net::IpAddr::V4(r.gateway), "your router")),
        );
        self.watch.keep_only(&present);
        let mut raised = 0;
        for reading in readings {
            let Some(finding) = self.watch.observe(*reading, now) else {
                continue;
            };
            let (level, title, facts) = finding.describe();
            let facts: Vec<(&str, &str)> = facts.iter().map(|(l, v)| (*l, v.as_str())).collect();
            self.hub.raise(
                SignalKind::GatewayImpersonation,
                level,
                now_ms,
                title,
                &facts,
            );
            // What is logged is that it happened, not the addresses: the log is for what the service decided.
            tracing::warn!(
                ?level,
                "the hardware address answering for the router changed"
            );
            raised += 1;
        }
        raised
    }
}

/// How many ticks in a row a read may still be out before the watch says it has stopped, not that it is slow.
const STUCK_TICKS: u32 = 3;
/// How long one reading of the system may take before it counts as not read.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

impl RouterWatcher {
    /// Apply one round of DHCP readings (T225): a different server on the same network becomes a notice.
    pub fn step_dhcp(&mut self, readings: &[DhcpReading], now_ms: u64) -> usize {
        let present: Vec<_> = readings.iter().map(|r| r.interface).collect();
        self.dhcp.keep_only(&present);
        let mut raised = 0;
        for reading in readings {
            let Some(finding) = self.dhcp.observe(*reading) else {
                continue;
            };
            let (level, title, facts) = finding.describe();
            let facts: Vec<(&str, &str)> = facts.iter().map(|(l, v)| (*l, v.as_str())).collect();
            self.hub
                .raise(SignalKind::RogueDhcp, level, now_ms, title, &facts);
            tracing::warn!(
                ?level,
                "the device handing out addresses on this network changed"
            );
            raised += 1;
        }
        raised
    }
}

/// Readings in a row, after the network's name changes, that are not judged: one taken while the computer moves can
/// hold one network's name and the other's addresses (T254).
const SETTLE_READINGS: u32 = 2;
/// How long a name that was known may stay unreadable before the addresses are judged without it.
const UNNAMED_READINGS: u32 = 6;

/// What each adapter's network has been called lately.
#[derive(Default)]
struct Settling {
    adapters: HashMap<InterfaceId, Named>,
}

#[derive(Default)]
struct Named {
    /// The last name read, 0 if none ever was (a cable).
    name: u128,
    /// Readings of it since the first.
    again: u32,
    /// Readings without a name since it was last read.
    unnamed: u32,
}

impl Settling {
    /// Take in one reading of each adapter, and say which of them can be judged.
    fn settled(&mut self, names: &[(InterfaceId, u128)]) -> HashSet<InterfaceId> {
        self.adapters
            .retain(|id, _| names.iter().any(|(present, _)| present == id));
        let mut settled = HashSet::new();
        for &(id, name) in names {
            let first = !self.adapters.contains_key(&id);
            let seen = self.adapters.entry(id).or_default();
            if name == 0 && seen.name != 0 {
                seen.unnamed = seen.unnamed.saturating_add(1);
                if seen.unnamed <= UNNAMED_READINGS {
                    continue;
                }
            } else {
                seen.unnamed = 0;
                if first || (name != 0 && name != seen.name) {
                    seen.name = name;
                    seen.again = 0;
                } else {
                    seen.again = seen.again.saturating_add(1);
                }
            }
            if seen.again >= SETTLE_READINGS {
                settled.insert(id);
            }
        }
        settled
    }
}

impl RouterWatcher {
    /// One look at the network: the router's hardware address and, when it could be read, the address server.
    pub fn tick(
        &mut self,
        readings: &[Reading],
        dhcp: Option<&[DhcpReading]>,
        now: Instant,
        now_ms: u64,
    ) {
        // An adapter that is not settled is still there, with nothing to say: the watches forget only one that left.
        let names: Vec<_> = readings.iter().map(|r| (r.interface, r.network)).collect();
        let settled = self.settling.settled(&names);
        let readings: Vec<Reading> = readings
            .iter()
            .map(|r| Reading {
                mac: r.mac.filter(|_| settled.contains(&r.interface)),
                ..*r
            })
            .collect();
        self.step(&readings, now, now_ms);
        if let Some(dhcp) = dhcp {
            let dhcp: Vec<DhcpReading> = dhcp
                .iter()
                .map(|r| DhcpReading {
                    server: r.server.filter(|_| settled.contains(&r.interface)),
                    ..*r
                })
                .collect();
            self.step_dhcp(&dhcp, now_ms);
        }
    }
}

/// Read and watch for as long as the service exists: it ends when `alive` says the service is gone.
pub async fn run<S: RouterSource>(
    source: Arc<S>,
    hub: SignalHub,
    alive: impl Fn() -> bool + Send + 'static,
    every: Duration,
) {
    let mut watcher = RouterWatcher::new(hub);
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let health = watcher.hub.clone();
    health.set_health(Watcher::Router, Health::Starting);
    health.set_health(Watcher::Dhcp, Health::Starting);
    // A read of the system that never returns keeps its thread: another is not started on top of it every tick (each would be
    // one more stuck thread, and the pool they come from is the service's own). The tick that finds the last one still out
    // says so and waits; after a few it says plainly that nothing is being watched.
    let in_flight = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut failing = false;
    let mut stuck: u32 = 0;
    loop {
        tick.tick().await;
        if !alive() {
            return;
        }
        if in_flight.load(std::sync::atomic::Ordering::SeqCst) {
            stuck += 1;
            let state = if stuck >= STUCK_TICKS {
                Health::Stopped("reading the network has not returned: nothing is being watched")
            } else {
                Health::Degraded("reading the network is taking too long")
            };
            health.set_health(Watcher::Router, state);
            health.set_health(Watcher::Dhcp, state);
            if !failing {
                tracing::warn!("a read of the neighbour table has not returned; waiting for it");
                failing = true;
            }
            continue;
        }
        stuck = 0;
        let reader = Arc::clone(&source);
        let flag = Arc::clone(&in_flight);
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        // The system call blocks: it does not belong on the async threads, and it does not get to stop the watch if it hangs.
        let read = tokio::time::timeout(
            READ_TIMEOUT,
            tokio::task::spawn_blocking(move || {
                // Cleared however this ends, a panic included: a flag left set would make every later tick wait for a read that
                // is never coming, and the watch would be dead with a wrong reason.
                struct Clear(Arc<std::sync::atomic::AtomicBool>);
                impl Drop for Clear {
                    fn drop(&mut self) {
                        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                let _clear = Clear(flag);
                reader.readings().map(|r| (r, reader.dhcp()))
            }),
        )
        .await;
        let Some((readings, dhcp)) = read.ok().and_then(Result::ok).flatten() else {
            // Neither was read this time, so neither is claimed to be running. Said once in the log, without a word of what the
            // network held.
            health.set_health(
                Watcher::Router,
                Health::Degraded("the router's hardware address cannot be read right now"),
            );
            health.set_health(
                Watcher::Dhcp,
                Health::Degraded(
                    "the device that handed out this address cannot be read right now",
                ),
            );
            if !failing {
                tracing::warn!("the neighbour table could not be read; the router is not being watched until it can");
                failing = true;
            }
            continue;
        };
        if failing {
            tracing::info!("the neighbour table can be read again");
            failing = false;
        }
        health.set_health(Watcher::Router, Health::Running);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        watcher.tick(&readings, dhcp.as_deref(), Instant::now(), now_ms);
        // An unreadable DHCP answer changes nothing and says so, rather than wiping what is remembered.
        match dhcp {
            Some(_) => {
                health.set_health(Watcher::Dhcp, Health::Running);
            }
            None => health.set_health(
                Watcher::Dhcp,
                Health::Degraded(
                    "the device that handed out this address cannot be read right now",
                ),
            ),
        }
    }
}

/// A number that names a Wi-Fi network for as long as this runs (FNV-1a over its name): two readings agree on the network
/// exactly when they agree on the name. 0 is "no name known" (a cable, or a name the system would not give), which reads as
/// one network, so a router that changes there is noticed and a person who moves between networks that the system will not
/// name may get a notice they can dismiss.
pub fn network_of(name: Option<&str>) -> u128 {
    let Some(name) = name else { return 0 };
    let mut hash: u128 = 0x6c62272e07bb014262b821756295c58d;
    for byte in name.as_bytes() {
        hash ^= u128::from(*byte);
        hash = hash.wrapping_mul(0x0000000001000000000000000000013b);
    }
    hash | 1
}

/// The system's own neighbour table and adapters.
#[cfg(windows)]
pub struct WindowsRouterSource;

#[cfg(windows)]
impl RouterSource for WindowsRouterSource {
    fn dhcp(&self) -> Option<Vec<DhcpReading>> {
        Self::dhcp_readings()
    }

    fn readings(&self) -> Option<Vec<Reading>> {
        use dnet_core::path::PathRole;
        use std::net::IpAddr;

        // A failure to read is no reading at all (`None`), never an empty list: an empty list would make the watch forget
        // every router it remembers.
        let paths = dnet_netstate::paths::current().ok()?;
        let neighbors = dnet_netstate::neighbor::read().ok()?;
        // The Wi-Fi name tells a network from another that happens to use the same router address. The system's own network
        // identifier is not used: it is derived from the router's hardware address, so it would change with the very thing
        // being watched. A refusal to give names is an empty map, not an error (`wifi`).
        let names = dnet_netstate::wifi::connected_networks();
        Some(
            paths
                .iter()
                .filter(|p| p.role != PathRole::Unusable)
                .filter_map(|p| match p.gateway {
                    Some(IpAddr::V4(gateway)) => Some(Reading {
                        interface: p.interface_id,
                        gateway,
                        network: network_of(names.get(&p.interface_id).map(String::as_str)),
                        mac: dnet_netstate::neighbor::pick(
                            &neighbors,
                            p.interface_id.luid(),
                            gateway,
                        ),
                    }),
                    _ => None,
                })
                .collect(),
        )
    }
}

#[cfg(windows)]
impl WindowsRouterSource {
    /// The adapters that are up, each with the Wi-Fi name it is joined to (the same identity the routers use).
    fn dhcp_readings() -> Option<Vec<DhcpReading>> {
        use dnet_core::path::PathRole;

        let paths = dnet_netstate::paths::current().ok()?;
        let leases = dnet_netstate::dhcp::read().ok()?;
        let names = dnet_netstate::wifi::connected_networks();
        Some(
            paths
                .iter()
                .filter(|p| p.role != PathRole::Unusable)
                .map(|p| DhcpReading {
                    interface: p.interface_id,
                    network: network_of(names.get(&p.interface_id).map(String::as_str)),
                    server: leases
                        .iter()
                        .find(|(luid, _)| *luid == p.interface_id.luid())
                        .and_then(|(_, server)| *server),
                })
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use dnet_core::ids::InterfaceId;
    use dnet_core::security_signal::SignalLevel;

    use super::*;

    const ROUTER: [u8; 6] = [0, 1, 2, 3, 4, 5];
    const ATTACKER: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0, 1];

    fn reading(mac: Option<[u8; 6]>) -> Reading {
        Reading {
            interface: InterfaceId::new(7),
            gateway: Ipv4Addr::new(192, 168, 1, 1),
            network: 1,
            mac,
        }
    }

    #[test]
    fn a_router_whose_address_changes_becomes_a_warning_the_person_can_read_with_both_addresses() {
        let hub = SignalHub::new();
        let mut w = RouterWatcher::new(hub.clone());
        let t0 = Instant::now();
        assert_eq!(w.step(&[reading(Some(ROUTER))], t0, 1_000), 0);
        assert_eq!(w.step(&[reading(Some(ROUTER))], t0 + EVERY, 6_000), 0);
        assert!(
            hub.list().is_empty(),
            "nothing is noticed while nothing changes"
        );
        assert_eq!(
            w.step(&[reading(Some(ATTACKER))], t0 + EVERY * 2, 11_000),
            1
        );
        let all = hub.list();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].kind, SignalKind::GatewayImpersonation);
        assert_eq!(all[0].level, SignalLevel::Warning);
        assert!(all[0]
            .facts
            .iter()
            .any(|(l, v)| l == "Remembered hardware address" && v == "00:01:02:03:04:05"));
        assert!(all[0]
            .facts
            .iter()
            .any(|(l, v)| l == "Now answering" && v == "de:ad:be:ef:00:01"));
    }

    #[test]
    fn taking_turns_is_critical_and_one_title_per_level_so_the_log_does_not_fill() {
        let hub = SignalHub::new();
        let mut w = RouterWatcher::new(hub.clone());
        let t0 = Instant::now();
        w.step(&[reading(Some(ROUTER))], t0, 1_000);
        // An attack that goes on for an hour flips the entry back and forth every few seconds.
        for i in 1..=360u64 {
            let mac = if i % 2 == 1 { ATTACKER } else { ROUTER };
            w.step(
                &[reading(Some(mac))],
                t0 + EVERY * i as u32,
                1_000 + i * 5_000,
            );
        }
        let all = hub.list();
        assert!(
            all.len() <= 2,
            "one row for each of the two titles, merged with a count: {}",
            all.len()
        );
        assert!(all
            .iter()
            .any(|s| s.level == SignalLevel::Critical && s.count > 1));
    }

    #[test]
    fn an_adapter_with_no_router_reading_raises_nothing_and_leaving_a_network_forgets_it() {
        let hub = SignalHub::new();
        let mut w = RouterWatcher::new(hub.clone());
        let t0 = Instant::now();
        w.step(&[reading(Some(ROUTER))], t0, 1_000);
        assert_eq!(w.step(&[reading(None)], t0 + EVERY, 6_000), 0);
        // The adapter went away (the person left the network) and came back to a router that has the same address.
        assert_eq!(w.step(&[], t0 + EVERY * 2, 11_000), 0);
        assert_eq!(
            w.step(&[reading(Some(ATTACKER))], t0 + EVERY * 3, 16_000),
            0
        );
        assert!(hub.list().is_empty());
    }

    struct Fixed(Vec<Reading>);
    impl RouterSource for Fixed {
        fn readings(&self) -> Option<Vec<Reading>> {
            Some(self.0.clone())
        }
    }

    /// Answers with a reading, then (while `broken` is set) with nothing readable, then a reading again.
    struct Flaky {
        broken: std::sync::atomic::AtomicBool,
        mac: std::sync::Mutex<[u8; 6]>,
    }
    impl RouterSource for Flaky {
        fn readings(&self) -> Option<Vec<Reading>> {
            if self.broken.load(std::sync::atomic::Ordering::SeqCst) {
                return None;
            }
            Some(vec![reading(Some(*self.mac.lock().unwrap()))])
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_loop_reads_on_a_timer_and_ends_when_the_service_is_gone() {
        let hub = SignalHub::new();
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = Arc::clone(&alive);
        let task = tokio::spawn(run(
            Arc::new(Fixed(vec![reading(Some(ROUTER))])),
            hub,
            move || flag.load(std::sync::atomic::Ordering::SeqCst),
            EVERY,
        ));
        tokio::time::sleep(EVERY * 3).await;
        assert!(!task.is_finished());
        alive.store(false, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(EVERY * 2).await;
        assert!(task.await.is_ok(), "it ended on its own");
    }

    /// An attacker who makes a read fail for a moment, then answers as the router, must not be adopted as the router.
    #[tokio::test(start_paused = true)]
    async fn a_failed_read_does_not_wipe_what_is_remembered() {
        let hub = SignalHub::new();
        let source = Arc::new(Flaky {
            broken: std::sync::atomic::AtomicBool::new(false),
            mac: std::sync::Mutex::new(ROUTER),
        });
        let task = tokio::spawn(run(Arc::clone(&source), hub.clone(), || true, EVERY));
        // Long enough for the network to count as settled and the router to be remembered.
        tokio::time::sleep(EVERY * 4).await;
        source
            .broken
            .store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(EVERY * 3).await;
        *source.mac.lock().unwrap() = ATTACKER;
        source
            .broken
            .store(false, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(EVERY * 2).await;
        task.abort();
        let all = hub.list();
        assert_eq!(all.len(), 1, "the change is still noticed after the gap");
        assert_eq!(all[0].level, SignalLevel::Warning);
    }

    /// One look, `n` ticks in: the network's name, the router's hardware address and the address server.
    fn look(w: &mut RouterWatcher, n: u32, network: u128, mac: [u8; 6], server: u8) {
        let router = Reading {
            network,
            ..reading(Some(mac))
        };
        let dhcp = DhcpReading {
            interface: InterfaceId::new(7),
            network,
            server: Some(Ipv4Addr::new(192, 168, 1, server)),
        };
        let at = Instant::now() + EVERY * n;
        w.tick(&[router], Some(&[dhcp]), at, u64::from(n) * 5_000);
    }

    /// T254. Seen on the owner's computer: all three "a different device is now handing out addresses" notices came within
    /// seconds of the person moving to another Wi-Fi network. A reading taken in that moment holds one network's name and
    /// the other's addresses.
    #[test]
    fn t254_a_move_to_another_network_is_not_a_change_of_router_or_address_server() {
        let hub = SignalHub::new();
        let mut w = RouterWatcher::new(hub.clone());
        for n in 0..4 {
            look(&mut w, n, 1, ROUTER, 1);
        }
        look(&mut w, 4, 2, ROUTER, 1); // the new name with what the old network said
        for n in 5..9 {
            look(&mut w, n, 2, ATTACKER, 200);
        }
        assert!(hub.list().is_empty(), "{:?}", hub.list());

        // And with no name at all while it is joining.
        for n in 9..11 {
            look(&mut w, n, 0, ROUTER, 1);
        }
        for n in 11..15 {
            look(&mut w, n, 3, ROUTER, 1);
        }
        assert!(hub.list().is_empty(), "{:?}", hub.list());
    }

    #[test]
    fn t254_a_change_on_a_network_that_has_not_moved_is_noticed_at_once() {
        let hub = SignalHub::new();
        let mut w = RouterWatcher::new(hub.clone());
        for n in 0..4 {
            look(&mut w, n, 1, ROUTER, 1);
        }
        look(&mut w, 4, 1, ATTACKER, 200);
        assert_eq!(
            hub.list().len(),
            2,
            "both, on the first reading that shows them"
        );
    }

    #[test]
    fn t254_a_name_that_stays_unreadable_does_not_hide_a_change_for_good() {
        let hub = SignalHub::new();
        let mut w = RouterWatcher::new(hub.clone());
        for n in 0..4 {
            look(&mut w, n, 1, ROUTER, 1);
        }
        for n in 4..14 {
            look(&mut w, n, 0, ATTACKER, 200);
        }
        assert_eq!(hub.list().len(), 2, "{:?}", hub.list());
    }

    #[test]
    fn a_network_is_told_from_another_by_its_name_and_no_name_is_one_network() {
        assert_eq!(network_of(None), 0);
        assert_ne!(network_of(Some("Hostel-5G")), 0);
        assert_eq!(network_of(Some("Hostel-5G")), network_of(Some("Hostel-5G")));
        assert_ne!(network_of(Some("Hostel-5G")), network_of(Some("Library")));
        assert_ne!(
            network_of(Some("")),
            0,
            "an empty name is still a name, distinct from none"
        );
    }

    #[test]
    fn a_different_dhcp_server_on_the_same_network_becomes_a_notice_the_person_can_read() {
        let hub = SignalHub::new();
        let mut w = RouterWatcher::new(hub.clone());
        let at = |server| DhcpReading {
            interface: InterfaceId::new(7),
            network: 1,
            server: Some(server),
        };
        let real = Ipv4Addr::new(192, 168, 1, 1);
        let rogue = Ipv4Addr::new(192, 168, 1, 200);
        assert_eq!(w.step_dhcp(&[at(real)], 1_000), 0);
        assert_eq!(w.step_dhcp(&[at(real)], 6_000), 0);
        assert_eq!(w.step_dhcp(&[at(rogue)], 11_000), 1);
        let all = hub.list();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].kind, SignalKind::RogueDhcp);
        assert_eq!(all[0].level, SignalLevel::Notice);
        assert!(all[0]
            .facts
            .iter()
            .any(|(l, v)| l == "Now" && v == "192.168.1.200"));
    }
}
