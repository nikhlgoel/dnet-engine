// SPDX-License-Identifier: GPL-3.0-or-later
//! T226 — the inbound connection attempts this computer's firewall refused, from the Windows Filtering Platform's own
//! event feed (ADR-0011 §3.2).
//!
//! The firewall already refuses these; this only listens to its account of what it refused. **It adds no filter, changes no
//! rule, sends nothing and needs no audit policy**: the engine reports each refused connection (both addresses, the port, the
//! direction) to anyone who subscribes with the right to. Deciding which events are attempts on this computer is
//! [`attempt_of`], pure and tested on plain data; reading the feed is Windows-only ([`DropFeed`]).
//!
//! **The callback runs on a system thread.** It must be quick and must never block, wait for a lock or panic across the
//! boundary: it copies a few header fields, tries to put one small value on a bounded channel, and returns; when the channel is
//! full the attempt is dropped (a flood costs nothing more than the work of dropping it). IPv4 only for now: an IPv6 event is
//! left out, and said so (the detector's notes name it as not seen).

use std::net::{IpAddr, Ipv4Addr};

use dnet_core::probe_watch::{Attempt, Transport};

/// Header flags that say a field of the event holds something (`FWPM_NET_EVENT_FLAG_*`).
const FLAG_IP_PROTOCOL_SET: u32 = 0x1;
const FLAG_LOCAL_ADDR_SET: u32 = 0x2;
const FLAG_REMOTE_ADDR_SET: u32 = 0x4;
const FLAG_LOCAL_PORT_SET: u32 = 0x8;
const FLAG_IP_VERSION_SET: u32 = 0x100;
/// Set when a program owns the connection: an inbound refusal at a port nothing listens on has none.
const FLAG_APP_ID_SET: u32 = 0x20;
/// Everything an attempt needs to be read as one.
const NEEDED: u32 = FLAG_IP_PROTOCOL_SET
    | FLAG_LOCAL_ADDR_SET
    | FLAG_REMOTE_ADDR_SET
    | FLAG_LOCAL_PORT_SET
    | FLAG_IP_VERSION_SET;

/// The parts of a refused-packet event that matter, as plain data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawDrop {
    pub flags: u32,
    pub ipv4: bool,
    /// `6` for TCP, `17` for UDP.
    pub protocol: u8,
    /// The addresses as the engine holds them: an IPv4 address as a number in host order.
    pub local_v4: u32,
    pub remote_v4: u32,
    pub local_port: u16,
    pub loopback: bool,
    /// The engine's own direction number: `1` inbound, `2` outbound (the engine's `MS_FWP_DIRECTION_IN` and `_OUT`), and `0`
    /// when the event does not say, which is what the engine's port-scan events carry (measured in the lab, 2026-12-13).
    pub direction: u32,
}

/// `MS_FWP_DIRECTION_OUT`: the one direction that is certainly not an attempt on this computer.
const DIRECTION_OUT: u32 = 2;

/// The attempt on this computer an event reports, or `None` if it is not one: the fields it needs are not all there, it is not
/// IPv4 (yet), not TCP or UDP, not inbound, or it is between programs on this computer.
pub fn attempt_of(raw: &RawDrop) -> Option<Attempt> {
    // An outbound refusal (this computer's own connection, often to many destinations from many local ports) would read as
    // someone trying this computer's ports, so only a direction that is not outbound counts.
    if raw.flags & NEEDED != NEEDED || !raw.ipv4 || raw.direction == DIRECTION_OUT || raw.loopback {
        return None;
    }
    // An event that does not say which way it went (the engine's port-scan ones do not) is taken as inbound only if no program
    // owns it: a refused connection that a program made has an owner, and is this computer's own, not someone trying it.
    if raw.direction == 0 && raw.flags & FLAG_APP_ID_SET != 0 {
        return None;
    }
    let transport = match raw.protocol {
        6 => Transport::Tcp,
        17 => Transport::Udp,
        _ => return None,
    };
    Some(Attempt {
        remote: IpAddr::V4(Ipv4Addr::from(raw.remote_v4)),
        local: IpAddr::V4(Ipv4Addr::from(raw.local_v4)),
        local_port: raw.local_port,
        transport,
    })
}

#[cfg(windows)]
pub use windows_feed::DropFeed;

#[cfg(windows)]
mod windows_feed {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc::{sync_channel, Receiver, SyncSender};

    use windows::core::{GUID, PCWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineGetOption0, FwpmEngineOpen0, FwpmEngineSetOption0,
        FwpmFreeMemory0, FwpmNetEventSubscribe0, FwpmNetEventUnsubscribe0,
        FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, FWPM_NET_EVENT1,
        FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP, FWPM_NET_EVENT_SUBSCRIPTION0,
        FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWP_IP_VERSION_V4, FWP_UINT32, FWP_VALUE0, FWP_VALUE0_0,
    };
    use windows::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

    use super::{attempt_of, RawDrop};
    use crate::error::NetstateError;
    use dnet_core::probe_watch::Attempt;

    /// What the callback has seen since the process began: every event, the refused-packet ones among them, and the ones
    /// that were attempts on this computer. For finding out why a feed is quiet.
    static SEEN: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

    /// The last refused-packet event, as read (whether or not it was an attempt on this computer), for the same purpose. Written
    /// with `try_lock`: the callback never waits.
    static LAST: std::sync::Mutex<Option<RawDrop>> = std::sync::Mutex::new(None);

    /// How many attempts may wait to be read before more are let go.
    const QUEUE: usize = 1024;

    /// The callback the engine calls, on its own thread, for every event.
    ///
    /// # Safety
    /// Called by the engine with `context` the pointer given to the subscription and `event` valid for the call.
    unsafe extern "system" fn on_event(
        context: *mut core::ffi::c_void,
        event: *const FWPM_NET_EVENT1,
    ) {
        // Nothing may unwind into the engine.
        let _ = std::panic::catch_unwind(|| {
            if context.is_null() || event.is_null() {
                return;
            }
            // SAFETY: `event` is valid for this call (checked non-null above); only plain fields are read and copied.
            let event = unsafe { &*event };
            SEEN[0].fetch_add(1, Ordering::Relaxed);
            if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
                return;
            }
            SEEN[1].fetch_add(1, Ordering::Relaxed);
            // SAFETY: for a classify-drop event the union holds `classifyDrop`, a pointer valid for this call.
            let detail = unsafe { event.Anonymous.classifyDrop };
            if detail.is_null() {
                return;
            }
            // SAFETY: as above; the addresses are the members the flags in the header say are set, read only if `attempt_of`
            // finds those flags present (a member the flags do not name is read as a number and then ignored).
            let (raw, loopback, direction) = unsafe {
                let h = &event.header;
                (
                    RawDrop {
                        flags: h.flags,
                        ipv4: h.ipVersion == FWP_IP_VERSION_V4,
                        protocol: h.ipProtocol,
                        local_v4: h.Anonymous1.localAddrV4,
                        remote_v4: h.Anonymous2.remoteAddrV4,
                        local_port: h.localPort,
                        loopback: false,
                        direction: 0,
                    },
                    (*detail).isLoopback.as_bool(),
                    (*detail).msFwpDirection,
                )
            };
            let raw = RawDrop {
                loopback,
                direction,
                ..raw
            };
            if let Ok(mut last) = LAST.try_lock() {
                *last = Some(raw);
            }
            let Some(attempt) = attempt_of(&raw) else {
                return;
            };
            SEEN[2].fetch_add(1, Ordering::Relaxed);
            // SAFETY: `context` is the sender `DropFeed::start` leaked for the life of the process; it is only read here.
            let sender = unsafe { &*(context as *const SyncSender<Attempt>) };
            // Never wait: a full queue means the attempt is let go.
            if sender.try_send(attempt).is_err() {
                DISCARDED.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    /// A subscription to the firewall's refused-packet events. Unsubscribes and closes the engine when dropped.
    pub struct DropFeed {
        engine: HANDLE,
        events: HANDLE,
    }

    /// How many subscriptions in this process rely on the engine's port-scan keyword, and whether this process is what set it.
    /// The keyword belongs to the engine, not to one subscription: it is taken out only by the last one that needs it, and only
    /// if this process put it there (a keyword someone else had set is theirs to keep).
    static USERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static WE_SET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    /// Attempts the callback had to let go because the queue was full.
    static DISCARDED: AtomicU64 = AtomicU64::new(0);

    /// Make sure the port-scan keyword is among the engine's. `true` if it is.
    fn ensure_keyword_on(engine: HANDLE) -> bool {
        match keywords(engine) {
            Some(k) if k & FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP != 0 => true,
            Some(k) => {
                let set = set_keywords(engine, k | FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP);
                if set {
                    WE_SET.store(true, Ordering::SeqCst);
                }
                set
            }
            None => false,
        }
    }

    /// One fewer subscription relies on the keyword; the last one out takes it away again, if this process set it, by
    /// clearing only that bit from whatever the engine holds now.
    fn release_keyword(engine: HANDLE) {
        if USERS.fetch_sub(1, Ordering::SeqCst) == 1 && WE_SET.swap(false, Ordering::SeqCst) {
            if let Some(k) = keywords(engine) {
                set_keywords(engine, k & !FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP);
            }
        }
    }

    // SAFETY: the handles are only used to unsubscribe and close, from whichever thread drops this.
    unsafe impl Send for DropFeed {}

    /// The keywords the engine collects events for, or `None` if they cannot be read.
    fn keywords(engine: HANDLE) -> Option<u32> {
        let mut value: *mut FWP_VALUE0 = std::ptr::null_mut();
        // SAFETY: `value` is a valid out-pointer; on success it owns memory freed below.
        let code = unsafe {
            FwpmEngineGetOption0(engine, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, &mut value)
        };
        if code != 0 || value.is_null() {
            return None;
        }
        // SAFETY: `value` is non-null and holds the option; the engine's keywords are a 32-bit number. Freed once, here.
        unsafe {
            let read = ((*value).r#type == FWP_UINT32).then(|| (*value).Anonymous.uint32);
            let mut owned = value.cast::<core::ffi::c_void>();
            FwpmFreeMemory0(&mut owned);
            read
        }
    }

    fn set_keywords(engine: HANDLE, keywords: u32) -> bool {
        let value = FWP_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_VALUE0_0 { uint32: keywords },
        };
        // SAFETY: `value` is valid for the call.
        unsafe {
            FwpmEngineSetOption0(engine, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, &value) == 0
        }
    }

    impl DropFeed {
        /// Whether the engine collects the port-scan events, checked now; and if it has stopped (something else took the
        /// keyword away) it is added again. A feed without it hears about attempts at open ports and blocked ones, and
        /// is blind to the ones at ports nothing listens on, which is most of a scan.
        pub fn ensure_scan_events(&self) -> bool {
            ensure_keyword_on(self.engine)
        }

        /// Attempts the callback has let go because the queue was full, since the process began.
        pub fn discarded() -> u64 {
            DISCARDED.load(Ordering::Relaxed)
        }

        /// The last refused-packet event the callback read, if any.
        pub fn last_seen() -> Option<RawDrop> {
            LAST.lock().ok().and_then(|g| *g)
        }

        /// (events, refused-packet events, attempts on this computer) seen by the callback since the process began.
        pub fn counts() -> (u64, u64, u64) {
            (
                SEEN[0].load(Ordering::Relaxed),
                SEEN[1].load(Ordering::Relaxed),
                SEEN[2].load(Ordering::Relaxed),
            )
        }

        /// Subscribe. Needs the right to open the engine and subscribe (the service has it; an ordinary user does not).
        /// The returned receiver yields the attempts, in the order the engine reported them.
        pub fn start() -> Result<(Self, Receiver<Attempt>), NetstateError> {
            let (tx, rx) = sync_channel::<Attempt>(QUEUE);
            let mut engine = HANDLE::default();
            // SAFETY: a null server name is this computer; `engine` is a valid place for the result.
            let code = unsafe {
                FwpmEngineOpen0(
                    PCWSTR::null(),
                    RPC_C_AUTHN_DEFAULT as u32,
                    None,
                    None,
                    &mut engine,
                )
            };
            if code != 0 {
                return Err(NetstateError::Operation(format!(
                    "could not open the firewall engine to watch refused attempts (error {code})"
                )));
            }
            // The sender is leaked on purpose: the engine may call back at any moment until the subscription is gone, and a
            // callback that finds the sender freed would be worse than eight bytes kept for the life of the process.
            let context = Box::into_raw(Box::new(tx)) as *const core::ffi::c_void;
            let subscription = FWPM_NET_EVENT_SUBSCRIPTION0 {
                enumTemplate: std::ptr::null_mut(),
                flags: 0,
                sessionKey: GUID::zeroed(),
            };
            // Refused attempts at ports nothing listens on are reported only under the engine's port-scan keyword, which is not
            // among the ones it collects by default. Adding it only adds events; it is taken out again when this is dropped.
            USERS.fetch_add(1, Ordering::SeqCst);
            ensure_keyword_on(engine);
            let mut events = HANDLE::default();
            // SAFETY: `subscription` is valid for the call, `on_event` has the signature the engine calls, `context` outlives
            // every call, and `events` is a valid place for the result.
            let code = unsafe {
                FwpmNetEventSubscribe0(
                    engine,
                    &subscription,
                    Some(on_event),
                    Some(context),
                    &mut events,
                )
            };
            if code != 0 {
                release_keyword(engine);
                // SAFETY: the subscription failed, so the engine never held the context: this is the only copy, freed once.
                drop(unsafe { Box::from_raw(context as *mut SyncSender<Attempt>) });
                // SAFETY: the engine was opened above and is closed once.
                unsafe { FwpmEngineClose0(engine) };
                return Err(NetstateError::Operation(format!(
                    "could not subscribe to refused attempts (error {code})"
                )));
            }
            Ok((Self { engine, events }, rx))
        }
    }

    impl Drop for DropFeed {
        fn drop(&mut self) {
            // SAFETY: both handles came from `start` and are released once, the subscription first.
            unsafe {
                FwpmNetEventUnsubscribe0(self.engine, self.events);
            }
            release_keyword(self.engine);
            // SAFETY: as above.
            unsafe { FwpmEngineClose0(self.engine) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_inbound() -> RawDrop {
        RawDrop {
            flags: NEEDED,
            ipv4: true,
            protocol: 6,
            local_v4: u32::from(Ipv4Addr::new(192, 168, 1, 20)),
            remote_v4: u32::from(Ipv4Addr::new(192, 168, 1, 77)),
            local_port: 445,
            loopback: false,
            direction: 1,
        }
    }

    #[test]
    fn a_refused_inbound_tcp_connection_is_an_attempt_with_both_addresses_and_the_port() {
        let a = attempt_of(&tcp_inbound()).expect("an attempt");
        assert_eq!(a.remote, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)));
        assert_eq!(a.local, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)));
        assert_eq!((a.local_port, a.transport), (445, Transport::Tcp));
        let udp = RawDrop {
            protocol: 17,
            ..tcp_inbound()
        };
        assert_eq!(attempt_of(&udp).unwrap().transport, Transport::Udp);
    }

    /// The engine's port-scan events say nothing about direction (measured in the lab): they still are attempts.
    #[test]
    fn an_event_that_does_not_name_a_direction_is_still_an_attempt_and_an_outbound_one_never_is() {
        // ... but not when a program owns it: that is this computer's own connection, refused.
        let owned = RawDrop {
            direction: 0,
            flags: NEEDED | FLAG_APP_ID_SET,
            ..tcp_inbound()
        };
        assert!(attempt_of(&owned).is_none());
        assert!(attempt_of(&RawDrop {
            direction: 0,
            ..tcp_inbound()
        })
        .is_some());
        assert!(attempt_of(&RawDrop {
            direction: 1,
            ..tcp_inbound()
        })
        .is_some());
        assert!(attempt_of(&RawDrop {
            direction: DIRECTION_OUT,
            ..tcp_inbound()
        })
        .is_none());
    }

    #[test]
    fn what_is_not_an_attempt_on_this_computer_is_left_out() {
        for (why, raw) in [
            (
                "outbound",
                RawDrop {
                    direction: DIRECTION_OUT,
                    ..tcp_inbound()
                },
            ),
            (
                "between programs here",
                RawDrop {
                    loopback: true,
                    ..tcp_inbound()
                },
            ),
            (
                "IPv6 (not read yet)",
                RawDrop {
                    ipv4: false,
                    ..tcp_inbound()
                },
            ),
            (
                "ICMP",
                RawDrop {
                    protocol: 1,
                    ..tcp_inbound()
                },
            ),
            (
                "no port in the event",
                RawDrop {
                    flags: NEEDED & !FLAG_LOCAL_PORT_SET,
                    ..tcp_inbound()
                },
            ),
            (
                "no remote address",
                RawDrop {
                    flags: NEEDED & !FLAG_REMOTE_ADDR_SET,
                    ..tcp_inbound()
                },
            ),
            (
                "no local address",
                RawDrop {
                    flags: NEEDED & !FLAG_LOCAL_ADDR_SET,
                    ..tcp_inbound()
                },
            ),
            (
                "no protocol",
                RawDrop {
                    flags: NEEDED & !FLAG_IP_PROTOCOL_SET,
                    ..tcp_inbound()
                },
            ),
            (
                "no version",
                RawDrop {
                    flags: NEEDED & !FLAG_IP_VERSION_SET,
                    ..tcp_inbound()
                },
            ),
            (
                "nothing set",
                RawDrop {
                    flags: 0,
                    ..tcp_inbound()
                },
            ),
        ] {
            assert_eq!(attempt_of(&raw), None, "{why}");
        }
    }

    /// Subscribing needs the right to use the firewall engine, which an ordinary user does not have: run elevated.
    #[cfg(windows)]
    #[test]
    #[ignore = "needs an elevated shell: the firewall engine's event feed"]
    fn the_real_feed_can_be_subscribed_to_and_closed() {
        let (feed, rx) = DropFeed::start().expect("the engine's feed, elevated");
        // Reading never blocks, and nothing is owed to it: whatever is waiting is read, or nothing is.
        let _ = rx.try_recv();
        drop(feed);
    }
}
