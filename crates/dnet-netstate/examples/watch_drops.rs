// SPDX-License-Identifier: GPL-3.0-or-later
//! Lab tool (T226): subscribe to the firewall's refused-packet events for a while and say what arrived. Needs an elevated shell.
//!
//!     cargo run -p dnet-netstate --example watch_drops -- 20
//!
//! Prints, once a second, how many events the callback saw, how many were refused packets, and how many were attempts on this
//! computer, and each attempt as it arrives. For finding out why a feed is quiet.
#[cfg(windows)]
fn main() {
    let seconds: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20);
    let (feed, rx) = match dnet_netstate::drop_events::DropFeed::start() {
        Ok(started) => started,
        Err(error) => {
            eprintln!("could not subscribe: {error}");
            std::process::exit(1);
        }
    };
    let end = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    while std::time::Instant::now() < end {
        while let Ok(a) = rx.recv_timeout(std::time::Duration::from_millis(500)) {
            println!(
                "attempt: from {} to {}:{} {:?}",
                a.remote, a.local, a.local_port, a.transport
            );
        }
        let (all, drops, attempts) = dnet_netstate::drop_events::DropFeed::counts();
        println!("events {all}, refused packets {drops}, attempts on this computer {attempts}; last: {:?}", dnet_netstate::drop_events::DropFeed::last_seen());
    }
    drop(feed);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("this tool reads the Windows firewall's events");
}
