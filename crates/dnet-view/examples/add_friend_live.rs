// SPDX-License-Identifier: GPL-3.0-or-later
//! T233 — the whole "add a friend over ssh" path against the real service and a real server, as the window does it:
//! the friend's request is made (a throwaway key in the service), the device is added over the real `ssh`, and the invite is asked
//! for (which waits for the owner's approval, so this stops there). Run it unelevated, with the tunnel off:
//!
//! `cargo run -p dnet-view --example add_friend_live -- <endpoint id> <ssh user> <key file>`
//!
//! It leaves one device on the server, named "Live test"; `cargo run -p dnet-provision --example device_script -- remove <its key>`, run on the server, takes it off again.
#[cfg(windows)]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    use dnet_view::ssh_add::SystemSsh;
    use dnet_view::Bridge;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let [endpoint, user, key] = args.as_slice() else {
        eprintln!("usage: add_friend_live <endpoint id> <ssh user> <key file>");
        std::process::exit(2);
    };
    let bridge = Bridge::new(dnet_view::link::PipeLink::service());
    let request = bridge.request_join("Live test").await;
    println!("request made: {}", request["ok"]);
    let Some(text) = request["request"]["text"]
        .as_str()
        .or_else(|| request["text"].as_str())
    else {
        eprintln!("no request text: {request}");
        std::process::exit(1);
    };
    let added = bridge
        .add_device_over_ssh(&SystemSsh::new(), endpoint, text, user, key)
        .await;
    println!("added over ssh: ok={}", added["ok"]);
    if added["ok"] != true {
        println!("reason: {}", added["reason"]);
        std::process::exit(1);
    }
    let report = added["report"].as_str().unwrap_or_default();
    println!(
        "report has the device line: {}",
        report.contains("DNET-DEVICE-REPORT")
    );
    let invite = bridge.finish_device(endpoint, text, report).await;
    println!("invite: ok={} code={}", invite["ok"], invite["code"]);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("this example talks to the Windows service");
}
