// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests for the bootstrap script and its report (PR-12…PR-16, T093).

use super::*;

const SENTINEL: &str = "SENTINEL-bootstrap-secret-5d2a";

fn pin(name: &str, tag: char) -> CorePin {
    CorePin {
        name: name.to_owned(),
        version: "v1.14.0".to_owned(),
        url: format!("https://example.test/releases/{name}-linux-amd64"),
        sha256: tag.to_string().repeat(64),
        licence: "GPL-3.0-or-later".to_owned(),
        source: "https://example.test/source".to_owned(),
    }
}

/// A device key: 32 bytes of `fill`, in standard base64, as the core's key generator prints them.
fn device_key(fill: u8) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    STANDARD.encode([fill; 32])
}

fn plan() -> BootstrapPlan {
    BootstrapPlan {
        cores: ServerCores {
            primary_core: pin("primary-core", 'a'),
            amneziawg: pin("amneziawg-go", 'b'),
            arch: ServerArch::Amd64,
        },
        // The ports the sample reports below carry (not the defaults, which a test of the defaults checks on its own).
        ports: Ports {
            amneziawg_udp: 51820,
            hysteria2_udp: 44443,
            reality_tcp: 8443,
            open_exit: true,
        },
        awg_client_public_hex: "c".repeat(64),
        obfuscation: ObfuscationParams {
            jc: 4,
            jmin: 40,
            jmax: 70,
            s1: 15,
            s2: 20,
            h1: 1_053_421_987,
            h2: 2_083_245_612,
            h3: 3_175_921_403,
            h4: 4_012_837_465,
        },
        hysteria2_server_name: "edge.example.net".to_owned(),
        reality_target: TargetDomain::parse("www.example.com").unwrap(),
        session: SessionPlan {
            device_public_keys: vec![device_key(1), device_key(2)],
        },
    }
}

// ------------------------------------------------------------------ the script

#[test]
fn the_script_is_filled_in_completely_from_a_valid_plan() {
    let text = script(&plan()).unwrap();
    assert!(!text.contains("@@"), "a placeholder was left unfilled");
    for expected in [
        "https://example.test/releases/primary-core-linux-amd64",
        "https://example.test/releases/amneziawg-go-linux-amd64",
        &"a".repeat(64),
        &"b".repeat(64),
        "listen_port=51820",
        "jc=4",
        "h4=4012837465",
        "public_key=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "edge.example.net",
        "www.example.com",
        "\"listen_port\": 44443",
        "\"listen_port\": 8443",
    ] {
        assert!(
            text.contains(expected),
            "the script does not contain {expected}"
        );
    }
}

#[test]
fn it_starts_with_a_shebang_and_stops_on_the_first_error() {
    let text = script(&plan()).unwrap();
    assert!(text.starts_with("#!/bin/sh\n"));
    assert!(text.contains("\nset -eu\n"));
    assert!(text.contains("\numask 077\n"));
}

#[test]
fn each_core_is_checked_against_its_pin_before_it_is_made_executable() {
    let text = script(&plan()).unwrap();
    let verify = text
        .find("sha256sum \"$tmp\"")
        .expect("the download is hashed");
    let chmod = text
        .find("chmod 0755 \"$tmp\"")
        .expect("then made executable");
    let mv = text
        .find("mv \"$tmp\" \"$4\"")
        .expect("then moved into place");
    assert!(
        verify < chmod && chmod < mv,
        "the order must be hash, chmod, move"
    );
    assert!(text.contains("exit 4"), "a mismatch must stop everything");
    assert!(
        text.contains("--proto '=https'"),
        "downloads are https only"
    );
    assert_eq!(
        text.matches("\nfetch ").count(),
        2,
        "exactly the two cores are fetched"
    );
}

#[test]
fn the_script_contains_no_secret_and_no_private_key() {
    let text = script(&plan()).unwrap();
    assert!(!text.contains("BEGIN PRIVATE KEY"));
    assert!(!text.contains("BEGIN EC PRIVATE KEY"));
    // Every 64-digit hex string in it is a pin or the client's public key, and nothing else.
    let allowed = ["a".repeat(64), "b".repeat(64), "c".repeat(64)];
    for word in text.split(|c: char| !c.is_ascii_hexdigit()) {
        if word.len() == 64 {
            assert!(
                allowed.contains(&word.to_owned()),
                "an unexpected key-sized value: {word}"
            );
        }
    }
    // The client's private key is not even an input: the plan only has room for the public half.
    assert!(!text.contains("client_private") && !text.contains("CLIENT_PRIV"));
}

#[test]
fn the_certificate_is_ecdsa_and_the_script_refuses_to_finish_with_anything_else() {
    let text = script(&plan()).unwrap();
    assert!(text.contains("openssl ecparam -name prime256v1 -genkey"));
    assert!(text.contains("never Ed25519"));
    let guard = text
        .find("*) echo \"the Hysteria 2 certificate must be ECDSA or RSA")
        .unwrap();
    let report = text.find("DNET-BOOTSTRAP-REPORT").unwrap();
    assert!(
        guard < report,
        "the check comes before anything is reported"
    );
    // No Ed25519 key is ever generated by the script.
    let lower = text.to_ascii_lowercase();
    assert!(!lower.contains("-algorithm ed25519"));
}

#[test]
fn every_key_and_secret_is_made_only_when_its_file_is_missing() {
    let text = script(&plan()).unwrap();
    for (generator, guard) in [
        (
            "openssl genpkey -algorithm X25519",
            "[ ! -s \"$STATE/awg/server.pem\" ]",
        ),
        (
            "openssl rand -hex 16",
            "[ ! -s \"$STATE/primary/$secret.secret\" ]",
        ),
        (
            "openssl ecparam -name prime256v1",
            "[ ! -s \"$STATE/primary/server.key\" ]",
        ),
        (
            "generate reality-keypair",
            "[ ! -s \"$STATE/primary/reality.private\" ]",
        ),
        (
            "generate wg-keypair",
            "[ ! -s \"$STATE/primary/session.private\" ]",
        ),
        ("generate uuid", "[ -s \"$STATE/primary/uuid\" ]"),
        (
            "generate rand --hex 8",
            "[ -s \"$STATE/primary/short_id\" ]",
        ),
    ] {
        let at = text
            .find(generator)
            .unwrap_or_else(|| panic!("no {generator}"));
        let guard_at = text[..at]
            .rfind(guard)
            .unwrap_or_else(|| panic!("{generator} is not guarded by {guard}"));
        assert!(at - guard_at < 400, "{generator} is too far from its guard");
    }
    // The server configuration is **derived** from those keys and the devices in the script (ADR-0008: a
    // device is added or removed by running the script again), so it is rewritten every time, replaced only
    // when the core accepts it and it differs, and the service is restarted only when it changed.
    assert!(
        text.contains("cmp -s \"$STATE/primary/server.json.new\" \"$STATE/primary/server.json\"")
    );
    assert!(text.contains(
        "if [ \"$CONFIG_CHANGED\" = 1 ]; then systemctl restart dnet-primary.service; fi"
    ));
    // Nothing deletes state.
    assert!(!text.contains("rm -rf"));
    assert!(!text.contains("rm -r "));
    assert!(!text.contains("> \"$STATE/awg/server.pem\""));
}

#[test]
fn the_cores_configuration_is_checked_by_the_core_before_it_is_put_in_place() {
    let text = script(&plan()).unwrap();
    let check = text
        .find("primary-core\" check -c \"$STATE/primary/server.json.new\"")
        .unwrap();
    let place = text.find("mv \"$STATE/primary/server.json.new\"").unwrap();
    let start = text.find("systemctl enable --now").unwrap();
    assert!(check < place && place < start);
}

#[test]
fn the_licence_obligations_are_recorded_beside_the_cores() {
    let text = script(&plan()).unwrap();
    let attribution = text
        .split("ATTRIBUTION_EOF")
        .nth(1)
        .expect("an attribution block");
    for p in [&plan().cores.primary_core, &plan().cores.amneziawg] {
        assert!(attribution.contains(&p.name));
        assert!(attribution.contains(&p.version));
        assert!(attribution.contains(&p.licence));
        assert!(attribution.contains(&p.source));
    }
}

#[test]
fn exactly_the_three_ports_are_opened_on_the_machine() {
    let text = script(&plan()).unwrap();
    assert!(text.contains("allow udp 51820"));
    assert!(text.contains("allow udp 44443"));
    assert!(text.contains("allow tcp 8443"));
    assert_eq!(text.matches("\n  allow ").count(), 3);
}

/// The text of `dnet-net-up` inside the script: what runs on the server's firewall at every start.
fn net_up(text: &str) -> &str {
    let start = text
        .find("cat > \"$BIN/dnet-net-up\" <<'NET_EOF'")
        .expect("the script writes the firewall script");
    let body = &text[start..];
    &body[..body.find("\nNET_EOF\n").expect("and ends it")]
}

/// A person's `ping` through the tunnel is an ICMP echo the core sends as an ordinary account. Some images close the range
/// of groups that may (found on the first real server, T208: every ping timed out while everything else worked), so the
/// script opens it at every start, and never fails the unit if it cannot.
#[test]
fn the_script_lets_the_core_send_the_echo_a_ping_through_the_tunnel_needs() {
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    assert!(
        net.contains("sysctl -qw net.ipv4.ping_group_range=\"0 2147483647\""),
        "{net}"
    );
    // A failure of this setting must not stop the firewall unit, which the tunnel's services depend on.
    let line = net
        .lines()
        .find(|l| l.contains("ping_group_range"))
        .unwrap();
    assert!(line.contains("|| true"), "{line}");
}

/// T218: the TCP method carries real-time packets inside the same stream as downloads, and BBR keeps the server's queue for
/// that stream short (measured: the delay of a small packet during a download, 250 to 152 ms). It is asked for only when the
/// kernel offers it, and a failure of any part of it must not stop the unit the tunnel's services depend on.
#[test]
fn t218_the_script_asks_for_bbr_only_where_the_kernel_has_it_and_never_fails_the_unit_over_it() {
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    assert!(
        net.contains("sysctl -qw net.ipv4.tcp_congestion_control=bbr"),
        "{net}"
    );
    // It is switched on only when the kernel lists it as available.
    assert!(
        net.contains("tcp_available_congestion_control") && net.contains("grep -qw bbr"),
        "{net}"
    );
    for needle in ["modprobe tcp_bbr", "tcp_congestion_control=bbr"] {
        let line = net.lines().find(|l| l.contains(needle)).unwrap();
        assert!(line.contains("|| true"), "{line}");
    }
    // The unit runs with `set -eu`: the pipeline above is inside an `if`, where a failure is a "no", not an exit.
    assert!(net.contains("set -eu"));
}

/// T253: the core asks for 8 MB of socket buffer and takes what it is given; a stock kernel gives an ordinary account a
/// fraction of that, and a burst of a shared screen then overflows it. The limit is raised, never lowered.
#[test]
fn t253_the_script_raises_the_socket_buffer_limit_and_never_lowers_it() {
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    assert!(net.contains("net.core.rmem_max net.core.wmem_max"), "{net}");
    assert!(net.contains("-lt 8388608"), "only when it is lower: {net}");
    let line = net
        .lines()
        .find(|l| l.contains("sysctl -qw \"$limit=8388608\""))
        .unwrap();
    assert!(line.contains("|| true"), "{line}");
}

fn denied_ranges() -> Vec<dnet_core::rule::IpCidr> {
    EXIT_DENIED_V4
        .iter()
        .chain(EXIT_DENIED_V6)
        .map(|r| dnet_core::rule::IpCidr::parse(r).expect("a valid range"))
        .collect()
}

fn inside(denied: &[dnet_core::rule::IpCidr], range: &str) -> bool {
    let range = dnet_core::rule::IpCidr::parse(range).unwrap();
    denied
        .iter()
        .any(|d| range.prefix_len() >= d.prefix_len() && d.overlaps(&range))
}

#[test]
fn the_exit_refuses_everything_the_client_treats_as_local_and_the_clouds_own_addresses() {
    let denied = denied_ranges();
    for local in dnet_core::builtin_rules::LOCAL_BYPASS_CIDRS {
        assert!(inside(&denied, local), "{local}");
    }
    // Where a cloud keeps its instance metadata (the address and its IPv6 twin), this machine's own loopback, and the
    // private network a provider puts a server on.
    for own in [
        "169.254.169.254/32",
        "fd00:c1::a9fe:a9fe/128",
        "127.0.0.1/32",
        "10.0.0.2/32",
        "172.31.5.5/32",
        "100.64.0.1/32",
        // Azure's control-plane address is a public one, so it needs its own entry; and the NAT64 prefix maps
        // IPv4 addresses, private ones included, into IPv6.
        "168.63.129.16/32",
        "64:ff9b::a00:1/128",
    ] {
        assert!(inside(&denied, own), "{own}");
    }
}

#[test]
fn no_public_address_is_refused_by_the_exit() {
    let denied = denied_ranges();
    for public in [
        "1.1.1.1/32",
        "8.8.8.8/32",
        "93.184.216.34/32",
        "172.32.0.1/32",
        "172.15.255.255/32",
        "100.128.0.1/32",
        "2606:4700::1111/128",
        "2001:4860:4860::8888/128",
    ] {
        let range = dnet_core::rule::IpCidr::parse(public).unwrap();
        assert!(!denied.iter().any(|d| d.overlaps(&range)), "{public}");
    }
}

#[test]
fn what_leaves_through_the_server_is_filtered_before_it_is_forwarded() {
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    let tunnel = format!("{TUNNEL_SERVER}/{TUNNEL_PREFIX}");
    // A chain of its own for everything that comes in through the tunnel (by its interface, not by an address
    // anybody could write on a packet), and one rule for the replies going back out through it.
    let to_chain = net
        .find(&format!("jump FORWARD -i awg0 -s {tunnel} -j DNET-FORWARD"))
        .expect("the tunnel's traffic goes through its own chain");
    let replies = net
        .find(&format!(
            "jump FORWARD -o awg0 -d {tunnel} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
        ))
        .expect("and so do the replies");
    // A packet that claims to come from the tunnel's addresses but did not arrive through it (a neighbour on the
    // provider's network, with a source it made up) is dropped. It is inserted last, so it is looked at first.
    let spoofed = net
        .find(&format!("jump FORWARD -s {tunnel} ! -i awg0 -j DROP"))
        .expect("a made-up tunnel address is dropped");
    assert!(to_chain < replies && replies < spoofed);
    // Nothing private, local or reserved, and no mail sent straight to other servers. A refusal is the variable
    // `$DENY`, never a bare REJECT: on a kernel that has none a skipped refusal would be a hole.
    assert!(net.contains("iptables -A DNET-FORWARD -d \"$range\" -j \"$DENY\""));
    assert!(net.contains("iptables -A DNET-FORWARD -p tcp --dport 25 -j \"$DENY\""));
    // Only TCP, UDP and ICMP leave. There is no accept-everything at the end: IP-in-IP and GRE to a public host,
    // sent from this address, are a known way to have a server's address reported for reflected attacks.
    assert!(!net.contains("iptables -A DNET-FORWARD -j ACCEPT"));
    let last_refusal = net
        .find("iptables -A DNET-FORWARD -p tcp --dport 25")
        .unwrap();
    let tcp = net
        .find("iptables -A DNET-FORWARD -p tcp -j ACCEPT")
        .unwrap();
    let udp = net
        .find("iptables -A DNET-FORWARD -p udp -j ACCEPT")
        .unwrap();
    let icmp = net
        .find("iptables -A DNET-FORWARD -p icmp -j ACCEPT")
        .unwrap();
    let rest = net.find("iptables -A DNET-FORWARD -j DROP").unwrap();
    assert!(last_refusal < tcp && tcp < udp && udp < icmp && icmp < rest);
    // New connections of those three go through the cap before anything accepts them, and the cap chain is made
    // before it is used.
    for protocol in ["tcp", "udp", "icmp"] {
        let step = net
            .find(&format!(
                "iptables -A DNET-FORWARD -m conntrack --ctstate NEW -p {protocol} -j DNET-CAP-FWD"
            ))
            .unwrap_or_else(|| panic!("no cap for {protocol}"));
        assert!(last_refusal < step && step < tcp, "{protocol}");
    }
    assert!(net.find("cap DNET-CAP-FWD ACCEPT").unwrap() < last_refusal);
}

#[test]
fn new_connections_are_capped_per_address_and_overall_and_a_drop_exists_only_if_its_accept_was_made(
) {
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    let from = net.find("cap() {").expect("the cap is one function");
    let cap = &net[from..from + net[from..].find("\n    }\n").unwrap()];
    // One address cannot be hammered (a flood, a stranger making the REALITY door dial out again and again), and
    // all of it together stays far below what a scan or a flood needs.
    let per_address = cap
        .find("--hashlimit-mode dstip --hashlimit-above 30/second --hashlimit-burst 60 -j DROP")
        .expect("a limit per address");
    let overall = cap
        .find("if iptables -A \"$1\" -m limit --limit 60/second --limit-burst 300 -j \"$2\"; then")
        .expect("an overall limit");
    let drop = cap
        .find("rule iptables -A \"$1\" -j DROP")
        .expect("and a drop after it");
    assert!(per_address < overall && overall < drop);
    // One for each way a device's traffic leaves, IPv6 included.
    for call in [
        "cap DNET-CAP-FWD ACCEPT",
        "cap DNET-CAP-OUT RETURN",
        "cap6 DNET-CAP-OUT6 RETURN",
    ] {
        assert!(net.contains(call), "{call}");
    }
}

#[test]
fn a_refusal_that_cannot_be_installed_falls_back_to_a_drop_and_the_firewall_lock_is_waited_for() {
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    assert!(net.contains("then DENY=REJECT; else DENY=DROP; fi"));
    assert!(net.contains("then DENY6=REJECT; else DENY6=DROP; fi"));
    // The two probes are the only places REJECT is named.
    assert_eq!(net.matches("-j REJECT").count(), 2);
    // Another tool holding the lock at boot (a package, another firewall manager) is waited for, not a reason to
    // skip a rule.
    assert!(net.contains("iptables() { command iptables -w \"$@\"; }"));
    assert!(net.contains("ip6tables() { command ip6tables -w \"$@\"; }"));
}

#[test]
fn the_tunnel_may_reach_only_the_measurement_origin_on_the_server_itself() {
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    assert!(net.contains("jump INPUT -i awg0 -j DNET-INPUT"));
    let allowed = net
        .find(&format!(
            "iptables -A DNET-INPUT -p tcp -d {TUNNEL_SERVER} --dport {ORIGIN_PORT} -j ACCEPT"
        ))
        .expect("the origin is let through");
    let closed = net
        .find("iptables -A DNET-INPUT -j DROP")
        .expect("and everything else from the tunnel is not");
    assert!(allowed < closed);
    // The origin is a small web server: one device may not hold open more connections than it could ever need.
    let limited = net
        .find(&format!(
            "iptables -A DNET-INPUT -p tcp -d {TUNNEL_SERVER} --dport {ORIGIN_PORT} -m connlimit --connlimit-above 64 --connlimit-mask 32 -j DROP"
        ))
        .expect("the origin's connections are limited");
    assert!(limited < allowed);
    // Nothing else from the tunnel is let in by port: its ssh, its other services and the three public ports are
    // not reachable from inside the tunnel. Replies, the limit, the origin, a ping, and the drop.
    assert_eq!(net.matches("iptables -A DNET-INPUT").count(), 5);
}

#[test]
fn the_account_the_core_runs_as_is_kept_from_this_machine_the_private_network_and_mail() {
    /// `steps` appear in `text`, each after the one before it.
    fn in_order(text: &str, steps: &[String]) {
        let mut at = 0;
        for step in steps {
            let found = text[at..]
                .find(step.as_str())
                .unwrap_or_else(|| panic!("missing, or out of order: {step}"));
            at += found + step.len();
        }
    }
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    assert!(net.contains("jump OUTPUT -m owner --uid-owner dnet -j DNET-OUT"));
    // What this account may reach is decided before anything is refused: replies (a client may sit on a private
    // address), this machine's own session port and origin and nothing else on it, and only the resolvers the
    // machine itself uses. Then this machine's other addresses (its public one included: a device must not reach
    // services the provider's firewall hides), the private ranges, mail, and last the caps.
    in_order(
        net,
        &[
            "iptables -A DNET-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN".to_owned(),
            format!("iptables -A DNET-OUT -d 127.0.0.1 -p udp --dport {SESSION_PORT} -j RETURN"),
            format!("iptables -A DNET-OUT -d 127.0.0.1 -p tcp --dport {ORIGIN_PORT} -j RETURN"),
            // The stub resolver of a systemd machine, always: a resolv.conf that is read only once at start must not
            // be able to leave names unresolvable for good after the machine changes it.
            "iptables -A DNET-OUT -d 127.0.0.53 -p udp --dport 53 -j RETURN".to_owned(),
            "iptables -A DNET-OUT -d 127.0.0.53 -p tcp --dport 53 -j RETURN".to_owned(),
            "iptables -A DNET-OUT -d \"$ns\" -p udp --dport 53 -j RETURN".to_owned(),
            "iptables -A DNET-OUT -d \"$ns\" -p tcp --dport 53 -j RETURN".to_owned(),
            "iptables -A DNET-OUT -m addrtype --dst-type LOCAL -j \"$DENY\"".to_owned(),
            "iptables -A DNET-OUT -d \"$range\" -j \"$DENY\"".to_owned(),
            "iptables -A DNET-OUT -p tcp --dport 25 -j \"$DENY\"".to_owned(),
            "iptables -A DNET-OUT -m conntrack --ctstate NEW -j DNET-CAP-OUT".to_owned(),
        ],
    );
    // The resolvers the machine uses are read from where a systemd machine keeps its REAL upstream list as well as
    // from `/etc/resolv.conf`, which holds only the local stub there: the core asks the upstream resolver directly
    // (on Oracle's machines 169.254.169.254, a range the rules below refuse), and with only the stub allowed it
    // could resolve no name at all, so REALITY could not reach its cover site and the session's exit could not
    // resolve for a device. Found on the first real server (T200).
    let read = "/etc/resolv.conf /run/systemd/resolve/resolv.conf";
    assert_eq!(
        net.matches(read).count(),
        2,
        "both the IPv4 and the IPv6 resolver lists must be read from: {read}"
    );
    // No blanket exemption of port 53 to anywhere (it would skip the caps and the refusals), and none for the
    // whole loopback range.
    assert!(!net.contains("iptables -A DNET-OUT -p udp --dport 53"));
    assert!(!net.contains("iptables -A DNET-OUT -p tcp --dport 53"));
    assert!(!net.contains("-d 127.0.0.0/8 -j RETURN"));
    // The same for IPv6, which the carriers also listen on, with the same cap.
    assert!(net.contains("jump6 OUTPUT -m owner --uid-owner dnet -j DNET-OUT6"));
    in_order(
        net,
        &[
            "ip6tables -A DNET-OUT6 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
                .to_owned(),
            "ip6tables -A DNET-OUT6 -d \"$ns\" -p udp --dport 53 -j RETURN".to_owned(),
            "ip6tables -A DNET-OUT6 -m addrtype --dst-type LOCAL -j \"$DENY6\"".to_owned(),
            "ip6tables -A DNET-OUT6 -d \"$range\" -j \"$DENY6\"".to_owned(),
            "ip6tables -A DNET-OUT6 -p tcp --dport 25 -j \"$DENY6\"".to_owned(),
            "ip6tables -A DNET-OUT6 -m conntrack --ctstate NEW -j DNET-CAP-OUT6".to_owned(),
        ],
    );
    assert!(!net.contains("::1/128 -j RETURN"));
}

#[test]
fn every_range_the_exit_refuses_is_written_into_the_script() {
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    for range in EXIT_DENIED_V4.iter().chain(EXIT_DENIED_V6) {
        assert!(net.contains(range), "{range}");
    }
    assert!(!net.contains("@@"));
}

#[test]
fn the_extra_rules_come_after_the_three_ports_and_can_never_stop_the_server_starting() {
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    let last_port = net.rfind("\n  allow ").unwrap();
    let masquerade = net.find("-j MASQUERADE").unwrap();
    let hardening = net
        .find("harden() {")
        .expect("the extra rules are one function");
    assert!(last_port < hardening && masquerade < hardening);
    // Called so that a rule the kernel does not support is a note and not the end of the script (`set -e` does not
    // apply inside a function that is part of an `||` list)...
    assert!(net.contains("\n  harden || {"));
    // ...except that the three jumps carrying the protection are looked for afterwards, and the server is not started
    // without them: `rule` only notes a rule it could not make, and a server that looks protected and is not is worse
    // than one that does not start.
    let check = net
        .find("# The jumps that carry")
        .expect("the jumps are checked");
    assert!(check > hardening);
    for jump in [
        "iptables -C FORWARD -i awg0 -s",
        "iptables -C INPUT -i awg0 -j DNET-INPUT",
        "iptables -C OUTPUT -m owner --uid-owner dnet -j DNET-OUT",
        "ip6tables -C OUTPUT -m owner --uid-owner dnet -j DNET-OUT6",
    ] {
        assert!(net[check..].contains(jump), "{jump}");
    }
    // The IPv6 jump is required only if this machine can reach anything over IPv6: with no IPv6 default route there is
    // nothing to protect, and a kernel with no IPv6 filtering is then no reason to refuse to start.
    assert!(net[check..].contains("if [ -n \"$(ip -6 route show default 2>/dev/null)\" ]; then"));
    assert!(net.contains("not starting"));
    // And the three ports are still exactly three.
    assert_eq!(net.matches("\n  allow ").count(), 3);
}

#[test]
fn the_firewall_tool_is_installed_if_it_is_missing_and_its_lock_is_waited_for_by_every_rule() {
    let text = script(&plan()).unwrap();
    // A server without iptables would otherwise get no protection at all, silently.
    let tools = text.find("ensure ip iproute2 iproute").unwrap();
    let wanted = text
        .find("ensure iptables iptables iptables")
        .expect("iptables is made sure of with the other tools");
    assert!(tools < wanted);
    // The wait for the lock covers the three ports and the masquerade too, not only the extra rules: on the older
    // kind of iptables, another tool holding the lock at boot would otherwise fail the unit and keep the tunnel down.
    let net = net_up(&text);
    let wrapper = net.find("iptables() { command iptables -w").unwrap();
    assert!(wrapper < net.find("allow() {").unwrap());
}

#[test]
fn a_stranger_hammering_the_reality_door_is_limited_by_where_it_comes_from() {
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    // Each of those connections makes the server call the cover site once. A device with a login of its own opens one
    // connection to the door for each connection it makes, and friends can share an address, so the limit is generous
    // (50 a second, a burst of 200), and a flood from one address is still stopped.
    let reality = plan().ports.reality_tcp;
    for tool in ["", "6"] {
        // The limit is in a chain of its own, emptied and rebuilt every run, and reached by one stable jump...
        let in_chain = format!(
            "-A DNET-DOOR{tool} -m conntrack --ctstate NEW -m hashlimit --hashlimit-name dnet-reality{tool} --hashlimit-mode srcip --hashlimit-above 50/second --hashlimit-burst 200 -j DROP"
        );
        let jump = format!("jump{tool} INPUT -p tcp --dport {reality} -j DNET-DOOR{tool}");
        let fresh = format!("fresh{tool} DNET-DOOR{tool}");
        assert!(net.contains(&in_chain), "{in_chain}");
        assert!(net.contains(&jump), "{jump}");
        assert!(net.contains(&fresh), "{fresh}");
        // ...and the earlier forms, which sat in INPUT itself, are removed so a changed limit cannot be left beside the old.
        let tool_cmd = if tool.is_empty() {
            "iptables"
        } else {
            "ip6tables"
        };
        assert!(
            net.contains(&format!(
                "while {tool_cmd} -D INPUT -p tcp --dport {reality} "
            )),
            "the earlier rules of the door are not removed"
        );
        assert!(net.contains("\"5/second --hashlimit-burst 20\""));
    }
}

#[test]
fn a_changed_unit_file_is_applied_to_a_server_that_is_already_running_and_every_service_is_waited_for(
) {
    let text = script(&plan()).unwrap();
    // The units are compared before and after, not only the firewall script: a new sandbox setting or account would
    // otherwise wait for the next reboot.
    let before = text.find("UNITS_BEFORE=$(").expect("units before");
    let written = text
        .find("cat > /etc/systemd/system/dnet-origin.service")
        .unwrap();
    let after = text.find("UNITS_AFTER=$(").expect("units after");
    assert!(before < written && written < after);
    assert!(text.contains("UNITS_CHANGED=1"));
    let restart = text
        .find("if [ \"$NET_CHANGED\" = 1 ] || [ \"$UNITS_CHANGED\" = 1 ]; then\n  systemctl restart dnet-net.service")
        .expect("a change restarts the firewall unit, and with it what needs it");
    // The session's origin does not need the firewall unit, so it is named.
    assert!(text[restart..].contains("systemctl try-restart dnet-origin-session.service"));
    // And no report is printed for a server whose services are not running.
    let waited = text
        .find("systemctl is-active --quiet \"$unit.service\"")
        .expect("each service is waited for");
    assert!(restart < waited && waited < text.find("python3 - <<'REPORT_EOF'").unwrap());
    for unit in [
        "dnet-net",
        "dnet-primary",
        "dnet-awg",
        "dnet-origin",
        "dnet-origin-session",
    ] {
        assert!(text[waited - 200..waited + 600].contains(unit), "{unit}");
    }
    assert!(text.contains("journalctl -u"));
}

#[test]
fn a_door_cannot_be_the_origins_port() {
    // The REALITY door listens on every address, the loopback one included, where the session's origin is.
    let mut p = plan();
    p.ports.reality_tcp = ORIGIN_PORT;
    assert!(script(&p).is_err());
}

#[test]
fn the_sessions_own_port_is_closed_to_everything_but_this_machine() {
    let text = script(&plan()).unwrap();
    let net = net_up(&text);
    // The core gives the session no listen address, so nothing but this rule keeps its port off the network.
    assert!(net.contains(&format!(
        "rule jump INPUT ! -i lo -p udp --dport {SESSION_PORT} -j DROP"
    )));
    assert!(net.contains(&format!(
        "rule jump6 INPUT ! -i lo -p udp --dport {SESSION_PORT} -j DROP"
    )));
}

#[test]
fn a_plan_whose_door_is_the_sessions_own_port_is_refused() {
    for door in 0..2 {
        let mut p = plan();
        if door == 0 {
            p.ports.amneziawg_udp = SESSION_PORT;
        } else {
            p.ports.hysteria2_udp = SESSION_PORT;
        }
        assert!(script(&p).is_err(), "door {door}");
    }
}

#[test]
fn a_firewall_script_that_changed_is_applied_to_a_server_that_is_already_running() {
    let text = script(&plan()).unwrap();
    // The firewall unit stays "active" after it ran, so starting it again does nothing: a changed script needs a
    // restart. A first run has no earlier script and starts the units itself.
    let before = text
        .find("HAD_NET_UP=1")
        .expect("it notes an earlier script");
    let changed = text
        .find("NET_CHANGED=1")
        .expect("and whether the new one differs");
    let start = text
        .find("systemctl enable --now dnet-net.service")
        .unwrap();
    let restart = text
        .find("if [ \"$NET_CHANGED\" = 1 ] || [ \"$UNITS_CHANGED\" = 1 ]; then\n  systemctl restart dnet-net.service")
        .expect("and restarts the firewall unit if it did");
    assert!(before < changed && changed < start && start < restart);
}

#[test]
fn the_account_the_services_run_as_can_reach_the_programs_it_runs() {
    let text = script(&plan()).unwrap();
    // `umask 077` makes `mkdir` create these directories root-only, and a service that runs as `dnet` (the core and
    // the session's origin) then cannot start its program: "permission denied" before the report is ever printed.
    // Nothing secret lives in them (keys and secrets are under /var/lib/dnet, which keeps its own modes).
    assert!(text.contains("\numask 077\n"));
    let made = text.find("mkdir -p \"$BIN\"").unwrap();
    let opened = text
        .find("chmod 755 \"$BASE\" \"$BIN\"")
        .expect("the program directories are made walkable");
    assert!(made < opened);
    assert!(
        opened
            < text
                .find("systemctl enable --now dnet-net.service")
                .unwrap()
    );
}

/// T251 - the second tunnel program is root on a public port: two capabilities, a read-only system and one device.
#[test]
fn the_second_tunnel_program_is_confined_to_what_making_its_device_needs() {
    let text = script(&plan()).unwrap();
    let awg = unit(&text, "dnet-awg.service");
    for want in [
        "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n",
        "ProtectSystem=strict\n",
        "DevicePolicy=closed\n",
        "DeviceAllow=/dev/net/tun rw\n",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK\n",
        "RestrictNamespaces=yes\n",
        "ProtectKernelTunables=yes\n",
        "ProtectKernelModules=yes\n",
        "ProtectControlGroups=yes\n",
        "SystemCallArchitectures=native\n",
        "MemoryDenyWriteExecute=yes\n",
        "UMask=0077\n",
    ] {
        assert!(awg.contains(want), "{want:?} is missing from the unit");
    }
    // Hiding every device would hide the one it is there to open.
    assert!(!awg.contains("PrivateDevices=yes"));
}

/// The text of one systemd unit the script writes.
fn unit<'a>(text: &'a str, name: &str) -> &'a str {
    let start = text
        .find(&format!("cat > /etc/systemd/system/{name} <<'UNIT_EOF'"))
        .unwrap_or_else(|| panic!("no unit called {name}"));
    let body = &text[start..];
    &body[..body.find("\nUNIT_EOF\n").unwrap()]
}

#[test]
fn the_origin_runs_without_rights_and_the_tunnel_program_is_narrowed() {
    let text = script(&plan()).unwrap();
    let origin = unit(&text, "dnet-origin.service");
    for want in [
        "User=dnet",
        "Group=dnet",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "CapabilityBoundingSet=",
        "RestrictAddressFamilies=AF_INET",
    ] {
        assert!(origin.contains(want), "{want}");
    }
    // The tunnel program listens on a public port and parses what strangers send, as root, because it makes a
    // network device: it keeps what it needs for that and gives up the rest.
    let awg = unit(&text, "dnet-awg.service");
    for want in [
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "ProtectHome=yes",
        "LockPersonality=yes",
        "RestrictSUIDSGID=yes",
    ] {
        assert!(awg.contains(want), "{want}");
    }
    assert!(!awg.contains("PrivateDevices"), "it needs /dev/net/tun");
}

/// Writes the server's firewall script, as rendered, to the file named by `DNET_DUMP_NET_UP`, for
/// `testing/server-firewall`, which runs it against real `iptables` in a throwaway container. Ignored: it is a tool.
#[test]
#[ignore = "a tool for testing/server-firewall, not a check"]
fn dump_the_firewall_script_for_the_container_check() {
    let path = std::env::var("DNET_DUMP_NET_UP").expect("DNET_DUMP_NET_UP names the file to write");
    let text = script(&plan()).unwrap();
    let body = net_up(&text).split_once('\n').unwrap().1;
    std::fs::write(path, format!("{body}\n")).unwrap();
}

#[test]
fn the_script_warns_a_person_whose_server_allows_password_logins() {
    let text = script(&plan()).unwrap();
    assert!(text.contains("passwordauthentication yes"));
    let warning = text
        .find("lets people log in to ssh with a password")
        .unwrap();
    // A warning on the error stream, before the report: the report line stays the one line the client reads.
    assert!(text[warning..].lines().next().unwrap().contains(">&2"));
    assert!(warning < text.find("python3 - <<'REPORT_EOF'").unwrap());
}

/// Runs `shell` with `args`, the script given on stdin. Not as a path or a `-c` argument: on Windows the
/// first `bash` can be WSL's launcher, which reads `C:\...` as escapes and drops `$(...)` from arguments.
fn run_on_stdin(shell: &str, args: &[&str], script: &str) -> std::process::Output {
    use std::io::Write;
    let mut child = std::process::Command::new(shell)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn the_script_parses_as_posix_shell() {
    // `sh -n` reads the script and runs none of it. Skipped, loudly, where there is no shell.
    let Some(shell) = ["sh", "bash"].into_iter().find(|s| {
        std::process::Command::new(s)
            .arg("-c")
            .arg("exit 0")
            .output()
            .is_ok_and(|o| o.status.success())
    }) else {
        eprintln!("SKIPPED: no shell on this machine to check the script's syntax");
        return;
    };
    let output = run_on_stdin(shell, &["-n"], &script(&plan()).unwrap());
    assert!(
        output.status.success(),
        "{shell} -n rejected the script:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

// ------------------------------------------------------------------ nothing can carry shell syntax in

#[test]
fn a_value_with_shell_syntax_in_it_is_refused_in_every_field_before_any_text_is_made() {
    let hostile = [
        "x'; rm -rf / #",
        "x$(id)",
        "x`id`",
        "x y",
        "x\nid",
        "x;id",
        "x|id",
        "x&id",
        "x>y",
        "x\"y",
        "x\\y",
        "x*",
    ];
    for bad in hostile.into_iter().chain(std::iter::once("")) {
        if !bad.is_empty() {
            let mut p = plan();
            p.cores.primary_core.url = format!("https://example.test/{bad}");
            assert!(script(&p).is_err(), "url {bad:?}");
        }

        let mut p = plan();
        p.cores.primary_core.version = bad.to_owned();
        assert!(script(&p).is_err(), "version {bad:?}");

        let mut p = plan();
        p.cores.amneziawg.licence = bad.to_owned();
        assert!(script(&p).is_err(), "licence {bad:?}");

        let mut p = plan();
        p.cores.amneziawg.source = bad.to_owned();
        assert!(script(&p).is_err(), "source {bad:?}");

        let mut p = plan();
        p.cores.amneziawg.name = bad.to_owned();
        assert!(script(&p).is_err(), "name {bad:?}");

        let mut p = plan();
        p.hysteria2_server_name = bad.to_owned();
        assert!(script(&p).is_err(), "server name {bad:?}");

        let mut p = plan();
        p.awg_client_public_hex = bad.to_owned();
        assert!(script(&p).is_err(), "client key {bad:?}");
    }
}

#[test]
fn an_error_never_repeats_the_hostile_value() {
    let mut p = plan();
    p.cores.primary_core.url = format!("https://example.test/{SENTINEL};id");
    let error = script(&p).unwrap_err().to_string();
    assert!(!error.contains("SENTINEL"), "{error}");
}

#[test]
fn a_pin_must_be_an_https_address_and_a_full_checksum() {
    let mut p = plan();
    p.cores.primary_core.url = "http://example.test/core".into();
    assert!(script(&p).is_err());
    let mut p = plan();
    p.cores.amneziawg.sha256 = "ab".repeat(31);
    assert!(script(&p).is_err());
    let mut p = plan();
    p.cores.amneziawg.sha256 = "AB".repeat(32);
    assert!(
        script(&p).is_err(),
        "upper-case hex is not the form the checksum tool prints"
    );
}

#[test]
fn ports_must_be_usable() {
    let mut p = plan();
    p.ports.reality_tcp = 0;
    assert!(script(&p).is_err());
    let mut p = plan();
    p.ports.hysteria2_udp = p.ports.amneziawg_udp;
    assert!(script(&p).is_err(), "two UDP services cannot share a port");
    // A TCP and a UDP service may.
    let mut p = plan();
    p.ports.reality_tcp = p.ports.amneziawg_udp;
    assert!(script(&p).is_ok());
}

#[test]
fn obfuscation_headers_that_overlap_are_refused() {
    let mut p = plan();
    p.obfuscation.h2 = p.obfuscation.h1;
    assert!(script(&p).is_err());
}

#[test]
fn the_firewall_rules_follow_the_ports() {
    let rules = Ports::default().rules();
    assert_eq!(
        rules.len(),
        5,
        "the three ports, join codes and the exit's range"
    );
    let single = |protocol, port| PortRule {
        protocol,
        port,
        last_port: None,
    };
    assert_eq!(rules[0], single(Protocol::Udp, 51820));
    assert_eq!(rules[1], single(Protocol::Udp, 443));
    assert_eq!(rules[2], single(Protocol::Tcp, 443));
    assert_eq!(rules[3], single(Protocol::Tcp, 80), "join codes (ADR-0018)");
    assert_eq!(
        rules[4],
        PortRule {
            protocol: Protocol::Udp,
            port: 32768,
            last_port: Some(60999)
        }
    );
    // A server that should be as closed as a strict router opens no range.
    let closed = Ports {
        open_exit: false,
        ..Ports::default()
    };
    assert_eq!(closed.rules().len(), 4);
}

/// A network that lets out only 80 and 443 (a college, an office) blocks 8443 and 44443: the carriers a server is made with are
/// on 443, the one number such a network lets out (T231).
#[test]
fn a_server_is_made_with_both_carriers_on_443() {
    let ports = Ports::default();
    assert_eq!((ports.reality_tcp, ports.hysteria2_udp), (443, 443));
    assert!(
        ports.open_exit,
        "friends' programs can reach a person on it"
    );
}

/// The script opens the exit's UDP range for a friend's program to reach a person on the server, from outside only (never from
/// the tunnel's own side, never from the machine), and only when asked.
#[test]
fn the_script_opens_the_exit_range_only_when_asked_and_never_from_the_tunnel_side() {
    let open = script(&plan()).unwrap();
    assert!(open.contains("if [ \"1\" = \"1\" ]; then"));
    assert!(open.contains("! -i awg0 -p udp --dport 32768:60999 -j ACCEPT"));
    assert!(
        !open.contains("! -i lo ! -i awg0"),
        "iptables takes one -i per rule: the real one refused the first version"
    );
    let closed = script(&BootstrapPlan {
        ports: Ports {
            open_exit: false,
            ..Ports::default()
        },
        ..plan()
    })
    .unwrap();
    assert!(closed.contains("if [ \"0\" = \"1\" ]; then"));
    assert!(!closed.contains("@@"));
}

/// T231: the server checks itself before it prints a report, so a person never has to ask by hand whether it is listening where
/// the report says. The checks come after the services are up and before the report, speak on the error stream, stop with their own
/// code, and ask about the plan's own ports (never a fixed number).
#[test]
fn the_script_checks_its_own_result_before_it_prints_the_report() {
    let text = script(&plan()).unwrap();
    let checks = text
        .find("the server checks itself")
        .expect("the self-check is there");
    let started = text
        .find("systemctl enable --now dnet-net.service")
        .expect("the services are started");
    let report = text.find("DNET-BOOTSTRAP-REPORT").unwrap();
    assert!(
        started < checks && checks < report,
        "services, then checks, then the report"
    );

    let section = &text[checks..report];
    for listener in ["listening t 8443", "listening u 44443", "listening u 51820"] {
        assert!(section.contains(listener), "{listener}");
    }
    assert_eq!(
        section.matches("exit 7").count(),
        4,
        "each check that can fail names itself and stops"
    );
    assert!(section.contains("iptables -C INPUT ! -i awg0 -p udp --dport 32768:60999 -j ACCEPT"));
    assert!(
        section.contains("-tls1_3 -alpn h2"),
        "the imitated site is asked for TLS 1.3 and HTTP/2"
    );
    assert!(
        section.contains("WARNING: this server could not reach www.example.com"),
        "an unreachable imitated site warns, naming it"
    );
    // Every message goes to the error stream: the report stays the one line the client reads on the output.
    for line in section.lines().filter(|l| l.contains("echo \"")) {
        assert!(line.contains(">&2"), "{line}");
    }
    // The warning is a warning: the only `exit` in the checks is the code 7, never one for the imitated site.
    assert!(!section.contains("exit 1"));
    assert!(!text.contains("@@"));
}

// ------------------------------------------------------------------ the report

fn report_json() -> serde_json::Value {
    serde_json::json!({
        "version": 2,
        "amneziawg": {
            "server_public_key_hex": "d".repeat(64),
            "listen_port": 51820,
            "client_address": "10.66.0.2",
            "prefix_len": 24,
            "client_public_key_hex": "c".repeat(64)
        },
        "hysteria2": {
            "server_port": 44443,
            "server_name": "edge.example.net",
            "spki_sha256_hex": "e".repeat(64),
            "auth_password": format!("{SENTINEL}-auth-0123456789"),
            "obfs_password": format!("{SENTINEL}-obfs-0123456789"),
            "cert_key_algorithm": "ecdsa-p256"
        },
        "reality": {
            "server_port": 8443,
            "target_domain": "www.example.com",
            "public_key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
            "short_id": "0123456789abcdef",
            "uuid": "bf000d23-0752-40b4-affe-68f7707a9661",
            "flow": "xtls-rprx-vision"
        },
        "session": {
            "server_public_key": device_key(3),
            "port": 25182,
            "server_address": "10.9.0.1",
            "devices": [
                { "address": "10.9.0.2", "public_key": device_key(1) },
                { "address": "10.9.0.3", "public_key": device_key(2) }
            ]
        },
        "cores": {
            "primary_core": { "version": "v1.14.0", "sha256": "a".repeat(64) },
            "amneziawg": { "version": "v1.14.0", "sha256": "b".repeat(64) }
        }
    })
}

fn output_with(report: &serde_json::Value) -> String {
    format!(
        "installing...\nok\n{REPORT_PREFIX}{}\ndone\n",
        serde_json::to_string(report).unwrap()
    )
}

fn parse(edit: impl FnOnce(&mut serde_json::Value)) -> Result<BootstrapReport, ReportError> {
    let mut json = report_json();
    edit(&mut json);
    BootstrapReport::parse(&output_with(&json))
}

#[test]
fn a_good_report_is_found_among_progress_text_and_agrees_with_the_plan() {
    let report = parse(|_| {}).expect("a good report");
    assert_eq!(report.check_against(&plan()), Ok(()));
}

#[test]
fn no_report_and_two_reports_are_each_refused() {
    assert_eq!(
        BootstrapReport::parse("just progress text\n"),
        Err(ReportError::Missing)
    );
    assert_eq!(BootstrapReport::parse(""), Err(ReportError::Missing));
    let one = output_with(&report_json());
    assert_eq!(
        BootstrapReport::parse(&format!("{one}{one}")),
        Err(ReportError::Several)
    );
}

#[test]
fn a_report_in_the_wrong_shape_is_refused_without_quoting_it() {
    type Edit = Box<dyn FnOnce(&mut serde_json::Value)>;
    let cases: Vec<Edit> = vec![
        Box::new(|j| j["hysteria2"]["server_port"] = serde_json::json!(SENTINEL)),
        Box::new(|j| j["hysteria2"]["auth_password"] = serde_json::json!(12345)),
        Box::new(|j| j["extra"] = serde_json::json!(SENTINEL)),
        Box::new(|j| {
            j["reality"].as_object_mut().unwrap().remove("uuid");
        }),
        Box::new(|j| j["hysteria2"]["surprise"] = serde_json::json!(SENTINEL)),
    ];
    for edit in cases {
        let error = parse(edit).unwrap_err();
        assert!(matches!(error, ReportError::Malformed(_)), "{error:?}");
        assert!(!error.to_string().contains("SENTINEL"), "{error}");
    }
    let not_json = BootstrapReport::parse(&format!("{REPORT_PREFIX}{{{SENTINEL}")).unwrap_err();
    assert!(!not_json.to_string().contains("SENTINEL"), "{not_json}");
}

#[test]
fn an_unknown_report_version_is_refused() {
    assert_eq!(
        parse(|j| j["version"] = serde_json::json!(3)),
        Err(ReportError::Version(3))
    );
    // A server set up by the previous script reports 1: refused with the version, so the person runs the
    // new script (the old report has no session in it).
    assert_eq!(
        parse(|j| j["version"] = serde_json::json!(1)),
        Err(ReportError::Version(1))
    );
}

#[test]
fn an_ed25519_certificate_is_refused_however_it_is_spelled() {
    for algorithm in [
        "ed25519",
        "Ed25519",
        "ED25519",
        "id-Ed25519",
        "ecdsa-ed25519",
    ] {
        assert_eq!(
            parse(|j| j["hysteria2"]["cert_key_algorithm"] = serde_json::json!(algorithm)),
            Err(ReportError::Ed25519Certificate),
            "{algorithm}"
        );
    }
    for fine in ["ecdsa-p256", "ecdsa-p384", "rsa", "rsa-2048"] {
        assert!(
            parse(|j| j["hysteria2"]["cert_key_algorithm"] = serde_json::json!(fine)).is_ok(),
            "{fine}"
        );
    }
    assert!(matches!(
        parse(|j| j["hysteria2"]["cert_key_algorithm"] = serde_json::json!("dsa")),
        Err(ReportError::Invalid(_))
    ));
}

#[test]
fn values_that_cannot_be_what_they_claim_are_refused() {
    type Edit = Box<dyn FnOnce(&mut serde_json::Value)>;
    let bad: Vec<(&str, Edit)> = vec![
        (
            "awg key too short",
            Box::new(|j| j["amneziawg"]["server_public_key_hex"] = serde_json::json!("ab")),
        ),
        (
            "awg key upper case",
            Box::new(|j| {
                j["amneziawg"]["server_public_key_hex"] = serde_json::json!("D".repeat(64))
            }),
        ),
        (
            "awg port zero",
            Box::new(|j| j["amneziawg"]["listen_port"] = serde_json::json!(0)),
        ),
        (
            "awg prefix absurd",
            Box::new(|j| j["amneziawg"]["prefix_len"] = serde_json::json!(8)),
        ),
        (
            "pin not hex",
            Box::new(|j| j["hysteria2"]["spki_sha256_hex"] = serde_json::json!("z".repeat(64))),
        ),
        (
            "secret too short",
            Box::new(|j| j["hysteria2"]["auth_password"] = serde_json::json!("short")),
        ),
        (
            "secrets equal",
            Box::new(|j| j["hysteria2"]["obfs_password"] = j["hysteria2"]["auth_password"].clone()),
        ),
        (
            "short id odd length",
            Box::new(|j| j["reality"]["short_id"] = serde_json::json!("abc")),
        ),
        (
            "short id too long",
            Box::new(|j| j["reality"]["short_id"] = serde_json::json!("ab".repeat(9))),
        ),
        (
            "uuid malformed",
            Box::new(|j| j["reality"]["uuid"] = serde_json::json!("not-a-uuid")),
        ),
        (
            "flow other",
            Box::new(|j| j["reality"]["flow"] = serde_json::json!("none")),
        ),
        (
            "reality key malformed",
            Box::new(|j| j["reality"]["public_key"] = serde_json::json!("short")),
        ),
        (
            "target is an address",
            Box::new(|j| j["reality"]["target_domain"] = serde_json::json!("203.0.113.9")),
        ),
        (
            "core checksum short",
            Box::new(|j| j["cores"]["amneziawg"]["sha256"] = serde_json::json!("ab")),
        ),
    ];
    for (what, edit) in bad {
        let error = parse(edit).unwrap_err();
        assert!(
            matches!(error, ReportError::Invalid(_)),
            "{what}: {error:?}"
        );
        assert!(!error.to_string().contains("SENTINEL"), "{what}: {error}");
    }
}

#[test]
fn an_oversized_report_is_refused_before_it_is_parsed() {
    let big = format!("{REPORT_PREFIX}{}", "x".repeat(MAX_REPORT_BYTES + 1));
    assert_eq!(BootstrapReport::parse(&big), Err(ReportError::TooLarge));
}

#[test]
fn a_report_that_disagrees_with_the_request_is_refused() {
    let wrong_ports = parse(|j| j["hysteria2"]["server_port"] = serde_json::json!(1234)).unwrap();
    assert_eq!(
        wrong_ports.check_against(&plan()),
        Err(ReportError::Mismatch("the ports"))
    );

    let other_name =
        parse(|j| j["hysteria2"]["server_name"] = serde_json::json!("other.example.net")).unwrap();
    assert!(other_name.check_against(&plan()).is_err());

    let other_target =
        parse(|j| j["reality"]["target_domain"] = serde_json::json!("www.other.example")).unwrap();
    assert!(other_target.check_against(&plan()).is_err());

    let other_address =
        parse(|j| j["amneziawg"]["client_address"] = serde_json::json!("10.66.0.9")).unwrap();
    assert_eq!(
        other_address.check_against(&plan()),
        Err(ReportError::Mismatch("the tunnel address"))
    );
}

#[test]
fn a_server_running_other_cores_than_were_pinned_is_refused() {
    for which in ["primary_core", "amneziawg"] {
        let report =
            parse(|j| j["cores"][which]["sha256"] = serde_json::json!("f".repeat(64))).unwrap();
        assert_eq!(
            report.check_against(&plan()),
            Err(ReportError::Mismatch("the installed cores")),
            "{which}"
        );
    }
}

#[test]
fn a_server_running_other_versions_than_were_pinned_is_refused() {
    for which in ["primary_core", "amneziawg"] {
        let report = parse(|j| j["cores"][which]["version"] = serde_json::json!("v9.9.9")).unwrap();
        assert_eq!(
            report.check_against(&plan()),
            Err(ReportError::Mismatch("the installed cores")),
            "{which}"
        );
    }
}

// ------------------------------------------------------------------ the credentials

#[test]
fn the_credentials_carry_what_the_server_reported_and_the_clients_own_key() {
    let keys = ClientKeys::from_private([7u8; 32]);
    let session_keys = SessionKeys::from_private([9u8; 32]);
    let report = parse(|_| {}).unwrap();
    let origin = Origin::parse("http://203.0.113.80:8080").ok();
    let creds = report.credentials(&keys, &session_keys, plan().obfuscation, origin.clone());

    // The session: this device's own key (not the AmneziaWG one), the server's session key, the address the
    // server gave the first device, and the port.
    let session = creds.session.as_ref().expect("a session");
    assert_eq!(
        session.device_private_key,
        Secret::new(session_keys.private_b64())
    );
    // One person's two protocols never share a key.
    assert_ne!(session.device_private_key, Secret::new(keys.private_hex()));
    assert_eq!(session.server_public_key, device_key(3));
    assert_eq!(session.device_address.to_string(), "10.9.0.2");
    assert_eq!(session.session_port, 25182);
    // What is stored can be read back, and is something a generator will accept.
    let stored = creds.to_plaintext_json().unwrap();
    assert_eq!(
        EndpointCredentials::from_plaintext_json(&stored).unwrap(),
        creds
    );

    let awg = creds.amneziawg.as_ref().unwrap();
    assert_eq!(awg.client_private_key.expose_wire(), keys.private_hex());
    assert_eq!(awg.server_public_key, "d".repeat(64));
    assert_eq!(awg.client_address, TUNNEL_CLIENT);
    assert_eq!(awg.server_port, 51820);
    assert_eq!(awg.obfuscation, plan().obfuscation);

    let hy2 = creds.hysteria2.as_ref().unwrap();
    assert_eq!(hy2.server_port, 44443);
    assert!(matches!(
        hy2.endpoint.trust,
        ServerTrust::PinnedPublicKey { spki_sha256, .. } if spki_sha256 == [0xee; 32]
    ));
    assert!(matches!(hy2.endpoint.obfs, Hysteria2Obfs::Salamander));

    let reality = creds.reality.as_ref().unwrap();
    assert_eq!(reality.server_port, 8443);
    assert_eq!(reality.endpoint.target_domain.as_str(), "www.example.com");

    assert_eq!(creds.measure_origin, origin);
    // The set is one the daemon's store would accept.
    assert!(creds.to_plaintext_json().is_ok());
}

#[test]
fn nothing_that_is_printed_shows_a_secret() {
    let keys = ClientKeys::from_private([7u8; 32]);
    let session_keys = SessionKeys::from_private([9u8; 32]);
    let report = parse(|_| {}).unwrap();
    let creds = report.credentials(&keys, &session_keys, plan().obfuscation, None);
    for shown in [
        format!("{report:?}"),
        format!("{creds:?}"),
        format!("{keys:?}"),
        format!("{:#?}", plan()),
    ] {
        assert!(!shown.contains("SENTINEL"), "{shown}");
        assert!(!shown.contains(keys.private_hex()), "{shown}");
        assert!(
            !shown.contains("bf000d23-0752-40b4-affe-68f7707a9661"),
            "{shown}"
        );
        assert!(!shown.contains("0123456789abcdef"), "{shown}");
    }
}

// ------------------------------------------------------------------ the machine's processor

/// A script for the wrong processor would download a program that cannot run and fail in a way nobody
/// can read. It says so first, in words, before anything is installed.
#[test]
fn the_script_stops_at_once_on_a_machine_of_the_other_kind() {
    for (arch, own, other) in [
        (ServerArch::Amd64, "x86_64", "aarch64"),
        (ServerArch::Arm64, "aarch64", "x86_64"),
    ] {
        let mut p = plan();
        p.cores.arch = arch;
        let text = script(&p).unwrap();
        let check = text
            .lines()
            .position(|l| l.contains("uname -m"))
            .expect("the script never asks what kind of machine it is on");
        let first_install = text
            .lines()
            .position(|l| l.contains("ensure curl"))
            .unwrap();
        assert!(
            check < first_install,
            "the check must come before any install"
        );
        assert!(
            text.contains(&format!("\"$MACHINE\" != \"{own}\"")),
            "{arch:?}"
        );
        assert!(text.contains(own), "{arch:?} script does not know {own}");
        assert!(
            text.contains("exit 3"),
            "{arch:?}: a wrong machine has its own exit code"
        );
        assert!(!text.contains(&format!("!= \"{other}\"")), "{arch:?}");
    }
}

#[test]
fn the_processor_names_are_the_ones_the_release_files_use() {
    assert_eq!(ServerArch::Amd64.as_str(), "amd64");
    assert_eq!(ServerArch::Arm64.as_str(), "arm64");
}

// ------------------------------------------------------------------ keeping a small free server small

/// A free server has about 47 GB of disk and no one watching it. Nothing it does may grow without bound.
#[test]
fn the_script_keeps_the_servers_logs_and_disk_bounded() {
    let text = script(&plan()).unwrap();
    // The core logs warnings and worse, not every connection.
    assert!(text.contains("\"level\": \"warn\""));
    assert!(!text.contains("\"level\": \"info\""));
    assert!(!text.contains("\"level\": \"debug\"") && !text.contains("\"level\": \"trace\""));
    // The system journal is capped, by size and by age.
    assert!(text.contains("journald.conf.d/dnet.conf"));
    assert!(text.contains("SystemMaxUse=100M"));
    assert!(text.contains("MaxRetentionSec=14day"));
    // Package downloads are not kept.
    assert!(text.contains("apt-get clean") && text.contains("dnf clean all"));
    // A weekly job trims what is left, and runs without anyone logging in.
    assert!(text.contains("dnet-housekeeping.timer"));
    assert!(text.contains("OnCalendar=weekly"));
    assert!(text.contains("Persistent=true"));
    assert!(text.contains("journalctl --vacuum-size=100M"));
    assert!(text.contains("systemctl enable --now dnet-housekeeping.timer"));
}

/// The housekeeping never touches keys, certificates or the configuration.
#[test]
fn housekeeping_cannot_remove_anything_the_server_needs() {
    let text = script(&plan()).unwrap();
    let job = text
        .split("# ---- housekeeping")
        .nth(1)
        .and_then(|rest| rest.split("# ---- the measurement origin").next())
        .expect("the script has no housekeeping section");
    for forbidden in ["rm ", "/var/lib/dnet", "find ", "dd ", "truncate"] {
        assert!(
            !job.contains(forbidden),
            "housekeeping contains {forbidden}"
        );
    }
    // The only path of ours it names is its own script.
    assert_eq!(job.matches("/opt/dnet").count(), 1, "{job}");
    assert!(job.contains("ExecStart=/opt/dnet/bin/dnet-housekeeping"));
}

/// The guard is run, not just read: with `uname` answering as each kind of machine, a script for the other
/// kind exits 3 with a sentence, and one for the same kind gets past it.
#[test]
fn the_guard_behaves_when_run_with_each_kind_of_machine() {
    let Some(shell) = ["sh", "bash"].into_iter().find(|s| {
        std::process::Command::new(s)
            .arg("-c")
            .arg("exit 0")
            .output()
            .is_ok_and(|o| o.status.success())
    }) else {
        eprintln!("SKIPPED: no shell on this machine");
        return;
    };
    for (script_arch, reported, expect_ok) in [
        (ServerArch::Amd64, "x86_64", true),
        (ServerArch::Amd64, "aarch64", false),
        (ServerArch::Arm64, "aarch64", true),
        (ServerArch::Arm64, "arm64", true),
        (ServerArch::Arm64, "x86_64", false),
        (ServerArch::Amd64, "riscv64", false),
    ] {
        let mut p = plan();
        p.cores.arch = script_arch;
        let text = script(&p).unwrap();
        let start = text.find("MACHINE=$(uname -m)").unwrap();
        let end = text[start..].find("\nneed() ").unwrap() + start;
        let guard = format!(
            "uname() {{ echo {reported}; }}\n{}\necho PAST",
            &text[start..end]
        );
        let out = run_on_stdin(shell, &["-s"], &guard);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if expect_ok {
            assert!(
                out.status.success() && stdout.contains("PAST"),
                "{script_arch:?}/{reported}: {stderr}"
            );
        } else {
            assert_eq!(out.status.code(), Some(3), "{script_arch:?}/{reported}");
            assert!(!stdout.contains("PAST"));
            assert!(
                stderr.contains("choose the other kind of server"),
                "{stderr}"
            );
        }
    }
}

/// A report is for one script. One printed by a server set up from an earlier script carries another
/// client key, and used with this script's keys it would give a server that silently does not work.
#[test]
fn a_report_from_another_scripts_server_is_refused() {
    let ours = BootstrapReport::parse(&format!("{REPORT_PREFIX}{}", report_json())).unwrap();
    assert_eq!(ours.check_against(&plan()), Ok(()));

    let mut other = report_json();
    other["amneziawg"]["client_public_key_hex"] = serde_json::json!("9".repeat(64));
    let other = BootstrapReport::parse(&format!("{REPORT_PREFIX}{other}")).unwrap();
    assert_eq!(
        other.check_against(&plan()),
        Err(ReportError::Mismatch("the client key"))
    );
}

#[test]
fn the_script_reports_the_client_key_it_was_given() {
    let text = script(&plan()).unwrap();
    assert!(text.contains(&format!(
        "\"client_public_key_hex\": \"{}\"",
        "c".repeat(64)
    )));
}

#[test]
fn a_report_without_the_client_key_or_with_a_malformed_one_is_refused() {
    let mut missing = report_json();
    missing["amneziawg"]
        .as_object_mut()
        .unwrap()
        .remove("client_public_key_hex");
    assert!(BootstrapReport::parse(&format!("{REPORT_PREFIX}{missing}")).is_err());
    for bad in ["", "abc", &"C".repeat(64), &"g".repeat(64), &"c".repeat(65)] {
        let mut j = report_json();
        j["amneziawg"]["client_public_key_hex"] = serde_json::json!(bad);
        assert!(
            BootstrapReport::parse(&format!("{REPORT_PREFIX}{j}")).is_err(),
            "{bad:?}"
        );
    }
}

// ------------------------------------------------------------------ not being reclaimed for being idle

/// A free server that does nothing is taken back, with its address. The setup installs the keepalive
/// itself, and fails if it is not running, because an endpoint that disappears in a week is worse than one
/// that was never made. It comes before the report, so a report is only ever printed for a server that
/// will stay.
#[test]
fn the_script_installs_the_keepalive_and_checks_it_before_it_reports() {
    let text = script(&plan()).unwrap();
    let report = text.find("DNET-BOOTSTRAP-REPORT").unwrap();
    for needed in [
        "/opt/dnet/bin/dnet-keepalive",
        "dnet-keepalive.timer",
        "systemctl enable --now dnet-keepalive.timer",
        crate::keepalive::CHECK_COMMAND,
    ] {
        let at = text
            .find(needed)
            .unwrap_or_else(|| panic!("the script lacks {needed}"));
        assert!(at < report, "{needed} must come before the report");
    }
    assert!(text.starts_with("#!/bin/sh\n# DNet Engine endpoint bootstrap."));
    assert_eq!(
        text.matches("# DNet Engine endpoint keepalive.").count(),
        1,
        "the keepalive's header appears once, as part of this script"
    );
    assert!(!text.contains("@@"));
}

#[test]
fn the_keepalive_in_the_script_is_the_standalone_one() {
    let text = script(&plan()).unwrap();
    let standalone = crate::keepalive::script(&crate::keepalive::KeepalivePlan::default());
    let body: String = standalone.lines().skip(1).collect::<Vec<_>>().join("\n");
    assert!(
        text.contains(&body),
        "the keepalive section differs from the one that is tested by itself"
    );
}

// ------------------------------------------------------------------ the measurement origin

/// A connection is judged by fetching bytes through the tunnel from a known origin. A person's own server
/// has to carry one, or every endpoint made by the guide would be refused as "no measurement origin".
/// It must be reachable only through the tunnel (its address is private), or a fetch to it would prove
/// nothing about the tunnel, and it must give out a bounded amount.
#[test]
fn the_server_carries_the_origin_the_client_measures_against() {
    let text = script(&plan()).unwrap();
    assert_eq!(measurement_origin().host(), "10.66.0.1");
    assert_eq!(measurement_origin().port(), ORIGIN_PORT);
    assert!(text.contains("/opt/dnet/bin/dnet-origin"));
    assert!(text.contains("dnet-origin.service"));
    assert!(text.contains("systemctl enable --now dnet-net.service dnet-primary.service dnet-awg.service dnet-origin.service dnet-origin-session.service"));
    // One program, told its address by its unit: the tunnel's own address for the AmneziaWG tunnel, and the
    // machine's loopback for the session. Nothing else is accepted (see the test that runs it).
    assert!(text.contains(
        "dnet-origin 10.66.0.1
"
    ));
    assert!(text.contains(
        "dnet-origin 127.0.0.1
"
    ));
    assert!(text.contains(&format!(
        "ThreadingHTTPServer((BIND, {ORIGIN_PORT}), Handler)"
    )));
    assert!(text.contains("if BIND not in (\"10.66.0.1\", \"127.0.0.1\"):"));
    for wildcard in ["\"0.0.0.0\"", "\"::\"", "('', ", "(\"\", "] {
        let section = text
            .split("# ---- the measurement origin")
            .nth(1)
            .unwrap()
            .split("# ---- services")
            .next()
            .unwrap();
        assert!(
            !section.contains(wildcard),
            "the origin must not listen on {wildcard}"
        );
    }
    // It starts after the tunnel's address exists.
    let unit = text
        .split("dnet-origin.service <<'UNIT_EOF'")
        .nth(1)
        .unwrap()
        .split("UNIT_EOF")
        .next()
        .unwrap();
    assert!(unit.contains("After=network-online.target dnet-awg.service"));
    assert!(unit.contains("Requires=dnet-awg.service"));
    assert!(unit.contains("Restart=always"));
    // And it is opened by no firewall rule: the machine's own firewall still allows exactly three ports.
    assert_eq!(text.matches("\n  allow ").count(), 3);
}

/// The origin is run, not just read: on a loopback address, it answers `/bytes/n` with exactly n bytes up to
/// its cap, refuses more, and refuses everything else, as the harness origin the client was proven against.
#[test]
fn the_origin_serves_exactly_the_bytes_asked_for_up_to_its_cap() {
    use std::io::{Read, Write};
    let Some(python) = ["python3", "python"].into_iter().find(|p| {
        std::process::Command::new(p)
            .arg("-c")
            .arg("pass")
            .output()
            .is_ok_and(|o| o.status.success())
    }) else {
        eprintln!("SKIPPED: no python on this machine");
        return;
    };
    let text = script(&plan()).unwrap();
    let source = text
        .split("cat > \"$BIN/dnet-origin\" <<'ORIGIN_EOF'\n")
        .nth(1)
        .and_then(|rest| rest.split("\nORIGIN_EOF").next())
        .expect("the script has no origin program");
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let program = source.replace(&ORIGIN_PORT.to_string(), &port.to_string());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("origin.py");
    std::fs::write(&path, program).unwrap();
    struct Kill(std::process::Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _guard = Kill(
        std::process::Command::new(python)
            .arg(&path)
            .arg("127.0.0.1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let get = |target: &str| -> (String, Vec<u8>) {
        for _ in 0..50 {
            if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                write!(s, "GET {target} HTTP/1.0\r\nHost: x\r\n\r\n").unwrap();
                let mut raw = Vec::new();
                let _ = s.read_to_end(&mut raw);
                let split = raw
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map_or(raw.len(), |i| i + 4);
                return (
                    String::from_utf8_lossy(&raw[..split]).into_owned(),
                    raw[split..].to_vec(),
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("the origin never came up");
    };
    for n in [1usize, 1024, 65_536, 200_000] {
        let (head, body) = get(&format!("/bytes/{n}"));
        assert!(
            head.starts_with("HTTP/1.") && head.contains(" 200 "),
            "{n}: {head}"
        );
        assert_eq!(body.len(), n, "exactly {n} bytes");
    }
    // The cap: asking for more than the most it gives out is refused, not served.
    let (head, body) = get(&format!("/bytes/{}", ORIGIN_MAX_BYTES + 1));
    assert!(head.contains(" 400 "), "{head}");
    assert!(body.len() < 1024);
    let (head, body) = get(&format!("/bytes/{ORIGIN_MAX_BYTES}"));
    assert!(head.contains(" 200 "));
    assert_eq!(body.len(), ORIGIN_MAX_BYTES);
    for bad in [
        "/bytes/0",
        "/bytes/-5",
        "/bytes/abc",
        "/bytes/",
        "/bytes/1/2",
        "/etc/passwd",
        "/..",
        "/bytes/99999999999999999999",
    ] {
        let (head, _) = get(bad);
        assert!(
            head.contains(" 400 ") || head.contains(" 404 "),
            "{bad}: {head}"
        );
    }
}

// ------------------------------------------------------------------ the session (ADR-0008)

#[test]
fn the_plan_needs_between_one_and_eight_distinct_well_formed_device_keys() {
    let with = |keys: Vec<String>| BootstrapPlan {
        session: SessionPlan {
            device_public_keys: keys,
        },
        ..plan()
    };
    assert!(with(vec![device_key(1)]).validate().is_ok());
    assert!(with((1..=8).map(device_key).collect()).validate().is_ok());
    for (label, keys) in [
        ("none", vec![]),
        ("nine", (1..=9).map(device_key).collect()),
        ("a repeat", vec![device_key(1), device_key(1)]),
        ("too short", vec!["AAAA".to_owned()]),
        ("not base64", vec!["!".repeat(44)]),
        (
            "31 bytes",
            vec![{
                use base64::engine::general_purpose::STANDARD;
                use base64::Engine as _;
                // 31 bytes encode to 44 characters with padding, the length of a real key.
                STANDARD.encode([1u8; 31]) + "="
            }],
        ),
    ] {
        assert!(with(keys).validate().is_err(), "{label} was accepted");
    }
}

#[test]
fn a_device_key_with_shell_syntax_is_refused_before_any_text_is_made() {
    for hostile in [
        format!("{};id;", "A".repeat(30)),
        format!("$(id){}", "A".repeat(38)),
        format!("`id`{}", "A".repeat(40)),
        format!("{}\nrm -rf /", "A".repeat(35)),
    ] {
        let hostile_plan = BootstrapPlan {
            session: SessionPlan {
                device_public_keys: vec![hostile.clone()],
            },
            ..plan()
        };
        let error = script(&hostile_plan).unwrap_err().to_string();
        assert!(!error.contains(&hostile), "the error repeats the value");
    }
}

/// The peers the server's own device program prints for these keys, as `$SESSION_PEERS` holds them on a server: the
/// program is run, exactly as the script runs it (`sync`, then `peers`).
fn session_peers_as_the_server_has_them(keys: &[String]) -> String {
    server_lists(keys).0
}

/// The REALITY carrier's users the script puts in the configuration: the shared login, then one for each device, the
/// way the script joins them.
fn hy2_users_as_the_server_has_them(keys: &[String]) -> String {
    let devices = server_lists(keys).2;
    let legacy = "        { \"name\": \"dnet\", \"password\": \"auth-secret-0123456789abcdef\" }";
    if devices.is_empty() {
        legacy.to_owned()
    } else {
        format!("{legacy},\n{devices}")
    }
}

/// The REALITY carrier's users the script puts in the configuration.
fn reality_users_as_the_server_has_them(keys: &[String]) -> String {
    let devices = server_lists(keys).1;
    let legacy =
        "        { \"name\": \"dnet\", \"uuid\": \"bf000d23-0752-40b4-affe-68f7707a9661\", \"flow\": \"xtls-rprx-vision\" }";
    if devices.is_empty() {
        legacy.to_owned()
    } else {
        format!("{legacy},\n{devices}")
    }
}

/// `(peers, users)` as the server's device program prints them for these setup keys.
fn server_lists(keys: &[String]) -> (String, String, String) {
    let python = ["python3", "python"]
        .into_iter()
        .find(|p| {
            std::process::Command::new(p)
                .arg("-c")
                .arg("pass")
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .expect("python is needed to run the server's device program");
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("dnet-devices.py");
    std::fs::write(&program, crate::devices::program()).unwrap();
    let registry = dir.path().join("devices.json");
    let config = dir.path().join("server.json");
    let run = |args: &[&str]| {
        let out = std::process::Command::new(python)
            .arg(&program)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
    };
    let mut sync = vec![
        "sync".to_owned(),
        registry.to_string_lossy().into_owned(),
        config.to_string_lossy().into_owned(),
    ];
    sync.extend(keys.iter().cloned());
    run(&sync.iter().map(String::as_str).collect::<Vec<_>>());
    let peers = run(&["peers", &registry.to_string_lossy()])
        .trim_end()
        .to_owned();
    let users = run(&["users", &registry.to_string_lossy()])
        .trim_end()
        .to_owned();
    let hy2 = run(&["hy2-users", &registry.to_string_lossy()])
        .trim_end()
        .to_owned();
    (peers, users, hy2)
}

#[test]
fn each_device_is_a_peer_with_an_address_of_its_own_and_nothing_else() {
    // The script hands the keys it was made for to the server's list, in order, and the list makes the peers.
    let text = script(&plan()).unwrap();
    assert!(
        text.contains(&format!(
            "sync \"$DEVICES\" \"$STATE/primary/server.json\" '{}' '{}'",
            device_key(1),
            device_key(2)
        )),
        "the setup keys are not given to the list"
    );
    let peers = session_peers_as_the_server_has_them(&[device_key(1), device_key(2)]);
    for (address, key) in [("10.9.0.2", device_key(1)), ("10.9.0.3", device_key(2))] {
        assert!(
            peers.contains(&format!(
                "{{ \"public_key\": \"{key}\", \"allowed_ips\": [ \"{address}/32\" ] }}"
            )),
            "no peer for {address}: {peers}"
        );
    }
    // No device is a router: a peer's allowed address is its own single address.
    assert!(!text.contains("\"allowed_ips\": [ \"0.0.0.0/0\""));
    assert!(!peers.contains("0.0.0.0/0"));
    assert_eq!(session_device_address(0).to_string(), "10.9.0.2");
    assert_eq!(session_device_address(7).to_string(), "10.9.0.9");
    // The configuration takes its peers from the list, and nothing about a device is baked into it.
    assert!(text.contains("$SESSION_PEERS\n      ]"));
}

/// The setup script only ever adds to the server's list: the program that keeps it is written first, it is told the
/// setup keys with `sync` (which adds and never removes), and the configuration and the report are made from the list.
#[test]
fn the_setup_script_takes_the_devices_from_the_servers_list_and_never_replaces_it() {
    let text = script(&plan()).unwrap();
    let write = text.find("cat > \"$BIN/dnet-devices\"").unwrap();
    let sync = text.find("dnet-devices\" sync").unwrap();
    let peers = text.find("dnet-devices\" peers").unwrap();
    let config = text.find("<<CONFIG_EOF").unwrap();
    assert!(write < sync && sync < peers && peers < config);
    // It never writes the list itself, never deletes it, and never asks for a device to be removed.
    assert!(!text.contains("rm -f \"$DEVICES\""));
    assert!(!text.contains("dnet-devices\" remove"));
    assert!(text.contains(&crate::devices::program()));
    // The setup keys are the first device(s).
    let owner = device_key(1);
    let after_setup = session_peers_as_the_server_has_them(std::slice::from_ref(&owner));
    assert!(after_setup.contains(&owner));
}

#[test]
fn the_carriers_may_reach_only_the_session_unless_the_login_is_a_devices_own_and_then_only_the_public_internet(
) {
    let text = script(&plan()).unwrap();
    let config = text
        .split("<<CONFIG_EOF\n")
        .nth(1)
        .and_then(|rest| rest.split("\nCONFIG_EOF").next())
        .expect("a configuration block");
    // Both carriers: UDP to the session port on loopback, first of all.
    let allow = config
        .find("\"ip_cidr\": [ \"127.0.0.1/32\" ], \"port\": [ 25182 ], \"network\": [ \"udp\" ]")
        .expect("the session port is allowed");
    // The shared logins (the one every device of an older server holds, for each carrier) may reach the session and
    // nothing else: everything else is refused.
    let shared_refuse = config
        .find("{ \"inbound\": [ \"hy2-in\", \"reality-in\" ], \"auth_user\": [ \"dnet\" ], \"action\": \"reject\" }")
        .expect("the shared logins are refused everything else");
    assert!(
        allow < shared_refuse,
        "the refusal comes before the allowance"
    );
    // A device's own REALITY login is treated like the session: the origin's address maps to the loopback origin, names
    // are resolved, and anything private (loopback, link-local such as a cloud metadata address, 10/8 and the
    // rest) is refused. These come AFTER the refusal of the shared login, so it never reaches them.
    let origin = config.find("\"override_address\": \"127.0.0.1\"").unwrap();
    let resolve = config.find("\"action\": \"resolve\"").unwrap();
    let private = config
        .find("\"ip_is_private\": true, \"action\": \"reject\"")
        .unwrap();
    assert!(
        shared_refuse < origin && origin < resolve && resolve < private,
        "rules out of order"
    );
    // The door's rule (ADR-0018) leads to one port on this machine's loopback and nowhere else.
    assert!(config.contains(
        "\"ip_cidr\": [ \"192.0.2.1/32\" ], \"port\": [ 80 ], \"action\": \"route\", \"outbound\": \"direct\", \
         \"override_address\": \"127.0.0.1\", \"override_port\": 80 }"
    ));
    for rule in [origin, resolve, private] {
        let line_start = config[..rule].rfind('\n').unwrap();
        let line_end = rule + config[rule..].find('\n').unwrap();
        let line = &config[line_start..line_end];
        assert!(
            line.contains("\"inbound\": [ \"session-in\", \"reality-in\", \"hy2-in\" ]"),
            "a rule for a device's own login must name exactly the session and the two carriers: {line}"
        );
    }
    // No other rule names a carrier: nothing opens a way the three above do not.
    assert_eq!(
        config.matches("\"reality-in\"").count(),
        7, // six rules, and the inbound's own tag
        "{config}"
    );
    // The route's last word stays "direct" for the users that get past the rules above, so the rules above
    // are the whole boundary: the test for each is the real core's own check, below.
    assert!(config.contains("\"final\": \"direct\""));
}

#[test]
fn the_endpoint_runs_in_user_space_and_listens_on_nothing_the_firewall_opens() {
    let text = script(&plan()).unwrap();
    assert!(text.contains("\"system\": false"));
    assert!(text.contains("\"listen_port\": 25182"));
    // The session port is opened by no rule: the machine's firewall still allows exactly three.
    assert!(!text.contains("allow udp 25182"));
    assert_eq!(text.matches("\n  allow ").count(), 3);
}

#[test]
fn the_core_that_faces_the_internet_runs_as_an_account_with_no_privilege() {
    let text = script(&plan()).unwrap();
    let unit = text
        .split("dnet-primary.service <<'UNIT_EOF'\n")
        .nth(1)
        .and_then(|rest| rest.split("\nUNIT_EOF").next())
        .expect("the primary unit");
    for needed in [
        "User=dnet",
        "Group=dnet",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        // The one capability, for port 443 (T231), and nothing else.
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n",
        "AmbientCapabilities=CAP_NET_BIND_SERVICE\n",
        // AF_NETLINK: the session in the core watches routes through it; without it the core does not start (T200).
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
        "RestrictNamespaces=yes",
        "UMask=0077",
    ] {
        assert!(unit.contains(needed), "the unit lacks {needed}");
    }
    // The account exists before anything uses it, and can **read** what the core needs and create nothing:
    // root keeps owning the directory and every file in it (group `dnet`, read only). If the account owned the
    // directory, a flaw in the core could plant a symlink there for the next run of this script, which is
    // root and writes `server.json.new` with `cat >`, to follow.
    let made = text.find("useradd --system").unwrap();
    let used = text.find("chown -R root:dnet \"$STATE/primary\"").unwrap();
    let started = text.find("systemctl enable --now").unwrap();
    assert!(made < used && used < started);
    assert!(text.contains("chmod 750 \"$STATE/primary\""));
    assert!(text.contains("find \"$STATE/primary\" -type f -exec chmod 640 {} +"));
    assert!(
        !text.contains("dnet:dnet \"$STATE"),
        "the account must not own anything under the state directory"
    );
    // The state directory can be walked through (so the account reaches its own), not read or listed.
    assert!(text.contains("chmod 711 \"$STATE\""));
    assert!(text.contains(
        "chmod 700 \"$STATE/awg\"
"
    ));
    assert!(
        !text.contains("chmod 700 \"$STATE/primary\""),
        "a re-run would cut a running core off"
    );
    // The AmneziaWG keys stay out of the account's reach.
    assert!(!text.contains("chown -R dnet:dnet \"$STATE\""));
    assert!(!text.contains("chown -R dnet:dnet \"$STATE/awg\""));
}

#[test]
fn the_session_has_an_origin_of_its_own_that_does_not_wait_for_the_other_tunnel() {
    let text = script(&plan()).unwrap();
    let unit = text
        .split("dnet-origin-session.service <<'UNIT_EOF'\n")
        .nth(1)
        .and_then(|rest| rest.split("\nUNIT_EOF").next())
        .expect("the session origin unit");
    assert!(unit.contains("ExecStart=/usr/bin/python3 /opt/dnet/bin/dnet-origin 127.0.0.1"));
    assert!(unit.contains("User=dnet"));
    assert!(
        !unit.contains("dnet-awg"),
        "it must not depend on the other tunnel"
    );
    assert!(unit.contains("CapabilityBoundingSet=\n"));
    assert_eq!(session_measurement_origin().host(), "10.9.0.254");
}

/// Found by running the composed session: an origin at the server's own session address was answered by the
/// server's network stack ("connection refused" from inside the session) and never reached the exit's rules.
#[test]
fn the_session_origin_is_not_an_address_the_servers_session_stack_owns() {
    assert_ne!(SESSION_ORIGIN, SESSION_SERVER);
    for index in 0..MAX_DEVICES {
        assert_ne!(
            SESSION_ORIGIN,
            session_device_address(index),
            "device {index}"
        );
    }
    // One value in two crates: the client's rules tunnel exactly this address.
    assert_eq!(
        dnet_core::origin::SESSION_ORIGIN_HOST,
        SESSION_ORIGIN.to_string()
    );
    assert_eq!(
        session_measurement_origin().host(),
        SESSION_ORIGIN.to_string()
    );
    // And the exit maps the origin's address, not the server's.
    let text = script(&plan()).unwrap();
    assert!(text.contains("\"ip_cidr\": [ \"10.9.0.254/32\" ], \"port\": [ 8080 ]"));
    assert!(!text.contains("\"ip_cidr\": [ \"10.9.0.1/32\" ]"));
}

#[test]
fn security_updates_are_installed_and_applied_without_anyone_logging_in() {
    let text = script(&plan()).unwrap();
    for needed in [
        "unattended-upgrades",
        "APT::Periodic::Unattended-Upgrade \"1\";",
        "Unattended-Upgrade::Automatic-Reboot \"true\";",
        "dnf-automatic",
        "upgrade_type = security",
        "apply_updates = yes",
    ] {
        assert!(text.contains(needed), "missing {needed}");
    }
    // Best effort: a failure here must not stop a server that otherwise works.
    let block = text.split("# ---- security updates").nth(1).unwrap();
    assert!(block.contains("|| true"));
}

#[test]
fn the_firewall_step_claims_only_what_it_does() {
    let text = script(&plan()).unwrap();
    assert!(!text.contains("exactly the three ports, and the tunnel's exit"));
    assert!(text.contains("sets no default of its own"));
}

#[test]
fn the_origin_refuses_to_listen_anywhere_but_its_two_addresses() {
    let Some(python) = ["python3", "python"].into_iter().find(|p| {
        std::process::Command::new(p)
            .arg("-c")
            .arg("pass")
            .output()
            .is_ok_and(|o| o.status.success())
    }) else {
        eprintln!("SKIPPED: no python on this machine");
        return;
    };
    let text = script(&plan()).unwrap();
    let source = text
        .split("cat > \"$BIN/dnet-origin\" <<'ORIGIN_EOF'\n")
        .nth(1)
        .and_then(|rest| rest.split("\nORIGIN_EOF").next())
        .expect("the script has no origin program");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("origin.py");
    std::fs::write(&path, source).unwrap();
    for wildcard in ["0.0.0.0", "::", "", "192.0.2.1", "127.0.0.2"] {
        let out = std::process::Command::new(python)
            .arg(&path)
            .arg(wildcard)
            .output()
            .unwrap();
        assert!(!out.status.success(), "it started on {wildcard:?}");
    }
    let out = std::process::Command::new(python)
        .arg(&path)
        .output()
        .unwrap();
    assert!(!out.status.success(), "it started with no address");
}

// ---- the report

#[test]
fn the_session_in_the_report_agrees_with_what_was_asked() {
    let report = parse(|_| {}).unwrap();
    assert_eq!(report.session_server_public_key(), device_key(3));
    assert_eq!(
        report.session_device_address(0).unwrap().to_string(),
        "10.9.0.2"
    );
    assert_eq!(
        report.session_device_address(1).unwrap().to_string(),
        "10.9.0.3"
    );
    assert_eq!(report.session_device_address(2), None);
    assert_eq!(report.check_against(&plan()), Ok(()));
}

#[test]
fn a_report_that_lists_other_devices_than_were_asked_for_is_refused() {
    let wrong = |edit: fn(&mut serde_json::Value)| parse(edit).unwrap().check_against(&plan());
    let mismatch = Err(ReportError::Mismatch("the session devices"));
    // An extra device nobody asked for.
    assert_eq!(
        wrong(|j| j["session"]["devices"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"address": "10.9.0.4", "public_key": device_key(9)}))),
        mismatch
    );
    // A missing device.
    assert_eq!(
        wrong(|j| {
            j["session"]["devices"].as_array_mut().unwrap().pop();
        }),
        mismatch
    );
    // The right keys on the wrong addresses, and the right addresses with another key.
    assert_eq!(
        wrong(|j| j["session"]["devices"][0]["address"] = serde_json::json!("10.9.0.7")),
        mismatch
    );
    assert_eq!(
        wrong(|j| j["session"]["devices"][1]["public_key"] = serde_json::json!(device_key(9))),
        mismatch
    );
    // The same devices in another order.
    assert_eq!(
        wrong(|j| j["session"]["devices"].as_array_mut().unwrap().reverse()),
        mismatch
    );
}

#[test]
fn the_session_address_and_port_in_the_report_must_be_the_ones_the_script_sets() {
    // A well-formed report on another port is read, then refused as not what was asked.
    let other_port = parse(|j| j["session"]["port"] = serde_json::json!(25183)).unwrap();
    assert_eq!(
        other_port.check_against(&plan()),
        Err(ReportError::Mismatch("the session address"))
    );
    // An address that is not the server's, and a zero port, cannot be what they claim.
    assert_eq!(
        parse(|j| j["session"]["server_address"] = serde_json::json!("10.9.0.9")),
        Err(ReportError::Invalid("session address or port"))
    );
    assert_eq!(
        parse(|j| j["session"]["port"] = serde_json::json!(0)),
        Err(ReportError::Invalid("session address or port"))
    );
}

#[test]
fn values_in_the_session_part_that_cannot_be_what_they_claim_are_refused() {
    let too_many = |j: &mut serde_json::Value| {
        j["session"]["devices"] = serde_json::Value::Array(
            (0..9u8)
                .map(|i| {
                    serde_json::json!({
                        "address": format!("10.9.0.{}", i + 2),
                        "public_key": device_key(i + 1)
                    })
                })
                .collect(),
        )
    };
    for (label, edit, what) in [
        (
            "server key too short",
            (|j: &mut serde_json::Value| {
                j["session"]["server_public_key"] = serde_json::json!("AAAA")
            }) as fn(&mut serde_json::Value),
            "session public key",
        ),
        (
            "server key not base64",
            |j| j["session"]["server_public_key"] = serde_json::json!("!".repeat(44)),
            "session public key",
        ),
        (
            "no devices",
            |j| j["session"]["devices"] = serde_json::json!([]),
            "session devices",
        ),
        ("too many devices", too_many, "session devices"),
        (
            "device key not base64",
            |j| j["session"]["devices"][0]["public_key"] = serde_json::json!("x"),
            "session device key",
        ),
    ] {
        assert_eq!(parse(edit), Err(ReportError::Invalid(what)), "{label}");
    }
    // An unknown field, or a missing section, is the wrong shape and is refused without quoting.
    let unknown = parse(|j| j["session"]["extra"] = serde_json::json!(1)).unwrap_err();
    assert!(matches!(unknown, ReportError::Malformed(_)));
    let missing = parse(|j| {
        j.as_object_mut().unwrap().remove("session");
    })
    .unwrap_err();
    assert!(matches!(missing, ReportError::Malformed(_)));
}

#[test]
fn the_script_reports_the_session_with_every_device_it_was_given() {
    let text = script(&plan()).unwrap();
    assert!(text.contains("\"session\": {\"server_public_key\": e[\"SESSION_PUBLIC\"]"));
    assert!(text.contains("\"version\": 2,"));
    // The devices in the report are the server's own list, as the program prints it for the report.
    assert!(text.contains("\"devices\": json.loads(e[\"SESSION_DEVICES\"])"));
    assert!(text.contains("SESSION_DEVICES=$(python3 \"$BIN/dnet-devices\" json \"$DEVICES\")"));
    assert!(text.contains("SESSION_DEVICES=\"$SESSION_DEVICES\" PRIMARY_SHA="));
    // Only the public half of the server's session key is reported; the private half never leaves.
    let report = text.split("REPORT_EOF").nth(1).unwrap();
    assert!(!report.contains("SESSION_PRIVATE"));
}

// ---- the configuration, checked by the real core

/// The vendored core, if it has been fetched (and this is Windows, where it runs).
fn vendored_core() -> Option<std::path::PathBuf> {
    let exe = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vendor/primary-core/primary-core.exe");
    (cfg!(windows) && exe.is_file()).then_some(exe)
}

fn core_output(core: &std::path::Path, args: &[&str]) -> String {
    let out = std::process::Command::new(core)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// What the core prints for a generated key pair: `(private, public)`.
fn key_pair(core: &std::path::Path, kind: &str) -> (String, String) {
    let text = core_output(core, &["generate", kind]);
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_owned())
            .unwrap_or_else(|| panic!("no {name} in the core's output"))
    };
    (field("PrivateKey:"), field("PublicKey:"))
}

/// The configuration the script writes, with the values the script would hold put in. `state` holds a real
/// certificate and key.
fn written_configuration(
    text: &str,
    state: &std::path::Path,
    core: &std::path::Path,
) -> serde_json::Value {
    let filled = written_configuration_text(text, state, core);
    serde_json::from_str(&filled).unwrap_or_else(|e| panic!("not JSON ({e}): {filled}"))
}

/// The same, as the text the server would have on disk.
fn written_configuration_text(
    text: &str,
    state: &std::path::Path,
    core: &std::path::Path,
) -> String {
    let template = text
        .split("<<CONFIG_EOF\n")
        .nth(1)
        .and_then(|rest| rest.split("\nCONFIG_EOF").next())
        .expect("a configuration block");
    let (reality_private, _) = key_pair(core, "reality-keypair");
    let (session_private, _) = key_pair(core, "wg-keypair");
    let filled = template
        .replace("$STATE", &state.to_string_lossy().replace('\\', "/"))
        .replace("$HY2_OBFS", "obfs-secret-0123456789abcdef")
        .replace("$HY2_AUTH", "auth-secret-0123456789abcdef")
        .replace("$REALITY_UUID", "bf000d23-0752-40b4-affe-68f7707a9661")
        .replace("$REALITY_PRIVATE", &reality_private)
        .replace("$REALITY_SHORT", "0123456789abcdef")
        .replace("$SESSION_PRIVATE", &session_private)
        // What the server's own device program makes of the setup keys, so the core checks the true result.
        .replace(
            "$HY2_USERS",
            &hy2_users_as_the_server_has_them(&[device_key(1), device_key(2)]),
        )
        .replace(
            "$REALITY_USERS",
            &reality_users_as_the_server_has_them(&[device_key(1), device_key(2)]),
        )
        .replace(
            "$SESSION_PEERS",
            &session_peers_as_the_server_has_them(&[device_key(1), device_key(2)]),
        );
    assert!(!filled.contains('$'), "a variable was left in: {filled}");
    filled
}

fn state_with_certificate(core: &std::path::Path) -> tempfile::TempDir {
    let state = tempfile::tempdir().unwrap();
    // The configuration reads `$STATE/primary/server.crt`, as the script lays it out.
    std::fs::create_dir(state.path().join("primary")).unwrap();
    let pem = core_output(core, &["generate", "tls-keypair", "edge.example.net"]);
    let mut blocks = Vec::new();
    let mut current = String::new();
    for line in pem.lines() {
        current.push_str(line);
        current.push('\n');
        if line.starts_with("-----END ") {
            blocks.push(std::mem::take(&mut current));
        }
    }
    for block in blocks {
        let name = if block.contains("PRIVATE") {
            "server.key"
        } else {
            "server.crt"
        };
        std::fs::write(state.path().join("primary").join(name), block).unwrap();
    }
    assert!(
        state.path().join("primary/server.key").is_file()
            && state.path().join("primary/server.crt").is_file()
    );
    state
}

#[test]
fn the_real_core_accepts_the_configuration_the_script_writes() {
    let Some(core) = vendored_core() else {
        eprintln!("SKIPPED: vendor/primary-core not fetched (cargo run -p xtask -- fetch-vendor)");
        return;
    };
    let state = state_with_certificate(&core);
    let config = written_configuration(&script(&plan()).unwrap(), state.path(), &core);
    // The shape the design depends on, in the parsed document and not in the text.
    assert_eq!(config["endpoints"][0]["tag"], "session-in");
    assert_eq!(config["endpoints"][0]["peers"].as_array().unwrap().len(), 2);
    assert_eq!(config["endpoints"][0]["system"], false);
    let path = state.path().join("server.json");
    std::fs::write(&path, config.to_string()).unwrap();
    let out = std::process::Command::new(&core)
        .args(["check", "-c"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "the pinned core rejected the server configuration:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The proof that matters for friends: a device added to the configuration the real script writes is accepted by the
/// real core, every other part of the configuration is untouched, and the devices already there keep their entries.
#[test]
fn a_device_added_to_the_real_configuration_is_accepted_by_the_real_core_and_nothing_else_changes()
{
    let Some(core) = vendored_core() else {
        eprintln!("SKIPPED: vendor/primary-core not fetched (cargo run -p xtask -- fetch-vendor)");
        return;
    };
    let python = ["python3", "python"]
        .into_iter()
        .find(|p| {
            std::process::Command::new(p)
                .arg("-c")
                .arg("pass")
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .expect("python is needed to run the server's device program");
    let state = state_with_certificate(&core);
    let before = written_configuration_text(&script(&plan()).unwrap(), state.path(), &core);
    let config = state.path().join("server.json");
    std::fs::write(&config, &before).unwrap();
    let program = state.path().join("dnet-devices.py");
    std::fs::write(&program, crate::devices::program()).unwrap();
    let registry = state.path().join("devices.json");
    let run = |args: &[&str]| {
        let out = std::process::Command::new(python)
            .arg(&program)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let reg = registry.to_string_lossy().into_owned();
    let cfg = config.to_string_lossy().into_owned();
    run(&["sync", &reg, &cfg, &device_key(1), &device_key(2)]);

    let friend = device_key(9);
    let added = run(&["add", &reg, &cfg, &friend, "Ravi"]);
    assert!(added.contains("10.9.0.4"), "{added}");

    // The real core accepts what was staged, and the control: it rejects a broken one.
    let staged = state.path().join("server.json.new");
    let check = |path: &std::path::Path| {
        std::process::Command::new(&core)
            .args(["check", "-c"])
            .arg(path)
            .output()
            .unwrap()
    };
    let out = check(&staged);
    assert!(
        out.status.success(),
        "the core rejected the configuration with a device added:
{}
{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let broken = state.path().join("broken.json");
    std::fs::write(
        &broken,
        std::fs::read_to_string(&staged)
            .unwrap()
            .replace("session-in", ""),
    )
    .ok();
    std::fs::write(&broken, "{ not json").unwrap();
    assert!(
        !check(&broken).status.success(),
        "the control passed: the check proves nothing"
    );

    // Only the peers changed: the two devices that were there are as they were, and the friend is new.
    let old: serde_json::Value = serde_json::from_str(&before).unwrap();
    let mut new: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&staged).unwrap()).unwrap();
    let peers = new["endpoints"][0]["peers"].as_array().unwrap().clone();
    assert_eq!(peers.len(), 3);
    assert_eq!(
        peers[..2],
        old["endpoints"][0]["peers"].as_array().unwrap()[..]
    );
    assert_eq!(peers[2]["public_key"], friend.as_str());
    assert_eq!(peers[2]["allowed_ips"][0], "10.9.0.4/32");
    new["endpoints"][0]["peers"] = old["endpoints"][0]["peers"].clone();
    // The REALITY carrier's users changed in the one way they should: the shared login and the two devices that were
    // there are kept, and the friend has a login of their own, the one the add reported (T213). The logins are made
    // at random, so they are compared by name and by what the add said, and then set aside.
    let reality = |v: &serde_json::Value| -> usize {
        v["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .position(|i| i["tag"] == "reality-in")
            .unwrap()
    };
    let (ri_old, ri_new) = (reality(&old), reality(&new));
    let users = new["inbounds"][ri_new]["users"].as_array().unwrap().clone();
    let names: Vec<&str> = users.iter().map(|u| u["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["dnet", "device-2", "device-3", "device-4"]);
    assert_eq!(
        users[0]["uuid"], "bf000d23-0752-40b4-affe-68f7707a9661",
        "the shared login is unchanged"
    );
    let reported: serde_json::Value = serde_json::from_str(&added).unwrap();
    assert_eq!(
        users[3]["uuid"], reported["carrier_id"],
        "the friend's login is the one that was reported"
    );
    // The friend has a Hysteria 2 password of their own too (T216), and the shared one and the others are kept.
    let hy2_index = |v: &serde_json::Value| -> usize {
        v["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .position(|i| i["tag"] == "hy2-in")
            .unwrap()
    };
    let (hi_old, hi_new) = (hy2_index(&old), hy2_index(&new));
    let hy2_users = new["inbounds"][hi_new]["users"].as_array().unwrap().clone();
    let hy2_names: Vec<&str> = hy2_users
        .iter()
        .map(|u| u["name"].as_str().unwrap())
        .collect();
    assert_eq!(hy2_names, ["dnet", "device-2", "device-3", "device-4"]);
    assert_eq!(
        hy2_users[0]["password"], "auth-secret-0123456789abcdef",
        "the shared password is unchanged"
    );
    assert_eq!(
        hy2_users[3]["password"], reported["hy2_login"],
        "the friend's password is the one that was reported"
    );
    new["inbounds"][ri_new]["users"] = serde_json::Value::Null;
    new["inbounds"][hi_new]["users"] = serde_json::Value::Null;
    let mut old = old;
    old["inbounds"][ri_old]["users"] = serde_json::Value::Null;
    old["inbounds"][hi_old]["users"] = serde_json::Value::Null;
    assert_eq!(
        new, old,
        "something other than the peers and the carrier's users changed"
    );
}

#[test]
fn a_misspelled_rule_in_the_configuration_would_be_caught_by_the_core() {
    // The control for the test above: the same check must fail on a broken document, or it proves nothing.
    let Some(core) = vendored_core() else {
        eprintln!("SKIPPED: vendor/primary-core not fetched (cargo run -p xtask -- fetch-vendor)");
        return;
    };
    let state = state_with_certificate(&core);
    let mut config = written_configuration(&script(&plan()).unwrap(), state.path(), &core);
    config["route"]["rules"][4]["action"] = serde_json::json!("rejekt");
    let path = state.path().join("broken.json");
    std::fs::write(&path, config.to_string()).unwrap();
    let out = std::process::Command::new(&core)
        .args(["check", "-c"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the core accepted a rule action that does not exist"
    );
    // And it is the rule it objected to, not something else in the setup (a control that fails for the
    // wrong reason proves nothing).
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(said.contains("rejekt"), "the core's complaint was: {said}");
}

// ------------------------------------------------------------------ a replaced program (T247)

/// The part of the script that restarts what is still running an old program.
fn stale_block(text: &str) -> &str {
    let start = text
        .find("# ---- a replaced program")
        .expect("the script looks at what is running");
    let end = text[start..]
        .find("# No report is printed")
        .expect("and then waits for the services");
    &text[start..start + end]
}

#[test]
fn a_replaced_program_is_looked_for_after_the_services_are_started_and_before_they_are_waited_for()
{
    let text = script(&plan()).unwrap();
    let start = text
        .find("systemctl enable --now dnet-net.service")
        .unwrap();
    let firewall = text.find("systemctl restart dnet-net.service").unwrap();
    let looked = text.find("# ---- a replaced program").unwrap();
    assert!(start < firewall && firewall < looked);
    let block = stale_block(&text);
    let p = plan();
    assert!(block.contains(&format!(
        "if stale dnet-primary '{}'; then systemctl restart dnet-primary.service; fi",
        p.cores.primary_core.sha256
    )));
    // Restarting the tunnel program restarts what requires it (the tunnel's measurement origin).
    assert!(block.contains(&format!(
        "if stale dnet-awg '{}'; then systemctl restart dnet-awg.service; fi",
        p.cores.amneziawg.sha256
    )));
}

/// Replacing the file does not replace the process: `systemctl enable --now` leaves a running unit alone, so a server
/// set up again after a security fix kept executing the old program. What runs is read, so a setup that stopped
/// half-way is repaired by the next one.
#[test]
fn only_a_service_still_running_another_program_is_restarted() {
    let Some(shell) = ["sh", "bash"].into_iter().find(|s| {
        std::process::Command::new(s)
            .arg("-c")
            .arg("exit 0")
            .output()
            .is_ok_and(|o| o.status.success())
    }) else {
        eprintln!("SKIPPED: no shell on this machine to run the restart check");
        return;
    };
    let text = script(&plan()).unwrap();
    let p = plan();
    let (primary, awg) = (p.cores.primary_core.sha256, p.cores.amneziawg.sha256);
    let old = "0".repeat(64);
    let cases = [
        (
            "both current",
            "11",
            primary.as_str(),
            "22",
            awg.as_str(),
            "",
        ),
        (
            "an old primary program",
            "11",
            old.as_str(),
            "22",
            awg.as_str(),
            "restart dnet-primary.service\n",
        ),
        (
            "an old tunnel program",
            "11",
            primary.as_str(),
            "22",
            old.as_str(),
            "restart dnet-awg.service\n",
        ),
        ("neither running", "0", old.as_str(), "0", old.as_str(), ""),
    ];
    for (name, primary_pid, primary_runs, awg_pid, awg_runs, expected) in cases {
        // Stand-ins for the two commands the block asks: which process a unit is, and what that process runs.
        let fakes = format!(
            "set -eu\n\
             systemctl() {{\n\
               if [ \"$1\" = restart ]; then echo \"restart $2\"; return 0; fi\n\
               case \"$*\" in *dnet-primary.service) echo {primary_pid} ;; *) echo {awg_pid} ;; esac\n\
             }}\n\
             sha256sum() {{\n\
               case \"$1\" in /proc/11/exe) echo \"{primary_runs}  $1\" ;; /proc/22/exe) echo \"{awg_runs}  $1\" ;; *) return 1 ;; esac\n\
             }}\n"
        );
        let output = run_on_stdin(shell, &["-s"], &format!("{fakes}{}", stale_block(&text)));
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout), expected, "{name}");
    }
}

/// T255: a server whose tunnel service gave up after a few quick crashes stayed down until someone logged in.
#[test]
fn t255_the_servers_tunnel_services_are_always_started_again() {
    let text = script(&plan()).unwrap();
    for unit in ["dnet-primary.service", "dnet-awg.service"] {
        let start = text
            .find(&format!("cat > /etc/systemd/system/{unit}"))
            .unwrap_or_else(|| panic!("{unit} is written"));
        let body = &text[start..start + text[start..].find("\nUNIT_EOF\n").unwrap()];
        for line in ["StartLimitIntervalSec=0", "Restart=always", "RestartSec=2"] {
            assert!(body.lines().any(|l| l == line), "{unit} has {line}");
        }
    }
}

/// T255: a connection through the tunnel must not agree on segments bigger than the tunnel carries.
#[test]
fn t255_tcp_through_the_tunnel_is_fitted_to_its_packet_size() {
    let text = script(&plan()).unwrap();
    for direction in ["-i awg0", "-o awg0"] {
        assert!(
            text.lines().any(|l| l.contains(direction)
                && l.contains("--clamp-mss-to-pmtu")
                && l.contains("FORWARD")),
            "segments are clamped {direction}"
        );
    }
}
