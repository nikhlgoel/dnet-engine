// SPDX-License-Identifier: GPL-3.0-or-later
//! T093 — setting up the server (PR-12, PR-13, PR-14, PR-15, PR-16).
//!
//! A new machine is turned into an endpoint by one script, run once on it (`Provider::bootstrap`) and safe
//! to run again. This module makes that script and reads what it reports. Its shape follows the harness
//! endpoint (`testing/harness/endpoint/*.sh`), which is the server side the client has been proven against.
//!
//! # What the script does
//!
//! - Installs the **two server-side cores, pinned**: each is downloaded from a pinned address and its
//!   SHA-256 checked against a pinned value before it is made executable, and a mismatch stops everything
//!   (PR-12). The pins come from the caller (the release the client was built from), never from this crate.
//! - **Makes the server's private keys on the server** (PR-13): the AmneziaWG key pair, the Hysteria 2
//!   certificate and its key, the REALITY key pair, and the shared secrets. The client's own private key is
//!   made on the client; the script receives only its **public** key. The script contains no secret at all.
//! - Writes the configuration, checks it with the core's own `check` before anything is started, installs
//!   two services, and opens exactly the three ports.
//! - Records the cores' licence terms and source (PR-15), in `/opt/dnet/ATTRIBUTION`.
//! - Prints **one line**: [`REPORT_PREFIX`] and a JSON object. That is the whole reply.
//!
//! # Rules the script keeps
//!
//! - **The Hysteria 2 certificate is ECDSA, never Ed25519** (owner decision 2026-09-12, T093): the client
//!   keeps Chrome QUIC mimicry on, Chrome does not advertise Ed25519 signatures, and the handshake would
//!   fail. The script makes ECDSA P-256 and refuses to finish if the certificate it finds is anything else;
//!   [`BootstrapReport::parse`] refuses a report that says it is.
//! - **Nothing is regenerated, nothing is overwritten.** Every key, certificate and secret is made only if
//!   its file is absent. Running the script again against a set-up machine changes nothing and prints the
//!   same report (PR-14).
//! - **Every value that enters the script is validated first**, against a narrow alphabet, so no field can
//!   carry shell syntax into a script that runs as root (see [`BootstrapError::Unsafe`]).
//!
//! # What this module cannot show
//!
//! The script is text and is checked here for what it contains and that it parses (`sh -n`). That it
//! *works* on a real machine is checked in the lab (T098), against a real instance.

use std::net::Ipv4Addr;

use dnet_config::amneziawg::{ObfuscationParams, PrivateKey};
use dnet_config::credentials::{
    parse_spki_sha256_hex, AmneziaWgCredentials, EndpointCredentials, Hysteria2Bundle,
    RealityBundle, SessionBundle,
};
use dnet_config::hysteria2::{Hysteria2Credentials, Hysteria2EndpointParams, Hysteria2Obfs};
use dnet_config::reality::{
    RealityCredentials, RealityEndpointParams, RealityPublicKey, TargetDomain, VlessFlow,
};
use dnet_config::secret::Secret;
use dnet_config::tls::ServerTrust;
use dnet_core::origin::Origin;
use serde::Deserialize;

use crate::client_keys::{ClientKeys, SessionKeys};
use crate::provider::{PortRule, Protocol};

/// The line the script prints. Everything else it prints is progress text.
pub const REPORT_PREFIX: &str = "DNET-BOOTSTRAP-REPORT ";
/// The report format this crate reads. 2 added the session (ADR-0008); a server set up by an older script
/// reports 1 and is refused with the version, so the person sets it up again.
pub const REPORT_VERSION: u32 = 2;
/// Largest report accepted, in bytes. A report is a few hundred.
pub const MAX_REPORT_BYTES: usize = 16 * 1024;

/// Inside the AmneziaWG tunnel (the same addresses the harness uses).
pub const TUNNEL_SERVER: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
pub const TUNNEL_CLIENT: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 2);
pub const TUNNEL_PREFIX: u8 = 24;

/// Inside the session (ADR-0008): the addresses and the port, defined once in `dnet-config`, where the client's
/// configuration and the stored credentials need them too.
pub use dnet_config::session::{
    session_device_address, MAX_DEVICES, SESSION_ORIGIN, SESSION_PORT, SESSION_PREFIX,
    SESSION_SERVER,
};

/// The port of the measurement origin on the server's tunnel address.
pub const ORIGIN_PORT: u16 = 8080;

/// Where the server will not carry traffic for the people who use it, IPv4: this machine, the private network a provider
/// puts it on, the link-local range where a cloud keeps its instance metadata, and the ranges that are never a public
/// website. A device that is lost, or whose key leaks, then cannot use the server to reach the inside of its cloud.
/// Everything the client calls "local" (`LOCAL_BYPASS_CIDRS`) is inside it, and a test pins that.
pub const EXIT_DENIED_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    // Azure's control plane, which answers on a public address.
    "168.63.129.16/32",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// The same for IPv6: the NAT64 prefix (it maps IPv4 addresses, private ones included), unique-local (where a cloud's
/// IPv6 metadata lives), link-local and multicast.
pub const EXIT_DENIED_V6: &[&str] = &["64:ff9b::/96", "fc00::/7", "fe80::/10", "ff00::/8"];
/// The most the origin gives out in one answer. A race asks for a few hundred kilobytes; nothing needs more.
pub const ORIGIN_MAX_BYTES: usize = 1_048_576;

/// Where the client measures a connection: the server's own tunnel address, which is private and so
/// reachable only through the tunnel. A fetch from it that completes proves the tunnel carries traffic;
/// a public address would be reached outside the tunnel and prove nothing.
pub fn measurement_origin() -> Origin {
    Origin::parse(&format!("http://{TUNNEL_SERVER}:{ORIGIN_PORT}")).expect("a fixed, valid origin")
}

/// The same, for the session: an address inside it that the server's exit maps to its own loopback origin,
/// so it is reachable only by a device with a key.
pub fn session_measurement_origin() -> Origin {
    Origin::parse(&format!("http://{SESSION_ORIGIN}:{ORIGIN_PORT}")).expect("a fixed, valid origin")
}

/// One server-side core, pinned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorePin {
    /// A short name, lower case with hyphens.
    pub name: String,
    pub version: String,
    /// An `https` address to download the executable from.
    pub url: String,
    /// 64 lowercase hex digits.
    pub sha256: String,
    /// The licence terms, as a short identifier.
    pub licence: String,
    /// Where the source can be obtained (the licence's obligation, PR-15).
    pub source: String,
}

/// The processor a server has. The cores are built for one; running the wrong one fails unreadably, so the
/// script asks first and says so in words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerArch {
    /// Intel and AMD (`uname -m` says `x86_64`).
    Amd64,
    /// Arm (`uname -m` says `aarch64`).
    Arm64,
}

impl ServerArch {
    /// The name release files use.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }

    fn machine(self) -> &'static str {
        match self {
            Self::Amd64 => "x86_64",
            Self::Arm64 => "aarch64",
        }
    }
}

/// The two cores a server runs, matching the client's bundled versions (PR-12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerCores {
    pub arch: ServerArch,
    /// Serves Hysteria 2 and VLESS+REALITY.
    pub primary_core: CorePin,
    pub amneziawg: CorePin,
}

/// The three ports the endpoint serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    pub amneziawg_udp: u16,
    pub hysteria2_udp: u16,
    pub reality_tcp: u16,
    /// Let the people who use this server be reached by a friend's program (a remote desktop, a game, a call) as a home router
    /// that is not strict about it would: the server accepts UDP from anywhere on the ports its exit uses, so a friend on a mobile
    /// network whose carrier is strict (it only lets a program be reached by an address it has spoken to) can still reach a
    /// person who is on this server. Costs: any stranger can send a packet to a port of someone's live connection, as with any
    /// such router; only a connection that is open answers. On by default; off for a server that should be as closed as a
    /// strict router. The cloud's own firewall must allow the range too: [`UDP_EXIT_RANGE`].
    pub open_exit: bool,
}

/// The ports the server's exit uses for a person's UDP (the kernel's own range for programs' sockets). Opened in the cloud's firewall
/// and, with the exit open, in the machine's.
pub const UDP_EXIT_RANGE: (u16, u16) = (32768, 60999);

impl Default for Ports {
    /// The ports a server is made with: the two carriers on 443, the one number a restrictive network (a college, an office) lets
    /// out: TCP 443 for the method that looks like an ordinary secure site, UDP 443 for the one that looks like QUIC. 8443 and 44443
    /// were the harness's, and a network that lets only 80 and 443 out blocks both: found in review, 2026-12-17 (T231).
    fn default() -> Self {
        Self {
            amneziawg_udp: 51820,
            hysteria2_udp: 443,
            reality_tcp: 443,
            open_exit: true,
        }
    }
}

impl Ports {
    /// The firewall rules the provider opens for these ports.
    pub fn rules(&self) -> Vec<PortRule> {
        let single = |protocol, port| PortRule {
            protocol,
            port,
            last_port: None,
        };
        let mut rules = vec![
            single(Protocol::Udp, self.amneziawg_udp),
            single(Protocol::Udp, self.hysteria2_udp),
            single(Protocol::Tcp, self.reality_tcp),
            // Join codes (ADR-0018).
            single(Protocol::Tcp, crate::door::PORT),
        ];
        if self.open_exit {
            rules.push(PortRule {
                protocol: Protocol::Udp,
                port: UDP_EXIT_RANGE.0,
                last_port: Some(UDP_EXIT_RANGE.1),
            });
        }
        rules
    }
}

/// Everything the script is built from. Nothing here is secret: the client's AmneziaWG key appears only as
/// its public half.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapPlan {
    pub cores: ServerCores,
    pub ports: Ports,
    /// 64 lowercase hex digits: the client's AmneziaWG public key.
    pub awg_client_public_hex: String,
    pub obfuscation: ObfuscationParams,
    /// The name the Hysteria 2 certificate is issued for, and the client sends as SNI.
    pub hysteria2_server_name: String,
    /// The site REALITY impersonates; handshakes that are not the client's are forwarded to it.
    pub reality_target: TargetDomain,
    /// The devices that may use the session (ADR-0008).
    pub session: SessionPlan,
}

/// Who may use the server's session. A device is its public key: the server holds no device secret, and a
/// device is removed by leaving its key out the next time the script runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPlan {
    /// One per device, 32 bytes in standard base64, in the order the devices get their addresses.
    pub device_public_keys: Vec<String>,
}

impl SessionPlan {
    /// The address device number `index` has, and its key, in the form the script and the report use.
    pub fn devices(&self) -> impl Iterator<Item = (Ipv4Addr, &str)> {
        self.device_public_keys
            .iter()
            .enumerate()
            .map(|(i, key)| (session_device_address(i), key.as_str()))
    }

    fn validate(&self) -> Result<(), BootstrapError> {
        let keys = &self.device_public_keys;
        if keys.is_empty() || keys.len() > MAX_DEVICES {
            return Err(BootstrapError::Invalid("the number of devices"));
        }
        for (i, key) in keys.iter().enumerate() {
            if !is_base64_key(key) {
                return Err(BootstrapError::Invalid("a device key"));
            }
            if keys[..i].contains(key) {
                return Err(BootstrapError::Invalid("a device key (it appears twice)"));
            }
        }
        Ok(())
    }
}

/// 32 bytes in standard base64, 44 characters: the form the core's key generator prints and its
/// configuration takes. Checking the alphabet is also what keeps the value safe in the script.
fn is_base64_key(text: &str) -> bool {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    text.len() == 44 && STANDARD.decode(text).is_ok_and(|bytes| bytes.len() == 32)
}

/// Why a script could not be made, or a report could not be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BootstrapError {
    /// A value contains characters that are not allowed in the script. The value is not repeated.
    #[error("{0} contains characters that are not allowed in the bootstrap script")]
    Unsafe(&'static str),
    #[error("{0} is not valid")]
    Invalid(&'static str),
}

/// `[A-Za-z0-9._:/~+-]`: enough for an https address, a version and a licence identifier, and nothing a
/// shell treats as syntax.
fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '~' | '+' | '-')
}

fn safe(
    field: &'static str,
    value: &str,
    allowed: impl Fn(char) -> bool,
) -> Result<(), BootstrapError> {
    if value.is_empty() || value.len() > 300 || !value.chars().all(allowed) {
        return Err(BootstrapError::Unsafe(field));
    }
    Ok(())
}

fn hex64(field: &'static str, value: &str) -> Result<(), BootstrapError> {
    if value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(BootstrapError::Invalid(field))
    }
}

fn dns_name(field: &'static str, value: &str) -> Result<(), BootstrapError> {
    safe(field, value, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '-')
    })?;
    match dnet_core::rule_eval::normalize_domain(value) {
        Some(normal) if normal == value => Ok(()),
        _ => Err(BootstrapError::Invalid(field)),
    }
}

impl CorePin {
    /// Whether every value would be accepted into the script.
    pub fn validate(&self, which: &'static str) -> Result<(), BootstrapError> {
        self.check(which)
    }

    fn check(&self, which: &'static str) -> Result<(), BootstrapError> {
        let name = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        safe(which, &self.name, name)?;
        safe(which, &self.version, plain)?;
        safe(which, &self.licence, plain)?;
        safe(which, &self.source, plain)?;
        safe(which, &self.url, plain)?;
        if !self.url.starts_with("https://") {
            return Err(BootstrapError::Invalid(which));
        }
        hex64(which, &self.sha256)
    }
}

impl BootstrapPlan {
    /// Check every value that will enter the script.
    pub fn validate(&self) -> Result<(), BootstrapError> {
        self.cores.primary_core.check("the primary core pin")?;
        self.cores.amneziawg.check("the AmneziaWG core pin")?;
        hex64("the client public key", &self.awg_client_public_hex)?;
        self.obfuscation
            .validate()
            .map_err(|_| BootstrapError::Invalid("the obfuscation parameters"))?;
        dns_name("the Hysteria 2 server name", &self.hysteria2_server_name)?;
        self.session.validate()?;
        let ports = [
            self.ports.amneziawg_udp,
            self.ports.hysteria2_udp,
            self.ports.reality_tcp,
        ];
        if ports.contains(&0) || self.ports.amneziawg_udp == self.ports.hysteria2_udp {
            return Err(BootstrapError::Invalid("the ports"));
        }
        // The session's own UDP port is closed to everything but this machine (the firewall script drops it from
        // outside), so a public UDP door on the same number would be a door that never opens.
        if self.ports.amneziawg_udp == SESSION_PORT || self.ports.hysteria2_udp == SESSION_PORT {
            return Err(BootstrapError::Invalid("the ports"));
        }
        // The REALITY door listens on every address, this machine's loopback included, where the session's origin is.
        if self.ports.reality_tcp == ORIGIN_PORT {
            return Err(BootstrapError::Invalid("the ports"));
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ the script

/// The script. `@@NAME@@` marks a value filled in from a validated [`BootstrapPlan`].
const TEMPLATE: &str = r##"#!/bin/sh
# DNet Engine endpoint bootstrap. Generated by the client; it contains no secret.
# Safe to run again: it repairs and reports, and never regenerates or overwrites a key.
# Keys are made on this machine, and only public material is reported.
set -eu
umask 077

BASE=/opt/dnet
BIN="$BASE/bin"
STATE=/var/lib/dnet
mkdir -p "$BIN" "$STATE/awg" "$STATE/primary"
# One of these scripts at a time: the scripts that add or remove a device take the same lock, so a setup run and a
# device change never write the configuration together.
if command -v flock >/dev/null 2>&1; then
  exec 9>"$STATE/primary/.script.lock"
  flock 9
fi
# $STATE can be walked through (not listed or read) so the unprivileged core can reach its own directory.
chmod 711 "$STATE"
# The programs are public and no secret lives under $BASE: the accounts the services run as must be able to walk to
# and run them, and umask 077 made these directories root-only.
chmod 755 "$BASE" "$BIN"
# The units as they were, to tell below whether this run changed any (a new sandbox setting or account would otherwise
# wait for the next reboot).
UNITS_BEFORE=$(cat /etc/systemd/system/dnet-*.service /etc/systemd/system/dnet-*.timer 2>/dev/null | cksum)
chmod 700 "$STATE/awg"
# $STATE/primary is made 700 by mkdir (umask 077) the first time; the end of this script gives it its final
# owner and mode, and later runs leave it alone, so a running core never loses its directory in the middle.

# ---- this must be the kind of machine the downloads are built for; say so before changing anything
MACHINE=$(uname -m)
if [ "$MACHINE" = "arm64" ]; then MACHINE=aarch64; fi
if [ "$MACHINE" != "@@MACHINE@@" ]; then
  echo "This server has a $MACHINE processor, but this script is for @@MACHINE@@ (@@ARCH@@). Go back to DNet Engine and choose the other kind of server." >&2
  exit 3
fi

need() { command -v "$1" >/dev/null 2>&1; }
ensure() {
  # ensure <command> <apt package> <dnf package>
  need "$1" && return 0
  if need apt-get; then DEBIAN_FRONTEND=noninteractive apt-get install -y "$2" >/dev/null
  elif need dnf; then dnf install -y "$3" >/dev/null
  fi
  need "$1" || { echo "missing tool: $1" >&2; exit 2; }
}
ensure curl curl curl
ensure openssl openssl openssl
ensure python3 python3 python3
ensure ip iproute2 iproute
# Without it the firewall script would add nothing at all, and a lost device would reach everything it can reach.
ensure iptables iptables iptables
ensure sha256sum coreutils coreutils

# ---- the core that faces the internet runs as a user of its own, with no shell and no home: a flaw in it
# is then a flaw in an account that can read its own keys and nothing else on this machine
id dnet >/dev/null 2>&1 \
  || useradd --system --no-create-home --shell /usr/sbin/nologin dnet >/dev/null 2>&1 \
  || useradd -r -M -s /sbin/nologin dnet >/dev/null 2>&1 || true
id dnet >/dev/null 2>&1 || { echo "could not create the account the core runs as" >&2; exit 2; }

# ---- the two cores, pinned: downloaded, checked, and only then made executable
fetch() {
  # fetch <name> <url> <sha256> <destination>
  if [ -f "$4" ] && [ "$(sha256sum "$4" | cut -d' ' -f1)" = "$3" ]; then return 0; fi
  tmp="$4.part"
  curl -fsSL --proto '=https' --tlsv1.2 --max-time 300 -o "$tmp" "$2"
  if [ "$(sha256sum "$tmp" | cut -d' ' -f1)" != "$3" ]; then
    rm -f "$tmp"
    echo "checksum mismatch for $1: refusing to install it" >&2
    exit 4
  fi
  chmod 0755 "$tmp"
  mv "$tmp" "$4"
}
fetch primary-core '@@PRIMARY_URL@@' '@@PRIMARY_SHA@@' "$BIN/primary-core"
fetch amneziawg-go '@@AWG_URL@@' '@@AWG_SHA@@' "$BIN/amneziawg-go"

cat > "$BASE/ATTRIBUTION" <<'ATTRIBUTION_EOF'
This machine runs third-party software installed by DNet Engine.
@@PRIMARY_NAME@@ @@PRIMARY_VERSION@@ - licence @@PRIMARY_LICENCE@@ - source @@PRIMARY_SOURCE@@
@@AWG_NAME@@ @@AWG_VERSION@@ - licence @@AWG_LICENCE@@ - source @@AWG_SOURCE@@
ATTRIBUTION_EOF
chmod 644 "$BASE/ATTRIBUTION"

hexkey() { od -An -tx1 | tr -d ' \r\n'; }
clean() { tr -d '\r\n'; }

# ---- AmneziaWG: the server's own key pair (the client's private key stays on the client)
if [ ! -s "$STATE/awg/server.pem" ]; then
  openssl genpkey -algorithm X25519 -out "$STATE/awg/server.pem" 2>/dev/null
  chmod 600 "$STATE/awg/server.pem"
fi
AWG_PUB=$(openssl pkey -in "$STATE/awg/server.pem" -pubout -outform DER | tail -c 32 | hexkey)
[ "${#AWG_PUB}" -eq 64 ] || { echo "could not derive the AmneziaWG public key" >&2; exit 1; }

# ---- Hysteria 2: an ECDSA certificate (never Ed25519), and two different secrets
for secret in auth obfs; do
  if [ ! -s "$STATE/primary/$secret.secret" ]; then
    openssl rand -hex 16 > "$STATE/primary/$secret.secret"
    chmod 600 "$STATE/primary/$secret.secret"
  fi
done
HY2_AUTH=$(clean < "$STATE/primary/auth.secret")
HY2_OBFS=$(clean < "$STATE/primary/obfs.secret")
[ "$HY2_AUTH" != "$HY2_OBFS" ] || { echo "the two Hysteria 2 secrets must differ" >&2; exit 1; }

if [ ! -s "$STATE/primary/server.crt" ] || [ ! -s "$STATE/primary/server.key" ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$STATE/primary/server.key"
  chmod 600 "$STATE/primary/server.key"
  openssl req -new -x509 -key "$STATE/primary/server.key" -out "$STATE/primary/server.crt" -days 3650 \
    -subj "/CN=@@HY2_SNI@@" -addext "subjectAltName=DNS:@@HY2_SNI@@"
fi
CERT_TEXT=$(openssl x509 -in "$STATE/primary/server.crt" -noout -text)
case "$CERT_TEXT" in
  *id-ecPublicKey*) CERT_ALG=ecdsa-p256 ;;
  *rsaEncryption*) CERT_ALG=rsa ;;
  *) echo "the Hysteria 2 certificate must be ECDSA or RSA, never Ed25519" >&2; exit 3 ;;
esac
HY2_SPKI=$(openssl x509 -in "$STATE/primary/server.crt" -pubkey -noout \
  | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | hexkey)
[ "${#HY2_SPKI}" -eq 64 ] || { echo "could not derive the certificate pin" >&2; exit 1; }

# ---- VLESS+REALITY: a key pair, a user id and a short id, made by the core itself
if [ ! -s "$STATE/primary/reality.private" ] || [ ! -s "$STATE/primary/reality.public" ]; then
  PAIR=$("$BIN/primary-core" generate reality-keypair)
  echo "$PAIR" | sed -n 's/^PrivateKey: *//p' | clean > "$STATE/primary/reality.private"
  echo "$PAIR" | sed -n 's/^PublicKey: *//p' | clean > "$STATE/primary/reality.public"
  chmod 600 "$STATE/primary/reality.private" "$STATE/primary/reality.public"
fi
[ -s "$STATE/primary/uuid" ] || { "$BIN/primary-core" generate uuid | clean > "$STATE/primary/uuid"; chmod 600 "$STATE/primary/uuid"; }
[ -s "$STATE/primary/short_id" ] || { "$BIN/primary-core" generate rand --hex 8 | clean > "$STATE/primary/short_id"; chmod 600 "$STATE/primary/short_id"; }
REALITY_PRIVATE=$(clean < "$STATE/primary/reality.private")
REALITY_PUBLIC=$(clean < "$STATE/primary/reality.public")
REALITY_UUID=$(clean < "$STATE/primary/uuid")
REALITY_SHORT=$(clean < "$STATE/primary/short_id")
[ -n "$REALITY_PRIVATE" ] && [ -n "$REALITY_PUBLIC" ] && [ -n "$REALITY_UUID" ] && [ -n "$REALITY_SHORT" ] \
  || { echo "key generation produced an empty value" >&2; exit 1; }

# ---- the session (ADR-0008): the server's own key pair. Each device has a key pair of its own, made on the
# device; only the public halves are here, so a lost device is removed by leaving its key out.
if [ ! -s "$STATE/primary/session.private" ] || [ ! -s "$STATE/primary/session.public" ]; then
  PAIR=$("$BIN/primary-core" generate wg-keypair)
  echo "$PAIR" | sed -n 's/^PrivateKey: *//p' | clean > "$STATE/primary/session.private"
  echo "$PAIR" | sed -n 's/^PublicKey: *//p' | clean > "$STATE/primary/session.public"
  chmod 600 "$STATE/primary/session.private" "$STATE/primary/session.public"
fi
SESSION_PRIVATE=$(clean < "$STATE/primary/session.private")
SESSION_PUBLIC=$(clean < "$STATE/primary/session.public")
[ "${#SESSION_PRIVATE}" -eq 44 ] && [ "${#SESSION_PUBLIC}" -eq 44 ] \
  || { echo "could not make the session key" >&2; exit 1; }

# ---- who may use the session. The list of devices lives here on the server (devices.json) and this script only ever
# ADDS to it, so a device added later by the "add a device" script is not dropped by running this one again, and a
# device keeps the address it was given. The program that keeps the list is written first.
cat > "$BIN/dnet-devices" <<'DEVICES_EOF'
@@DEVICES_PROGRAM@@
DEVICES_EOF
chmod 755 "$BIN/dnet-devices"
DEVICES="$STATE/primary/devices.json"
python3 "$BIN/dnet-devices" sync "$DEVICES" "$STATE/primary/server.json" @@SESSION_KEYS@@
SESSION_PEERS=$(python3 "$BIN/dnet-devices" peers "$DEVICES")
SESSION_DEVICES=$(python3 "$BIN/dnet-devices" json "$DEVICES")
# The REALITY carrier's users (T213): the shared login, which the rules above let reach the session and nothing else,
# and one login for each device, which may carry ordinary connections. Taking a device off the server takes its login
# off with it; a leaked shared login is no more than it was before (a door to a session that needs a device key).
DEVICE_USERS=$(python3 "$BIN/dnet-devices" users "$DEVICES")
REALITY_USERS=$(printf '        { "name": "dnet", "uuid": "%s", "flow": "xtls-rprx-vision" }' "$REALITY_UUID")
if [ -n "$DEVICE_USERS" ]; then REALITY_USERS="$REALITY_USERS,
$DEVICE_USERS"; fi
# The same for Hysteria 2 (T216): the shared password only the session may use, and one password for each device.
DEVICE_HY2=$(python3 "$BIN/dnet-devices" hy2-users "$DEVICES")
HY2_USERS=$(printf '        { "name": "dnet", "password": "%s" }' "$HY2_AUTH")
if [ -n "$DEVICE_HY2" ]; then HY2_USERS="$HY2_USERS,
$DEVICE_HY2"; fi

# ---- the primary core's server configuration: checked by the core itself before anything starts.
# It is derived from the keys above and the devices in this script, so it is rewritten every time and
# replaced only if the core accepts it; the service is restarted only if it actually changed.
CONFIG_CHANGED=0
cat > "$STATE/primary/server.json.new" <<CONFIG_EOF
{
  "log": { "level": "warn", "timestamp": true },
  "inbounds": [
    {
      "type": "hysteria2",
      "tag": "hy2-in",
      "listen": "::",
      "listen_port": @@HY2_PORT@@,
      "obfs": { "type": "salamander", "password": "$HY2_OBFS" },
      "users": [
$HY2_USERS
      ],
      "tls": {
        "enabled": true,
        "server_name": "@@HY2_SNI@@",
        "certificate_path": "$STATE/primary/server.crt",
        "key_path": "$STATE/primary/server.key"
      }
    },
    {
      "type": "vless",
      "tag": "reality-in",
      "listen": "::",
      "listen_port": @@REALITY_PORT@@,
      "users": [
$REALITY_USERS
      ],
      "tls": {
        "enabled": true,
        "server_name": "@@REALITY_TARGET@@",
        "reality": {
          "enabled": true,
          "handshake": { "server": "@@REALITY_TARGET@@", "server_port": 443 },
          "private_key": "$REALITY_PRIVATE",
          "short_id": [ "$REALITY_SHORT" ]
        }
      }
    }
  ],
  "endpoints": [
    {
      "type": "@@SESSION_TYPE@@",
      "tag": "session-in",
      "system": false,
      "address": [ "@@SESSION_SERVER@@/@@SESSION_PREFIX@@" ],
      "private_key": "$SESSION_PRIVATE",
      "listen_port": @@SESSION_PORT@@,
      "peers": [
$SESSION_PEERS
      ]
    }
  ],
  "outbounds": [ { "type": "direct", "tag": "direct" } ],
  "dns": { "servers": [ { "type": "local", "tag": "local" } ] },
  "route": {
    "default_domain_resolver": "local",
    "final": "direct",
    "rules": [
      { "inbound": [ "hy2-in", "reality-in" ], "ip_cidr": [ "127.0.0.1/32" ], "port": [ @@SESSION_PORT@@ ], "network": [ "udp" ], "action": "route", "outbound": "direct" },
      { "inbound": [ "hy2-in", "reality-in" ], "auth_user": [ "dnet" ], "action": "reject" },
      { "inbound": [ "session-in", "reality-in", "hy2-in" ], "ip_cidr": [ "@@THROUGH_TUNNEL@@/32" ], "port": [ @@DOOR_PORT@@ ], "action": "route", "outbound": "direct", "override_address": "127.0.0.1", "override_port": @@DOOR_PORT@@ },
      { "inbound": [ "session-in", "reality-in", "hy2-in" ], "ip_cidr": [ "@@SESSION_ORIGIN@@/32" ], "port": [ @@ORIGIN_PORT@@ ], "action": "route", "outbound": "direct", "override_address": "127.0.0.1", "override_port": @@ORIGIN_PORT@@ },
      { "inbound": [ "session-in", "reality-in", "hy2-in" ], "action": "resolve", "strategy": "prefer_ipv4" },
      { "inbound": [ "session-in", "reality-in", "hy2-in" ], "ip_is_private": true, "action": "reject" }
    ]
  }
}
CONFIG_EOF
chmod 600 "$STATE/primary/server.json.new"
"$BIN/primary-core" check -c "$STATE/primary/server.json.new" || { rm -f "$STATE/primary/server.json.new"; echo "the core rejected its configuration" >&2; exit 5; }
if [ -s "$STATE/primary/server.json" ] && cmp -s "$STATE/primary/server.json.new" "$STATE/primary/server.json"; then
  rm -f "$STATE/primary/server.json.new"
else
  [ -s "$STATE/primary/server.json" ] && CONFIG_CHANGED=1
  mv "$STATE/primary/server.json.new" "$STATE/primary/server.json"
fi
# The core runs as an account that may READ what it needs and may create or replace nothing here: root keeps
# owning the directory and every file in it, with the account's group allowed read-only. (If the account owned
# the directory, a flaw in the core could plant a symlink for the next run of this script, which is root and
# writes server.json.new with `cat >`, to follow.)
chown -R root:dnet "$STATE/primary"
chmod 750 "$STATE/primary"
find "$STATE/primary" -type f -exec chmod 640 {} +

# ---- AmneziaWG configuration helper: speaks the core's control socket
cat > "$BIN/dnet-uapi-set" <<'UAPI_EOF'
#!/usr/bin/env python3
import socket, sys
path = sys.argv[1]
body = "".join(l if l.endswith("\n") else l + "\n" for l in sys.stdin if l.strip())
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.connect(path)
    s.sendall(("set=1\n" + body + "\n").encode())
    reply = b""
    while not reply.endswith(b"\n\n"):
        chunk = s.recv(4096)
        if not chunk:
            break
        reply += chunk
sys.exit(0 if b"errno=0" in reply else 1)
UAPI_EOF
chmod 0755 "$BIN/dnet-uapi-set"

cat > "$BIN/dnet-awg-configure" <<'AWGCONF_EOF'
#!/bin/sh
set -eu
STATE=/var/lib/dnet
SOCK=/var/run/amneziawg/awg0.sock
i=0
while [ ! -S "$SOCK" ] && [ "$i" -lt 100 ]; do i=$((i + 1)); sleep 0.1; done
[ -S "$SOCK" ] || { echo "the control socket never appeared" >&2; exit 1; }
PRIV=$(openssl pkey -in "$STATE/awg/server.pem" -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \r\n')
/opt/dnet/bin/dnet-uapi-set "$SOCK" <<UAPI_BODY
private_key=$PRIV
listen_port=@@AWG_PORT@@
jc=@@JC@@
jmin=@@JMIN@@
jmax=@@JMAX@@
s1=@@S1@@
s2=@@S2@@
h1=@@H1@@
h2=@@H2@@
h3=@@H3@@
h4=@@H4@@
public_key=@@CLIENT_PUB@@
allowed_ip=@@TUN_CLIENT@@/32
UAPI_BODY
ip addr replace @@TUN_SERVER@@/@@TUN_PREFIX@@ dev awg0
ip link set awg0 up
AWGCONF_EOF
chmod 0755 "$BIN/dnet-awg-configure"

# ---- the machine's own firewall: these three ports are opened, and the AmneziaWG tunnel's exit is forwarded.
# It adds accept rules and sets no default of its own: what else is closed is up to the image's own rules
# and the provider's network rules (the guide has the person open exactly these three there).
HAD_NET_UP=0
NET_CHANGED=0
if [ -f "$BIN/dnet-net-up" ]; then cp "$BIN/dnet-net-up" "$BIN/dnet-net-up.old"; HAD_NET_UP=1; fi
cat > "$BIN/dnet-net-up" <<'NET_EOF'
#!/bin/sh
set -eu
if command -v sysctl >/dev/null 2>&1; then sysctl -qw net.ipv4.ip_forward=1; fi
# A person's `ping` through the tunnel is forwarded by the core as an ICMP echo it sends itself, as an ordinary
# account, which the kernel allows only for the groups in this range. Some provider images close it ("1 0", nobody),
# and then every ping through the tunnel timed out while everything else worked (found on the first real server, T208).
# Opening it lets any account send an echo and nothing more; it gives no privilege and no other kind of packet.
if command -v sysctl >/dev/null 2>&1; then sysctl -qw net.ipv4.ping_group_range="0 2147483647" 2>/dev/null || true; fi
# The TCP method carries a person's real-time packets (a remote desktop, a call) inside the same stream as their downloads, so
# whatever the server's TCP stack queues for a download delays them too. BBR keeps that queue short where the default (cubic)
# fills it: measured on the first real server, T218, the median delay of a small packet during a download went from 250 ms
# to 152 ms through the TCP method. Used only where the kernel has it, and never fails the unit if it does not.
if command -v sysctl >/dev/null 2>&1; then
  command -v modprobe >/dev/null 2>&1 && modprobe tcp_bbr 2>/dev/null || true
  if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then sysctl -qw net.ipv4.tcp_congestion_control=bbr 2>/dev/null || true; fi
fi
# The core asks for 8 MB of socket buffer and takes what it is given. A stock kernel gives an ordinary account about 0.4 MB,
# which a burst from a shared screen overflows while the program is waiting for the processor. Raised, never lowered.
for limit in net.core.rmem_max net.core.wmem_max; do
  if command -v sysctl >/dev/null 2>&1 && [ "$(sysctl -n "$limit" 2>/dev/null || echo 0)" -lt 8388608 ]; then
    sysctl -qw "$limit=8388608" 2>/dev/null || true
  fi
done
if command -v iptables >/dev/null 2>&1; then
  # Another tool holding the firewall's lock (a package, another firewall manager) is waited for, for every rule below,
  # the three ports included: on the older kind of iptables it would otherwise fail this unit at boot, and the
  # services that need it would stay down.
  if command iptables -w -S >/dev/null 2>&1; then iptables() { command iptables -w "$@"; }; fi
  if command -v ip6tables >/dev/null 2>&1 && command ip6tables -w -S >/dev/null 2>&1; then ip6tables() { command ip6tables -w "$@"; }; fi
  allow() { iptables -C INPUT -p "$1" --dport "$2" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p "$1" --dport "$2" -j ACCEPT; }
  allow udp @@AWG_PORT@@
  allow udp @@HY2_PORT@@
  allow tcp @@REALITY_PORT@@
  # A friend's program (a remote desktop, a call) can reach a person on this server only if the exit accepts what a stranger
  # sends to the port the person's connection uses, as a home router that is not strict would. With this off, only the address a
  # connection has already spoken to can answer it, and a friend on a mobile network whose carrier is strict cannot get through.
  # Never from the tunnel's own side (a device in the tunnel must not reach the server's sockets this way: iptables takes one
  # `-i` per rule, so the machine's own loopback is let through too, which is harmless); and only what an open connection's socket
  # is there to receive.
  if [ "@@OPEN_EXIT@@" = "1" ]; then
    iptables -C INPUT ! -i awg0 -p udp --dport @@EXIT_FIRST@@:@@EXIT_LAST@@ -j ACCEPT 2>/dev/null       || iptables -I INPUT 1 ! -i awg0 -p udp --dport @@EXIT_FIRST@@:@@EXIT_LAST@@ -j ACCEPT
  fi
  IFACE=$(ip -4 route show default | awk '{print $5; exit}')
  if [ -n "$IFACE" ]; then
    iptables -t nat -C POSTROUTING -s @@TUN_SERVER@@/@@TUN_PREFIX@@ -o "$IFACE" -j MASQUERADE 2>/dev/null \
      || iptables -t nat -A POSTROUTING -s @@TUN_SERVER@@/@@TUN_PREFIX@@ -o "$IFACE" -j MASQUERADE
  fi

  # A TCP connection forwarded through the tunnel agrees on segments that fit it. Without this it relies on "too big"
  # notes that some networks drop, and a transfer then stalls with the connection apparently fine (T255). Never a
  # reason to fail the unit where the kernel has no such target.
  iptables -t mangle -C FORWARD -i awg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null \
    || iptables -t mangle -A FORWARD -i awg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu \
    || echo "dnet-net-up: skipped (not supported here): segment clamping in" >&2
  iptables -t mangle -C FORWARD -o awg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null \
    || iptables -t mangle -A FORWARD -o awg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu \
    || echo "dnet-net-up: skipped (not supported here): segment clamping out" >&2

  # ---- what this server will and will not do for the people who use it. A lost device, or a leaked key, must not
  # turn the server into a way into its cloud's private network or its instance metadata, a source of mail or of a
  # flood: that is how a free server is taken away or its address banned. These are extras on top of a server that
  # already works, so each rule is tried on its own and one the kernel does not support is a note, never a reason
  # for the server not to start. Each chain is emptied and made again on every run, so running it twice changes
  # nothing.
  harden() {
    DENIED4="@@EXIT_DENIED_V4@@"
    DENIED6="@@EXIT_DENIED_V6@@"
    rule() { "$@" || echo "dnet-net-up: skipped (not supported here): $*" >&2; }
    fresh() { iptables -N "$1" 2>/dev/null || iptables -F "$1"; }
    fresh6() { ip6tables -N "$1" 2>/dev/null || ip6tables -F "$1"; }
    jump() { iptables -C "$@" 2>/dev/null || iptables -I "$@"; }
    jump6() { ip6tables -C "$@" 2>/dev/null || ip6tables -I "$@"; }
    # A refusal is REJECT, or DROP on a kernel that has no REJECT: a refusal that was skipped would be a hole.
    fresh DNET-PROBE
    if iptables -A DNET-PROBE -j REJECT 2>/dev/null; then DENY=REJECT; else DENY=DROP; fi
    iptables -F DNET-PROBE 2>/dev/null || true
    iptables -X DNET-PROBE 2>/dev/null || true

    # cap <chain> <verdict>: what may start new connections. At most 30 a second to any one address (a flood at one
    # target, or a stranger making a carrier dial out again and again, is stopped there) and, over all, 60 a second
    # after a burst of 300: far above what a person needs, slow enough to make a scan crawl. The drop after the
    # overall limit exists only if that limit's own accept was made, so a kernel without the module cannot turn the
    # cap into a block of everything.
    cap() {
      fresh "$1"
      rule iptables -A "$1" -m hashlimit --hashlimit-name "$1" --hashlimit-mode dstip --hashlimit-above 30/second --hashlimit-burst 60 -j DROP
      if iptables -A "$1" -m limit --limit 60/second --limit-burst 300 -j "$2"; then
        rule iptables -A "$1" -j DROP
      fi
    }

    # Traffic that comes in through the AmneziaWG tunnel and leaves through this machine. Nothing private, local or
    # reserved; no mail sent straight to other servers; new connections capped. Only TCP, UDP and ICMP leave (IP-in-IP
    # and GRE from this address are a way to have it reported for reflected attacks). The chain ends in the accepts
    # that forwarding needs, so an image whose own rules reject forwarded traffic does not break the exit; the
    # replies are accepted by a rule of their own.
    cap DNET-CAP-FWD ACCEPT
    fresh DNET-FORWARD
    for range in $DENIED4; do rule iptables -A DNET-FORWARD -d "$range" -j "$DENY"; done
    rule iptables -A DNET-FORWARD -p tcp --dport 25 -j "$DENY"
    rule iptables -A DNET-FORWARD -m conntrack --ctstate NEW -p tcp -j DNET-CAP-FWD
    rule iptables -A DNET-FORWARD -m conntrack --ctstate NEW -p udp -j DNET-CAP-FWD
    rule iptables -A DNET-FORWARD -m conntrack --ctstate NEW -p icmp -j DNET-CAP-FWD
    rule iptables -A DNET-FORWARD -p tcp -j ACCEPT
    rule iptables -A DNET-FORWARD -p udp -j ACCEPT
    rule iptables -A DNET-FORWARD -p icmp -j ACCEPT
    rule iptables -A DNET-FORWARD -j DROP
    rule jump FORWARD -i awg0 -s @@TUN_SERVER@@/@@TUN_PREFIX@@ -j DNET-FORWARD
    rule jump FORWARD -o awg0 -d @@TUN_SERVER@@/@@TUN_PREFIX@@ -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    # A packet that claims a tunnel address but did not come through the tunnel (a neighbour on the provider's network
    # with a source it made up) is dropped. Inserted last, so it is looked at first.
    rule jump FORWARD -s @@TUN_SERVER@@/@@TUN_PREFIX@@ ! -i awg0 -j DROP

    # What the tunnel may ask of this machine itself: the measurement origin on the tunnel address (a few
    # connections at a time), replies, and a ping. Not its ssh, not its other services, not the three public ports
    # from the inside. And the session's own port is for the carriers on this machine only: the core gives the
    # session no listen address, so this is what keeps it off the network.
    fresh DNET-INPUT
    rule iptables -A DNET-INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    rule iptables -A DNET-INPUT -p tcp -d @@TUN_SERVER@@ --dport @@ORIGIN_PORT@@ -m connlimit --connlimit-above 64 --connlimit-mask 32 -j DROP
    rule iptables -A DNET-INPUT -p tcp -d @@TUN_SERVER@@ --dport @@ORIGIN_PORT@@ -j ACCEPT
    rule iptables -A DNET-INPUT -p icmp --icmp-type echo-request -m limit --limit 5/second -j ACCEPT
    rule iptables -A DNET-INPUT -j DROP
    rule jump INPUT -i awg0 -j DNET-INPUT
    rule jump INPUT ! -i lo -p udp --dport @@SESSION_PORT@@ -j DROP
    # Every stranger's connection to the REALITY door that does not hold the key makes the server call the cover site
    # once, as the account whose exit is capped. A device that has a login of its own opens a connection to the door for
    # each connection it makes (a page can open dozens at once), and several friends can share one address (a mobile
    # network), so the limit is 50 a second with a burst of 200 from one address: above what people do, and a flood from
    # one address is still stopped here instead of using up the cap.
    # The door's limit lives in a chain of its own that is emptied and rebuilt on every run, so a changed limit replaces
    # the old one instead of being added beside it (an earlier version of this rule sat in INPUT itself, and a second run
    # of the script left both: the stricter one kept dropping). Those earlier forms are taken out first.
    for old in "5/second --hashlimit-burst 20" "50/second --hashlimit-burst 200"; do
      while iptables -D INPUT -p tcp --dport @@REALITY_PORT@@ -m conntrack --ctstate NEW -m hashlimit --hashlimit-name dnet-reality --hashlimit-mode srcip --hashlimit-above $old -j DROP 2>/dev/null; do :; done
    done
    fresh DNET-DOOR
    rule iptables -A DNET-DOOR -m conntrack --ctstate NEW -m hashlimit --hashlimit-name dnet-reality --hashlimit-mode srcip --hashlimit-above 50/second --hashlimit-burst 200 -j DROP
    rule jump INPUT -p tcp --dport @@REALITY_PORT@@ -j DNET-DOOR

    # The account the carriers run as makes the connections of the session's exit. What it may reach is decided
    # before anything is refused: replies (a client may sit on a private address), this machine's own session port
    # and origin and nothing else on it, and the resolvers the machine itself uses (not port 53 anywhere, which
    # would skip the caps and the refusals). Then this machine's other addresses, its public one included (a device
    # must not reach services the provider's firewall hides), the private ranges, mail, and the caps.
    # `/etc/resolv.conf` on a systemd machine holds only the local stub (127.0.0.53); the core asks the real upstream
    # resolver directly, which systemd-resolved keeps in the second file (Oracle's machines: 169.254.169.254).
    NS4=$(awk '$1 == "nameserver" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $2 != "0.0.0.0" { print $2 }' /etc/resolv.conf /run/systemd/resolve/resolv.conf 2>/dev/null || true)
    cap DNET-CAP-OUT RETURN
    fresh DNET-OUT
    rule iptables -A DNET-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    rule iptables -A DNET-OUT -d 127.0.0.1 -p udp --dport @@SESSION_PORT@@ -j RETURN
    rule iptables -A DNET-OUT -d 127.0.0.1 -p tcp --dport @@ORIGIN_PORT@@ -j RETURN
    rule iptables -A DNET-OUT -d 127.0.0.53 -p udp --dport 53 -j RETURN
    rule iptables -A DNET-OUT -d 127.0.0.53 -p tcp --dport 53 -j RETURN
    for ns in $NS4; do
      rule iptables -A DNET-OUT -d "$ns" -p udp --dport 53 -j RETURN
      rule iptables -A DNET-OUT -d "$ns" -p tcp --dport 53 -j RETURN
    done
    rule iptables -A DNET-OUT -m addrtype --dst-type LOCAL -j "$DENY"
    for range in $DENIED4; do rule iptables -A DNET-OUT -d "$range" -j "$DENY"; done
    rule iptables -A DNET-OUT -p tcp --dport 25 -j "$DENY"
    rule iptables -A DNET-OUT -m conntrack --ctstate NEW -j DNET-CAP-OUT
    rule jump OUTPUT -m owner --uid-owner dnet -j DNET-OUT

    # The same for IPv6, which the carriers also listen on.
    if command -v ip6tables >/dev/null 2>&1; then
      fresh6 DNET-PROBE6
      if ip6tables -A DNET-PROBE6 -j REJECT 2>/dev/null; then DENY6=REJECT; else DENY6=DROP; fi
      ip6tables -F DNET-PROBE6 2>/dev/null || true
      ip6tables -X DNET-PROBE6 2>/dev/null || true
      NS6=$(awk '$1 == "nameserver" && $2 ~ /^[0-9a-fA-F:]+$/ && $2 ~ /:/ && $2 != "::" { print $2 }' /etc/resolv.conf /run/systemd/resolve/resolv.conf 2>/dev/null || true)
      cap6() {
        fresh6 "$1"
        rule ip6tables -A "$1" -m hashlimit --hashlimit-name "$1" --hashlimit-mode dstip --hashlimit-above 30/second --hashlimit-burst 60 -j DROP
        if ip6tables -A "$1" -m limit --limit 60/second --limit-burst 300 -j "$2"; then
          rule ip6tables -A "$1" -j DROP
        fi
      }
      cap6 DNET-CAP-OUT6 RETURN
      fresh6 DNET-OUT6
      rule ip6tables -A DNET-OUT6 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
      for ns in $NS6; do
        rule ip6tables -A DNET-OUT6 -d "$ns" -p udp --dport 53 -j RETURN
        rule ip6tables -A DNET-OUT6 -d "$ns" -p tcp --dport 53 -j RETURN
      done
      rule ip6tables -A DNET-OUT6 -m addrtype --dst-type LOCAL -j "$DENY6"
      for range in $DENIED6; do rule ip6tables -A DNET-OUT6 -d "$range" -j "$DENY6"; done
      rule ip6tables -A DNET-OUT6 -p tcp --dport 25 -j "$DENY6"
      rule ip6tables -A DNET-OUT6 -m conntrack --ctstate NEW -j DNET-CAP-OUT6
      rule jump6 OUTPUT -m owner --uid-owner dnet -j DNET-OUT6
      rule jump6 INPUT ! -i lo -p udp --dport @@SESSION_PORT@@ -j DROP
      for old in "5/second --hashlimit-burst 20" "50/second --hashlimit-burst 200"; do
        while ip6tables -D INPUT -p tcp --dport @@REALITY_PORT@@ -m conntrack --ctstate NEW -m hashlimit --hashlimit-name dnet-reality6 --hashlimit-mode srcip --hashlimit-above $old -j DROP 2>/dev/null; do :; done
      done
      fresh6 DNET-DOOR6
      rule ip6tables -A DNET-DOOR6 -m conntrack --ctstate NEW -m hashlimit --hashlimit-name dnet-reality6 --hashlimit-mode srcip --hashlimit-above 50/second --hashlimit-burst 200 -j DROP
      rule jump6 INPUT -p tcp --dport @@REALITY_PORT@@ -j DNET-DOOR6
    fi

    # The jumps that carry the protection must exist now. `rule` only notes a rule it could not make, so look: a server
    # that looks protected and is not is worse than one that does not start.
    present=1
    iptables -C FORWARD -i awg0 -s @@TUN_SERVER@@/@@TUN_PREFIX@@ -j DNET-FORWARD 2>/dev/null || present=0
    iptables -C INPUT -i awg0 -j DNET-INPUT 2>/dev/null || present=0
    iptables -C OUTPUT -m owner --uid-owner dnet -j DNET-OUT 2>/dev/null || present=0
    # IPv6 is required only if this machine can reach anything over it: with no IPv6 default route there is nothing to
    # protect, and a kernel with no IPv6 filtering is then no reason to refuse to start.
    if [ -n "$(ip -6 route show default 2>/dev/null)" ]; then
      ip6tables -C OUTPUT -m owner --uid-owner dnet -j DNET-OUT6 2>/dev/null || present=0
    fi
    [ "$present" = 1 ]
  }
  harden || { echo "dnet-net-up: the rules that keep a lost device out of this server's inside could not all be made (see above); not starting" >&2; exit 1; }
fi
NET_EOF
chmod 0755 "$BIN/dnet-net-up"
# A firewall script that changed must be run again on a server that is already up: its unit stays "active" after it
# ran, so starting it again does nothing. A first run has no earlier script and starts the units itself.
if [ "$HAD_NET_UP" = 1 ]; then
  cmp -s "$BIN/dnet-net-up" "$BIN/dnet-net-up.old" || NET_CHANGED=1
  rm -f "$BIN/dnet-net-up.old"
fi

# ---- housekeeping: a free server has no one watching its disk, so nothing here may grow without bound.
# Only logs and package downloads are touched, never a key, a certificate or the configuration.
mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/dnet.conf <<'JOURNAL_EOF'
[Journal]
SystemMaxUse=100M
MaxRetentionSec=14day
JOURNAL_EOF
cat > "$BIN/dnet-housekeeping" <<'HOUSEKEEPING_EOF'
#!/bin/sh
journalctl --vacuum-size=100M >/dev/null 2>&1 || true
journalctl --vacuum-time=14d >/dev/null 2>&1 || true
if command -v apt-get >/dev/null 2>&1; then apt-get clean >/dev/null 2>&1 || true; fi
if command -v dnf >/dev/null 2>&1; then dnf clean all >/dev/null 2>&1 || true; fi
exit 0
HOUSEKEEPING_EOF
chmod 0755 "$BIN/dnet-housekeeping"
cat > /etc/systemd/system/dnet-housekeeping.service <<'UNIT_EOF'
[Unit]
Description=DNet Engine endpoint: trim logs and package downloads
[Service]
Type=oneshot
Nice=19
ExecStart=/opt/dnet/bin/dnet-housekeeping
UNIT_EOF
cat > /etc/systemd/system/dnet-housekeeping.timer <<'UNIT_EOF'
[Unit]
Description=DNet Engine endpoint: weekly housekeeping
[Timer]
OnCalendar=weekly
Persistent=true
[Install]
WantedBy=timers.target
UNIT_EOF
systemctl restart systemd-journald >/dev/null 2>&1 || true
"$BIN/dnet-housekeeping"

# ---- the measurement origin: what the client fetches through the tunnel to judge it. Bound to the tunnel's
# own private address and nothing else, so it is reachable only through the tunnel and never from outside.
cat > "$BIN/dnet-origin" <<'ORIGIN_EOF'
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BYTES = @@ORIGIN_MAX@@
BLOCK = os.urandom(65536)

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def do_GET(self):
        parts = self.path.split("/")
        if len(parts) != 3 or parts[0] != "" or parts[1] != "bytes" or not parts[2].isdigit() or len(parts[2]) > 9:
            self.send_error(404)
            return
        n = int(parts[2])
        if n < 1 or n > MAX_BYTES:
            self.send_error(400, "bad byte count")
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(n))
        self.end_headers()
        sent = 0
        while sent < n:
            chunk = BLOCK[: min(len(BLOCK), n - sent)]
            self.wfile.write(chunk)
            sent += len(chunk)

    def log_message(self, fmt, *args):
        pass

# The address to listen on is the one argument, and it must be one of the two this machine ever uses.
import sys
BIND = sys.argv[1] if len(sys.argv) == 2 else ""
if BIND not in ("@@TUN_SERVER@@", "127.0.0.1"):
    sys.exit("usage: dnet-origin <the tunnel address or 127.0.0.1>")
ThreadingHTTPServer((BIND, @@ORIGIN_PORT@@), Handler).serve_forever()
ORIGIN_EOF
chmod 0755 "$BIN/dnet-origin"
cat > /etc/systemd/system/dnet-origin.service <<'UNIT_EOF'
[Unit]
Description=DNet Engine endpoint: measurement origin (tunnel address only)
After=network-online.target dnet-awg.service
Requires=dnet-awg.service
[Service]
User=dnet
Group=dnet
ExecStart=/usr/bin/python3 /opt/dnet/bin/dnet-origin @@TUN_SERVER@@
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET
[Install]
WantedBy=multi-user.target
UNIT_EOF
# The same origin for the session: on this machine's own loopback, where the session's exit maps the
# session address to. It does not wait for the AmneziaWG tunnel, so the session works without it.
cat > /etc/systemd/system/dnet-origin-session.service <<'UNIT_EOF'
[Unit]
Description=DNet Engine endpoint: measurement origin for the session (loopback only)
After=network-online.target
[Service]
User=dnet
Group=dnet
ExecStart=/usr/bin/python3 /opt/dnet/bin/dnet-origin 127.0.0.1
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET
[Install]
WantedBy=multi-user.target
UNIT_EOF

# ---- services
cat > /etc/systemd/system/dnet-net.service <<'UNIT_EOF'
[Unit]
Description=DNet Engine endpoint: firewall and forwarding
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/dnet/bin/dnet-net-up
[Install]
WantedBy=multi-user.target
UNIT_EOF
cat > /etc/systemd/system/dnet-primary.service <<'UNIT_EOF'
[Unit]
Description=DNet Engine endpoint: Hysteria 2, VLESS+REALITY and the session
After=network-online.target dnet-net.service
Requires=dnet-net.service
# A server nobody is watching: it is started again however often it stops.
StartLimitIntervalSec=0
[Service]
# The part of the server that faces the internet and parses what strangers send. It binds ports above 1024,
# makes no tunnel device (the session runs inside the core), and writes nothing, so it needs no privilege
# at all: no capabilities, no new ones, a read-only system, no home, no devices, only IP and local sockets, the one capability that binds port 443, and
# netlink (read-only without a capability) for the session's route watching.
User=dnet
Group=dnet
ExecStart=/opt/dnet/bin/primary-core run -c /var/lib/dnet/primary/server.json
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
# The one capability, and only for this unit: the carriers are on port 443 (the one port a restrictive network lets out),
# and binding a port below 1024 needs it. Found by putting them there on the first real server, T231: "bind: permission
# denied", and the whole core down until it was granted.
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
# AF_NETLINK is needed, read-only: the session inside the core watches the machine's routes through it, and without it
# the core stops at start with "subscribe route updates: address family not supported by protocol" (found by running
# this script in the lab, T200). With no capabilities, a netlink socket can read routes and change nothing.
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT_EOF
cat > /etc/systemd/system/dnet-awg.service <<'UNIT_EOF'
[Unit]
Description=DNet Engine endpoint: AmneziaWG
After=network-online.target dnet-net.service
Requires=dnet-net.service
StartLimitIntervalSec=0
[Service]
RuntimeDirectory=amneziawg
ExecStart=/opt/dnet/bin/amneziawg-go -f awg0
ExecStartPost=/opt/dnet/bin/dnet-awg-configure
Restart=always
RestartSec=2
# This program listens on a public port and parses what strangers send, as root, because it makes a network device.
# It keeps what it needs for that and gives up the rest: two network capabilities (the second only if its port is
# below 1024), one device, netlink for the address the step after it sets, and a system it cannot write to. Its
# control socket is in its runtime directory, and the server key is its own user's (root), so nothing else is needed.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
ProtectHome=yes
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT_EOF
UNITS_AFTER=$(cat /etc/systemd/system/dnet-*.service /etc/systemd/system/dnet-*.timer 2>/dev/null | cksum)
UNITS_CHANGED=0
if [ "$HAD_NET_UP" = 1 ] && [ "$UNITS_BEFORE" != "$UNITS_AFTER" ]; then UNITS_CHANGED=1; fi
systemctl daemon-reload
systemctl enable --now dnet-net.service dnet-primary.service dnet-awg.service dnet-origin.service dnet-origin-session.service >/dev/null
systemctl enable --now dnet-housekeeping.timer >/dev/null
# A configuration that changed (a device added or removed) takes effect now, not at the next restart.
if [ "$CONFIG_CHANGED" = 1 ]; then systemctl restart dnet-primary.service; fi
# The same for the firewall and for the units: restarting the firewall unit restarts the services that need it, so no
# tunnel is up while the rules are rebuilt. The session's origin does not need it, so it is named.
if [ "$NET_CHANGED" = 1 ] || [ "$UNITS_CHANGED" = 1 ]; then
  systemctl restart dnet-net.service
  systemctl try-restart dnet-origin-session.service
fi
# ---- a replaced program: replacing the file does not replace the process, and `enable --now` above leaves a running
# unit alone, so a server set up again after a security fix kept executing the old program. What is running is what is
# read, so a run that stopped half-way is put right by the next one. Restarting a unit restarts what requires it.
stale() {
  # stale <unit> <sha256>: true when the unit is running a program that is not the pinned one
  pid=$(systemctl show -p MainPID --value "$1.service" 2>/dev/null || echo 0)
  [ "${pid:-0}" -gt 0 ] 2>/dev/null || return 1
  [ "$(sha256sum "/proc/$pid/exe" 2>/dev/null | cut -d' ' -f1)" != "$2" ]
}
if stale dnet-primary '@@PRIMARY_SHA@@'; then systemctl restart dnet-primary.service; fi
if stale dnet-awg '@@AWG_SHA@@'; then systemctl restart dnet-awg.service; fi
# No report is printed for a server whose services are not running: each is waited for, and the first that does not
# come up is named, with where to read why.
for unit in dnet-net dnet-primary dnet-awg dnet-origin dnet-origin-session; do
  waited=0
  until systemctl is-active --quiet "$unit.service"; do
    waited=$((waited + 1))
    if [ "$waited" -gt 20 ]; then
      echo "dnet: $unit.service is not running; see: journalctl -u $unit.service" >&2
      exit 6
    fi
    sleep 0.5
  done
done

# ---- security updates: a server nobody logs in to has to patch itself. Best effort on purpose: a failure
# here must not undo a server that otherwise works, and it is reported by the next run's output.
if need apt-get; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y unattended-upgrades >/dev/null 2>&1 || true
  cat > /etc/apt/apt.conf.d/20auto-upgrades <<'APT_EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT_EOF
  cat > /etc/apt/apt.conf.d/52dnet-unattended <<'APT_EOF'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
APT_EOF
elif need dnf; then
  dnf install -y dnf-automatic >/dev/null 2>&1 || true
  if [ -f /etc/dnf/automatic.conf ]; then
    sed -i 's/^apply_updates *=.*/apply_updates = yes/; s/^upgrade_type *=.*/upgrade_type = security/' /etc/dnf/automatic.conf
    systemctl enable --now dnf-automatic.timer >/dev/null 2>&1 || true
  fi
fi

@@KEEPALIVE@@

# ---- a warning, not a change. A server that takes passwords over ssh is guessed at all day by strangers, and a
# server that is taken over is how its address ends up banned. Turning that off is the person's call (a wrong change
# could lock them out), so this only says so, on the error stream: the report below stays the one line the client reads.
if command -v sshd >/dev/null 2>&1 && sshd -T 2>/dev/null | grep -qi '^passwordauthentication yes'; then
  echo "WARNING: this server lets people log in to ssh with a password. Turn that off (PasswordAuthentication no in /etc/ssh/sshd_config, then restart ssh) and use only your key file." >&2
fi

# ---- the server checks itself, so the person does not have to: the questions they would otherwise ask by hand (T231).
# A failure is named on the error stream and stops here, before the report, so a report only ever comes from a server that
# is listening where the report says it is. Nothing here changes anything.
listening() { # protocol (t or u), port
  _tries=0
  until ss -l"$1"n 2>/dev/null | awk '{print $4}' | grep -Eq ":$2\$"; do
    _tries=$((_tries + 1))
    if [ "$_tries" -gt 20 ]; then return 1; fi
    sleep 0.5
  done
}
if need ss; then
  listening t @@REALITY_PORT@@ || { echo "dnet: nothing is listening on tcp @@REALITY_PORT@@; see: journalctl -u dnet-primary.service" >&2; exit 7; }
  listening u @@HY2_PORT@@ || { echo "dnet: nothing is listening on udp @@HY2_PORT@@; see: journalctl -u dnet-primary.service" >&2; exit 7; }
  listening u @@AWG_PORT@@ || { echo "dnet: nothing is listening on udp @@AWG_PORT@@; see: journalctl -u dnet-awg.service" >&2; exit 7; }
fi
if [ "@@OPEN_EXIT@@" = "1" ] && need iptables; then
  iptables -C INPUT ! -i awg0 -p udp --dport @@EXIT_FIRST@@:@@EXIT_LAST@@ -j ACCEPT 2>/dev/null \
    || { echo "dnet: the firewall rule that lets a friend's program reach you is missing; see: journalctl -u dnet-net.service" >&2; exit 7; }
fi
# The site the REALITY method imitates must answer from this server with TLS 1.3 and HTTP/2: other handshakes are passed to it,
# and a site that does not answer makes the imitation fail. A warning, not a failure: it can be a moment's trouble, and nothing
# else here depends on it.
if need openssl && need timeout; then
  _site=$(echo | timeout 10 openssl s_client -connect "@@REALITY_TARGET@@:443" -servername "@@REALITY_TARGET@@" -tls1_3 -alpn h2 2>/dev/null || true)
  case "$_site" in
    *"ALPN protocol: h2"*) ;;
    *) echo "WARNING: this server could not reach @@REALITY_TARGET@@ with TLS 1.3 and HTTP/2, the site the TCP method imitates. Check that the server can reach the internet on port 443; the TCP method may fail until it can." >&2 ;;
  esac
fi
echo "dnet: the server is listening where the report says, and the checks above passed." >&2

# ---- join codes (ADR-0018). Not essential: a server without them still takes invites, so a failure is only said.
cat > "$BIN/dnet-door-install" <<'DOOR_INSTALL_EOF'
@@DOOR_INSTALL@@
DOOR_INSTALL_EOF
chmod 755 "$BIN/dnet-door-install"
exec 9>&-
sh "$BIN/dnet-door-install" >&2 || echo "dnet: join codes were not turned on (see above); everything else works" >&2

# ---- the report: public material, and the shared secrets the client has to hold
AWG_PUB="$AWG_PUB" HY2_SPKI="$HY2_SPKI" HY2_AUTH="$HY2_AUTH" HY2_OBFS="$HY2_OBFS" CERT_ALG="$CERT_ALG" \
REALITY_PUBLIC="$REALITY_PUBLIC" REALITY_SHORT="$REALITY_SHORT" REALITY_UUID="$REALITY_UUID" \
SESSION_PUBLIC="$SESSION_PUBLIC" \
SESSION_DEVICES="$SESSION_DEVICES" PRIMARY_SHA='@@PRIMARY_SHA@@' AWG_SHA='@@AWG_SHA@@' python3 - <<'REPORT_EOF'
import json, os
e = os.environ
report = {
    "version": 2,
    "amneziawg": {"server_public_key_hex": e["AWG_PUB"], "listen_port": @@AWG_PORT@@,
                  "client_address": "@@TUN_CLIENT@@", "prefix_len": @@TUN_PREFIX@@,
                  "client_public_key_hex": "@@CLIENT_PUB@@"},
    "hysteria2": {"server_port": @@HY2_PORT@@, "server_name": "@@HY2_SNI@@",
                  "spki_sha256_hex": e["HY2_SPKI"], "auth_password": e["HY2_AUTH"],
                  "obfs_password": e["HY2_OBFS"], "cert_key_algorithm": e["CERT_ALG"]},
    "reality": {"server_port": @@REALITY_PORT@@, "target_domain": "@@REALITY_TARGET@@",
                "public_key": e["REALITY_PUBLIC"], "short_id": e["REALITY_SHORT"],
                "uuid": e["REALITY_UUID"], "flow": "xtls-rprx-vision"},
    "session": {"server_public_key": e["SESSION_PUBLIC"], "port": @@SESSION_PORT@@,
                "server_address": "@@SESSION_SERVER@@",
                "devices": json.loads(e["SESSION_DEVICES"])},
    "cores": {"primary_core": {"version": "@@PRIMARY_VERSION@@", "sha256": e["PRIMARY_SHA"]},
              "amneziawg": {"version": "@@AWG_VERSION@@", "sha256": e["AWG_SHA"]}},
}
print("DNET-BOOTSTRAP-REPORT " + json.dumps(report, separators=(",", ":")))
REPORT_EOF
"##;

/// The keys the script gives the server's list of devices, each in single quotes. They were checked to be base64 of
/// 32 bytes, so nothing in them is shell syntax.
fn session_keys(session: &SessionPlan) -> String {
    session
        .device_public_keys
        .iter()
        .map(|key| format!("'{key}'"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The bootstrap script for `plan`. Fails, without making any text, if a value is not allowed in it.
pub fn script(plan: &BootstrapPlan) -> Result<String, BootstrapError> {
    plan.validate()?;
    let p = &plan.cores.primary_core;
    let a = &plan.cores.amneziawg;
    let o = &plan.obfuscation;
    let fills: Vec<(&str, String)> = vec![
        ("PRIMARY_URL", p.url.clone()),
        ("PRIMARY_SHA", p.sha256.clone()),
        ("PRIMARY_NAME", p.name.clone()),
        ("PRIMARY_VERSION", p.version.clone()),
        ("PRIMARY_LICENCE", p.licence.clone()),
        ("PRIMARY_SOURCE", p.source.clone()),
        ("AWG_URL", a.url.clone()),
        ("AWG_SHA", a.sha256.clone()),
        ("AWG_NAME", a.name.clone()),
        ("AWG_VERSION", a.version.clone()),
        ("AWG_LICENCE", a.licence.clone()),
        ("AWG_SOURCE", a.source.clone()),
        ("AWG_PORT", plan.ports.amneziawg_udp.to_string()),
        ("HY2_PORT", plan.ports.hysteria2_udp.to_string()),
        ("REALITY_PORT", plan.ports.reality_tcp.to_string()),
        ("OPEN_EXIT", u8::from(plan.ports.open_exit).to_string()),
        ("EXIT_FIRST", UDP_EXIT_RANGE.0.to_string()),
        ("EXIT_LAST", UDP_EXIT_RANGE.1.to_string()),
        ("HY2_SNI", plan.hysteria2_server_name.clone()),
        ("REALITY_TARGET", plan.reality_target.as_str().to_owned()),
        ("CLIENT_PUB", plan.awg_client_public_hex.clone()),
        ("JC", o.jc.to_string()),
        ("JMIN", o.jmin.to_string()),
        ("JMAX", o.jmax.to_string()),
        ("S1", o.s1.to_string()),
        ("S2", o.s2.to_string()),
        ("H1", o.h1.to_string()),
        ("H2", o.h2.to_string()),
        ("H3", o.h3.to_string()),
        ("H4", o.h4.to_string()),
        ("MACHINE", plan.cores.arch.machine().to_owned()),
        ("ARCH", plan.cores.arch.as_str().to_owned()),
        ("ORIGIN_PORT", ORIGIN_PORT.to_string()),
        ("ORIGIN_MAX", ORIGIN_MAX_BYTES.to_string()),
        ("EXIT_DENIED_V4", EXIT_DENIED_V4.join(" ")),
        ("EXIT_DENIED_V6", EXIT_DENIED_V6.join(" ")),
        ("TUN_SERVER", TUNNEL_SERVER.to_string()),
        ("TUN_CLIENT", TUNNEL_CLIENT.to_string()),
        ("TUN_PREFIX", TUNNEL_PREFIX.to_string()),
        (
            "SESSION_TYPE",
            dnet_config::session::SESSION_ENDPOINT_TYPE.to_owned(),
        ),
        ("SESSION_SERVER", SESSION_SERVER.to_string()),
        ("SESSION_ORIGIN", SESSION_ORIGIN.to_string()),
        ("SESSION_PREFIX", SESSION_PREFIX.to_string()),
        ("SESSION_PORT", SESSION_PORT.to_string()),
        ("SESSION_KEYS", session_keys(&plan.session)),
    ];
    // The keepalive is the standalone one, without its interpreter line: it is tested by itself, and the
    // same text is used here so the two cannot drift apart.
    let keepalive = crate::keepalive::script(&crate::keepalive::KeepalivePlan::default());
    let keepalive: String = keepalive.lines().skip(1).collect::<Vec<_>>().join("\n");
    let mut text = TEMPLATE
        .replace("@@KEEPALIVE@@", &keepalive)
        .replace("@@DEVICES_PROGRAM@@", crate::devices::program().trim_end())
        .replace("@@DOOR_INSTALL@@", crate::door::install_script().trim_end())
        .replace(
            "@@THROUGH_TUNNEL@@",
            &crate::door::THROUGH_TUNNEL.to_string(),
        )
        .replace("@@DOOR_PORT@@", &crate::door::PORT.to_string());
    for (name, value) in &fills {
        text = text.replace(&format!("@@{name}@@"), value);
    }
    debug_assert!(!text.contains("@@"), "a placeholder was left unfilled");
    if text.contains("@@") {
        return Err(BootstrapError::Invalid("the script template"));
    }
    Ok(text)
}

// ------------------------------------------------------------------ the report

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportWire {
    version: u32,
    amneziawg: AwgWire,
    hysteria2: Hy2Wire,
    reality: RealityWire,
    session: SessionWire,
    cores: CoresWire,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionWire {
    /// The server's session public key, 32 bytes in standard base64. Public.
    server_public_key: String,
    port: u16,
    server_address: Ipv4Addr,
    devices: Vec<DeviceWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceWire {
    address: Ipv4Addr,
    /// The device key the server was given: ties this report to the script that made it.
    public_key: String,
    /// The device's own login on the REALITY carrier, from a server that makes them (T213).
    #[serde(default)]
    carrier_id: Option<String>,
    /// The device's own login on the Hysteria 2 carrier (T216).
    #[serde(default)]
    hy2_login: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AwgWire {
    server_public_key_hex: String,
    listen_port: u16,
    client_address: Ipv4Addr,
    prefix_len: u8,
    /// The client key the server was given: ties this report to the script that made it.
    client_public_key_hex: String,
}

// `Debug` is deliberately not derived on the wire types: they hold secrets.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hy2Wire {
    server_port: u16,
    server_name: String,
    spki_sha256_hex: String,
    auth_password: String,
    obfs_password: String,
    cert_key_algorithm: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RealityWire {
    server_port: u16,
    target_domain: String,
    public_key: String,
    short_id: String,
    uuid: String,
    flow: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoresWire {
    primary_core: CoreWire,
    amneziawg: CoreWire,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoreWire {
    version: String,
    sha256: String,
}

/// Why a report was refused. No variant carries a value from the report: it holds secrets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReportError {
    #[error("the server printed no bootstrap report")]
    Missing,
    #[error("the server printed more than one bootstrap report")]
    Several,
    #[error("the bootstrap report is larger than {MAX_REPORT_BYTES} bytes")]
    TooLarge,
    #[error("the bootstrap report is malformed ({0})")]
    Malformed(&'static str),
    #[error("the bootstrap report is for format version {0}, which this version cannot read")]
    Version(u32),
    #[error("the bootstrap report has an invalid {0}")]
    Invalid(&'static str),
    /// The Hysteria 2 certificate is Ed25519 (T093: refused; Chrome QUIC mimicry cannot use it).
    #[error("the server made an Ed25519 certificate, which the Hysteria 2 profile cannot use")]
    Ed25519Certificate,
    /// The report says something other than what the client asked for.
    #[error("the server's report does not match what was asked for: {0}")]
    Mismatch(&'static str),
}

/// What the server reported, checked. The secrets are redacted from `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapReport {
    awg_server_public_key_hex: String,
    awg_port: u16,
    awg_client_address: Ipv4Addr,
    awg_prefix_len: u8,
    awg_client_public_hex: String,
    hy2_port: u16,
    hy2_server_name: String,
    hy2_spki: [u8; 32],
    hy2_auth: Secret,
    hy2_obfs: Secret,
    reality_port: u16,
    reality_target: TargetDomain,
    reality_public_key: RealityPublicKey,
    reality_short_id: Secret,
    reality_uuid: Secret,
    session_server_public_key: String,
    session_port: u16,
    session_server_address: Ipv4Addr,
    session_devices: Vec<(Ipv4Addr, String)>,
    /// The first device's own carrier login: the device the client is making credentials for.
    first_carrier_id: Option<Secret>,
    /// The first device's own Hysteria 2 login (T216).
    first_hy2_login: Option<Secret>,
    primary_sha256: String,
    primary_version: String,
    awg_sha256: String,
    awg_version: String,
}

fn is_hex(text: &str, even_len: std::ops::RangeInclusive<usize>) -> bool {
    even_len.contains(&text.len())
        && text.len().is_multiple_of(2)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_uuid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&groups)
            .all(|(len, g)| g.len() == *len && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl BootstrapReport {
    /// Find the report in what the script printed and check it. Exactly one report line is expected.
    pub fn parse(output: &str) -> Result<Self, ReportError> {
        let mut lines = output
            .lines()
            .filter_map(|line| line.strip_prefix(REPORT_PREFIX));
        let json = lines.next().ok_or(ReportError::Missing)?;
        if lines.next().is_some() {
            return Err(ReportError::Several);
        }
        if json.len() > MAX_REPORT_BYTES {
            return Err(ReportError::TooLarge);
        }
        // serde can quote the offending text, and this text is full of secrets: say only where.
        let wire: ReportWire = serde_json::from_str(json).map_err(|e| {
            use serde_json::error::Category;
            ReportError::Malformed(match e.classify() {
                Category::Io => "unreadable",
                Category::Syntax => "not valid JSON",
                Category::Data => "a field is missing, unknown or of the wrong type",
                Category::Eof => "ends unexpectedly",
            })
        })?;
        if wire.version != REPORT_VERSION {
            return Err(ReportError::Version(wire.version));
        }

        let a = wire.amneziawg;
        if !is_hex(&a.server_public_key_hex, 64..=64) {
            return Err(ReportError::Invalid("AmneziaWG public key"));
        }
        if a.listen_port == 0 || !(16..=30).contains(&a.prefix_len) {
            return Err(ReportError::Invalid("AmneziaWG address or port"));
        }
        if !is_hex(&a.client_public_key_hex, 64..=64) {
            return Err(ReportError::Invalid("AmneziaWG client key"));
        }

        let h = wire.hysteria2;
        let algorithm = h.cert_key_algorithm.to_ascii_lowercase();
        if algorithm.contains("ed25519") {
            return Err(ReportError::Ed25519Certificate);
        }
        if !(algorithm.starts_with("ecdsa") || algorithm.starts_with("rsa")) {
            return Err(ReportError::Invalid("certificate key algorithm"));
        }
        let spki = parse_spki_sha256_hex(&h.spki_sha256_hex)
            .ok_or(ReportError::Invalid("certificate pin"))?;
        if h.server_port == 0 || h.server_name.is_empty() {
            return Err(ReportError::Invalid("Hysteria 2 port or name"));
        }
        if h.auth_password.len() < 16 || h.obfs_password.len() < 16 {
            return Err(ReportError::Invalid("Hysteria 2 secrets"));
        }
        if h.auth_password == h.obfs_password {
            return Err(ReportError::Invalid(
                "Hysteria 2 secrets (they must differ)",
            ));
        }

        let r = wire.reality;
        if r.server_port == 0 {
            return Err(ReportError::Invalid("REALITY port"));
        }
        if !is_hex(&r.short_id, 2..=16) {
            return Err(ReportError::Invalid("REALITY short id"));
        }
        if !is_uuid(&r.uuid) {
            return Err(ReportError::Invalid("REALITY user id"));
        }
        if r.flow != "xtls-rprx-vision" {
            return Err(ReportError::Invalid("REALITY flow"));
        }
        let reality_target = TargetDomain::parse(&r.target_domain)
            .map_err(|_| ReportError::Invalid("REALITY target"))?;
        let reality_public_key = RealityPublicKey::parse(&r.public_key)
            .map_err(|_| ReportError::Invalid("REALITY public key"))?;

        for sha in [
            &wire.cores.primary_core.sha256,
            &wire.cores.amneziawg.sha256,
        ] {
            if !is_hex(sha, 64..=64) {
                return Err(ReportError::Invalid("core checksum"));
            }
        }

        let s = wire.session;
        if !is_base64_key(&s.server_public_key) {
            return Err(ReportError::Invalid("session public key"));
        }
        if s.port == 0 || s.server_address != SESSION_SERVER {
            return Err(ReportError::Invalid("session address or port"));
        }
        if s.devices.is_empty() || s.devices.len() > MAX_DEVICES {
            return Err(ReportError::Invalid("session devices"));
        }
        let mut session_devices = Vec::with_capacity(s.devices.len());
        let mut first_carrier_id = None;
        let mut first_hy2_login = None;
        for (i, device) in s.devices.into_iter().enumerate() {
            if !is_base64_key(&device.public_key) {
                return Err(ReportError::Invalid("session device key"));
            }
            if let Some(id) = &device.carrier_id {
                if id.len() != 36 || uuid::Uuid::try_parse(id).is_err() {
                    return Err(ReportError::Invalid("a device's carrier login"));
                }
            }
            if let Some(login) = &device.hy2_login {
                if !crate::devices::is_hy2_login(login) {
                    return Err(ReportError::Invalid("a device's Hysteria 2 login"));
                }
            }
            if i == 0 {
                first_carrier_id = device.carrier_id.clone().map(Secret::new);
                first_hy2_login = device.hy2_login.clone().map(Secret::new);
            }
            session_devices.push((device.address, device.public_key));
        }

        Ok(Self {
            awg_server_public_key_hex: a.server_public_key_hex,
            awg_port: a.listen_port,
            awg_client_address: a.client_address,
            awg_prefix_len: a.prefix_len,
            awg_client_public_hex: a.client_public_key_hex,
            hy2_port: h.server_port,
            hy2_server_name: h.server_name,
            hy2_spki: spki,
            hy2_auth: Secret::new(h.auth_password),
            hy2_obfs: Secret::new(h.obfs_password),
            reality_port: r.server_port,
            reality_target,
            reality_public_key,
            reality_short_id: Secret::new(r.short_id),
            reality_uuid: Secret::new(r.uuid),
            session_server_public_key: s.server_public_key,
            session_port: s.port,
            session_server_address: s.server_address,
            session_devices,
            first_carrier_id,
            first_hy2_login,
            primary_sha256: wire.cores.primary_core.sha256,
            primary_version: wire.cores.primary_core.version,
            awg_sha256: wire.cores.amneziawg.sha256,
            awg_version: wire.cores.amneziawg.version,
        })
    }

    /// The report must describe the machine that was asked for: the ports, the names, the tunnel address,
    /// and above all **the cores that were pinned** (PR-12: not whatever the server happens to run).
    pub fn check_against(&self, plan: &BootstrapPlan) -> Result<(), ReportError> {
        if self.awg_port != plan.ports.amneziawg_udp
            || self.hy2_port != plan.ports.hysteria2_udp
            || self.reality_port != plan.ports.reality_tcp
        {
            return Err(ReportError::Mismatch("the ports"));
        }
        if self.hy2_server_name != plan.hysteria2_server_name {
            return Err(ReportError::Mismatch("the Hysteria 2 server name"));
        }
        if self.reality_target != plan.reality_target {
            return Err(ReportError::Mismatch("the REALITY target"));
        }
        if self.awg_client_address != TUNNEL_CLIENT || self.awg_prefix_len != TUNNEL_PREFIX {
            return Err(ReportError::Mismatch("the tunnel address"));
        }
        if self.awg_client_public_hex != plan.awg_client_public_hex {
            return Err(ReportError::Mismatch("the client key"));
        }
        // The session: the port, the server's address, and exactly the devices that were asked for, with the
        // addresses they were to get, in order. A report that lists a device nobody asked for is refused.
        if self.session_port != SESSION_PORT || self.session_server_address != SESSION_SERVER {
            return Err(ReportError::Mismatch("the session address"));
        }
        let asked: Vec<(Ipv4Addr, &str)> = plan.session.devices().collect();
        let told: Vec<(Ipv4Addr, &str)> = self
            .session_devices
            .iter()
            .map(|(address, key)| (*address, key.as_str()))
            .collect();
        if asked != told {
            return Err(ReportError::Mismatch("the session devices"));
        }
        if self.primary_sha256 != plan.cores.primary_core.sha256
            || self.primary_version != plan.cores.primary_core.version
            || self.awg_sha256 != plan.cores.amneziawg.sha256
            || self.awg_version != plan.cores.amneziawg.version
        {
            return Err(ReportError::Mismatch("the installed cores"));
        }
        Ok(())
    }

    /// The server's session public key (32 bytes, standard base64). Public.
    pub fn session_server_public_key(&self) -> &str {
        &self.session_server_public_key
    }

    /// The address device number `index` has inside the session, if the server reported that many.
    pub fn session_device_address(&self, index: usize) -> Option<Ipv4Addr> {
        self.session_devices.get(index).map(|(address, _)| *address)
    }

    /// The credentials for the three profiles this endpoint serves, and the session over the carriers. `keys` is
    /// the client's own AmneziaWG key pair; `session_keys` is this device's session key pair (the device that the
    /// plan listed first, whose public half went into the script); `obfuscation` is the set that was put in the
    /// script; `origin` is where probes will fetch from.
    pub fn credentials(
        &self,
        keys: &ClientKeys,
        session_keys: &SessionKeys,
        obfuscation: ObfuscationParams,
        origin: Option<Origin>,
    ) -> EndpointCredentials {
        EndpointCredentials {
            session: self
                .session_devices
                .first()
                .map(|(address, _)| SessionBundle {
                    device_private_key: Secret::new(session_keys.private_b64()),
                    server_public_key: self.session_server_public_key.clone(),
                    device_address: *address,
                    session_port: self.session_port,
                    carrier_id: self.first_carrier_id.clone(),
                    hy2_login: self.first_hy2_login.clone(),
                }),
            amneziawg: Some(AmneziaWgCredentials {
                client_private_key: PrivateKey::new(keys.private_hex()),
                server_public_key: self.awg_server_public_key_hex.clone(),
                client_address: self.awg_client_address,
                prefix_len: self.awg_prefix_len,
                obfuscation,
                server_port: self.awg_port,
            }),
            hysteria2: Some(Hysteria2Bundle {
                server_port: self.hy2_port,
                credentials: Hysteria2Credentials {
                    auth_password: self.hy2_auth.clone(),
                    obfs_password: self.hy2_obfs.clone(),
                },
                endpoint: Hysteria2EndpointParams {
                    obfs: Hysteria2Obfs::Salamander,
                    trust: ServerTrust::PinnedPublicKey {
                        server_name: self.hy2_server_name.clone(),
                        spki_sha256: self.hy2_spki,
                    },
                },
            }),
            reality: Some(RealityBundle {
                server_port: self.reality_port,
                credentials: RealityCredentials {
                    uuid: self.reality_uuid.clone(),
                    short_id: self.reality_short_id.clone(),
                },
                endpoint: RealityEndpointParams {
                    target_domain: self.reality_target.clone(),
                    public_key: self.reality_public_key.clone(),
                    flow: VlessFlow::Vision,
                },
            }),
            measure_origin: origin,
        }
    }
}

#[cfg(test)]
mod tests;
