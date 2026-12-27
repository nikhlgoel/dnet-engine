// SPDX-License-Identifier: GPL-3.0-or-later
//! T262 — join codes and who may hand them out (ADR-0018): the client's side of the protocol, and the program and
//! script that put the server's side (`door/dnet-door.py`) on a server.
//!
//! The code a person types holds the server's address and forty random bits. The inviter sends the server only a
//! key stretched from them; the person joining proves they have the same, and the server proves it back. A member
//! asks for things (a code, the list, a removal) by proving they hold their device's key.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use curve25519_dalek::montgomery::MontgomeryPoint;
use dnet_config::credentials::EndpointCredentials;
use dnet_config::invite::{self, valid_name, DeviceLogins, Invite};
use dnet_config::secret::Secret;
use hkdf::Hkdf;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::client_keys::SessionKeys;
use crate::devices::{is_device_key, is_hy2_login};

/// The port the door listens on: the other one restrictive networks let out.
pub const PORT: u16 = 80;

/// The address a member connected to the server reaches its door at, through the tunnel. Reserved for
/// documentation, so no real host has it; the server maps it to its own loopback.
pub const THROUGH_TUNNEL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// How long a code works.
pub const CODE_LIFETIME_S: u64 = 600;

const JOIN_PATH: &str = "/dnet/1/join";
const MANAGE_PATH: &str = "/dnet/1/manage";
const MAX_REPLY: usize = 64 * 1024;
const MAX_TEMPLATE: usize = 8 * 1024;
/// Crockford's base32: no I, L, O or U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DoorError {
    #[error("that is not a join code: check it and type it again")]
    Code,
    #[error(
        "the server did not take the code: it may be mistyped, already used, or older than ten minutes"
    )]
    WrongCode,
    #[error("the server could not be reached")]
    Unreachable,
    #[error("that code or link is damaged or incomplete: ask for it again")]
    Pass,
    #[error("this server has join codes turned off, or something in between answered for it")]
    NotThere,
    #[error("too many tries: wait a minute and try again")]
    TooMany,
    #[error("the server's answer could not be trusted")]
    Reply,
    #[error("you have not been given the right to add people to this server")]
    NotAllowed,
    #[error("only the owner of this server can do that")]
    OwnerOnly,
    #[error("this device is no longer on the server's list")]
    NotAMember,
    #[error("the owner cannot be removed")]
    OwnerStays,
    #[error("this server already has the most devices it can have: remove one first")]
    Full,
    #[error("the server has too many codes waiting: try again in ten minutes")]
    Busy,
    #[error("this device is already on that server")]
    AlreadyJoined,
    #[error("this device's clock is wrong")]
    Clock(u64),
    #[error("the server could not do it: run its setup script again")]
    Server,
    #[error("the keys could not be used")]
    Key,
    #[error("a name is 1 to 32 letters, digits, spaces, dots, dashes or underscores")]
    Name,
}

/// What the server said no to, as a word.
fn refusal(word: &str) -> DoorError {
    match word {
        "bad_code" => DoorError::WrongCode,
        "not_allowed" => DoorError::NotAllowed,
        "owner_only" => DoorError::OwnerOnly,
        "not_a_member" => DoorError::NotAMember,
        "owner_stays" => DoorError::OwnerStays,
        "full" => DoorError::Full,
        "busy" => DoorError::Busy,
        "already_joined" => DoorError::AlreadyJoined,
        _ => DoorError::Server,
    }
}

fn random<const N: usize>() -> Result<[u8; N], DoorError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| DoorError::Key)?;
    Ok(bytes)
}

/// Where a server's door may be reached: through the tunnel, when this device is connected to that very server, and
/// directly. Tried in that order.
#[must_use]
pub fn targets(address: Ipv4Addr, through_tunnel: bool) -> Vec<SocketAddr> {
    let direct = SocketAddr::from((address, PORT));
    if through_tunnel {
        vec![SocketAddr::from((THROUGH_TUNNEL, PORT)), direct]
    } else {
        vec![direct]
    }
}

// ------------------------------------------------------------------ the code

/// A join code: where the server is, and the secret that lets one device on to it.
pub struct JoinCode {
    address: Ipv4Addr,
    secret: Zeroizing<[u8; 5]>,
}

impl std::fmt::Debug for JoinCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "JoinCode {{ address: {}, secret: <redacted> }}",
            self.address
        )
    }
}

fn possible(address: Ipv4Addr) -> bool {
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_link_local())
}

fn check_byte(body: &[u8]) -> u8 {
    Sha256::new_with_prefix(b"dnet-code")
        .chain_update(body)
        .finalize()[0]
}

impl JoinCode {
    /// A new code for the server at `address`.
    pub fn new(address: Ipv4Addr) -> Result<Self, DoorError> {
        if !possible(address) {
            return Err(DoorError::Code);
        }
        Ok(Self::from_parts(address, random()?))
    }

    fn from_parts(address: Ipv4Addr, secret: [u8; 5]) -> Self {
        Self {
            address,
            secret: Zeroizing::new(secret),
        }
    }

    #[must_use]
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// `XXXX-XXXX-XXXX-XXXX`.
    #[must_use]
    pub fn text(&self) -> String {
        let mut bytes = [0u8; 10];
        bytes[..4].copy_from_slice(&self.address.octets());
        bytes[4..9].copy_from_slice(&*self.secret);
        bytes[9] = check_byte(&bytes[..9]);
        let bits = bytes
            .iter()
            .fold(0u128, |all, b| (all << 8) | u128::from(*b));
        let mut out = String::with_capacity(19);
        for i in 0..16 {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(char::from(ALPHABET[((bits >> (75 - 5 * i)) & 31) as usize]));
        }
        out
    }

    /// Read a code as a person typed or scanned it: any case, with or without dashes and spaces.
    pub fn parse(text: &str) -> Result<Self, DoorError> {
        if text.len() > 128 {
            return Err(DoorError::Code);
        }
        let mut bits = 0u128;
        let mut count = 0;
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            let value = ALPHABET
                .iter()
                .position(|a| char::from(*a) == c)
                .ok_or(DoorError::Code)?;
            count += 1;
            if count > 16 {
                return Err(DoorError::Code);
            }
            bits = (bits << 5) | value as u128;
        }
        if count != 16 {
            return Err(DoorError::Code);
        }
        let all = bits.to_be_bytes();
        let bytes = &all[6..];
        let address = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
        if bytes[9] != check_byte(&bytes[..9]) || !possible(address) {
            return Err(DoorError::Code);
        }
        let secret = bytes[4..9].try_into().map_err(|_| DoorError::Code)?;
        Ok(Self::from_parts(address, secret))
    }

    /// The key both ends make from the code. Slow on purpose (ADR-0018): it is what makes guessing cost something.
    pub fn psk(&self) -> Result<Zeroizing<[u8; 32]>, DoorError> {
        let params = scrypt::Params::new(15, 8, 1, 32).map_err(|_| DoorError::Key)?;
        let mut key = Zeroizing::new([0u8; 32]);
        scrypt::scrypt(&*self.secret, b"dnet-join-v1", &params, &mut *key)
            .map_err(|_| DoorError::Key)?;
        Ok(key)
    }
}

// ------------------------------------------------------------------ the sealing

fn key_for(material: &[u8], label: &[&[u8]]) -> Option<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"dnet-door-v1"), material)
        .expand(&label.concat(), &mut *key)
        .ok()?;
    Some(key)
}

/// Every key here is used for exactly one message, so the nonce is fixed (ADR-0018).
fn seal(material: &[u8], label: &[&[u8]], plain: &[u8]) -> Option<Vec<u8>> {
    let key = key_for(material, label)?;
    ChaCha20Poly1305::new_from_slice(&*key)
        .ok()?
        .encrypt(&[0u8; 12].into(), plain)
        .ok()
}

fn open(material: &[u8], label: &[&[u8]], sealed: &[u8]) -> Option<Vec<u8>> {
    let key = key_for(material, label)?;
    ChaCha20Poly1305::new_from_slice(&*key)
        .ok()?
        .decrypt(&[0u8; 12].into(), sealed)
        .ok()
}

fn dh(private: &[u8; 32], public: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    let shared = Zeroizing::new(MontgomeryPoint(*public).mul_clamped(*private).to_bytes());
    // A public key of small order would give a shared secret anyone knows.
    shared.iter().any(|b| *b != 0).then_some(shared)
}

fn key32(b64: &str) -> Result<Zeroizing<[u8; 32]>, DoorError> {
    let bytes = Zeroizing::new(STANDARD.decode(b64).map_err(|_| DoorError::Key)?);
    let key: [u8; 32] = bytes.as_slice().try_into().map_err(|_| DoorError::Key)?;
    Ok(Zeroizing::new(key))
}

fn split_reply(reply: &[u8]) -> Result<([u8; 32], &[u8]), DoorError> {
    if reply.len() < 48 {
        return Err(DoorError::Reply);
    }
    let (public, sealed) = reply.split_at(32);
    Ok((public.try_into().map_err(|_| DoorError::Reply)?, sealed))
}

// ------------------------------------------------------------------ joining

/// What a server answers a device it let on.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinAnswer {
    /// The invite the inviter's client made for the server to hand on; it carries no device's key.
    pub template: String,
    /// The name the server lists the new device under.
    pub name: String,
    pub address: Ipv4Addr,
    pub server_public_key: String,
    pub port: u16,
    #[serde(default)]
    pub carrier_id: Option<String>,
    #[serde(default)]
    pub hy2_login: Option<String>,
}

/// Not derived: the template and the logins are secrets.
impl std::fmt::Debug for JoinAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinAnswer")
            .field("name", &self.name)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl JoinAnswer {
    fn checked(self) -> Result<Self, DoorError> {
        let fine = !self.template.is_empty()
            && self.template.len() <= MAX_TEMPLATE
            && valid_name(&self.name)
            && dnet_config::session::is_device_address(self.address)
            && is_device_key(&self.server_public_key)
            && self.port != 0
            && self
                .carrier_id
                .as_deref()
                .is_none_or(|id| id.len() == 36 && uuid::Uuid::try_parse(id).is_ok())
            && self.hy2_login.as_deref().is_none_or(is_hy2_login);
        fine.then_some(self).ok_or(DoorError::Reply)
    }
}

/// One join: the request that was sent, and what is needed to read its answer.
pub struct JoinExchange {
    ephemeral: Zeroizing<[u8; 32]>,
    public: [u8; 32],
    psk: Zeroizing<[u8; 32]>,
}

impl JoinExchange {
    /// The request that asks to be let on as `name` with the device's public key.
    pub fn start(
        code: &JoinCode,
        name: &str,
        public_key: &str,
    ) -> Result<(Self, Vec<u8>), DoorError> {
        if !valid_name(name) {
            return Err(DoorError::Name);
        }
        if !is_device_key(public_key) {
            return Err(DoorError::Key);
        }
        let psk = code.psk()?;
        let ephemeral = Zeroizing::new(random::<32>()?);
        let public = MontgomeryPoint::mul_base_clamped(*ephemeral).to_bytes();
        let request = json!({ "name": name, "public_key": public_key }).to_string();
        let sealed =
            seal(&*psk, &[b"join request", &public], request.as_bytes()).ok_or(DoorError::Key)?;
        let body = [public.as_slice(), &sealed].concat();
        Ok((
            Self {
                ephemeral,
                public,
                psk,
            },
            body,
        ))
    }

    /// Read the answer. Only a server that has the code can have written one that opens.
    pub fn finish(&self, reply: &[u8]) -> Result<JoinAnswer, DoorError> {
        let (theirs, sealed) = split_reply(reply)?;
        let shared = dh(&self.ephemeral, &theirs).ok_or(DoorError::Reply)?;
        let material = Zeroizing::new([shared.as_slice(), self.psk.as_slice()].concat());
        let plain = Zeroizing::new(
            open(&material, &[b"join reply", &self.public, &theirs], sealed)
                .ok_or(DoorError::Reply)?,
        );
        serde_json::from_slice::<JoinAnswer>(&plain)
            .map_err(|_| DoorError::Reply)?
            .checked()
    }
}

// ------------------------------------------------------------------ what a member asks

/// What a member asks the server to do.
#[derive(Clone)]
pub enum Op {
    /// Who is on the server, as far as this member may see.
    List,
    /// Remember a code: the key stretched from it, what to hand the person, and whether they may invite others.
    Invite {
        psk: Zeroizing<[u8; 32]>,
        can_invite: bool,
        template: String,
    },
    Remove {
        key: String,
    },
    Leave,
    /// Give the right to invite, or take it away. Giving it carries the server's details (the owner's own
    /// [`template`]) for the codes the other person makes; `None` takes the right away.
    Allow {
        key: String,
        template: Option<String>,
    },
}

impl Op {
    fn wire(&self, ts: u64) -> Result<Value, DoorError> {
        Ok(match self {
            Self::List => json!({ "op": "list", "ts": ts }),
            Self::Invite {
                psk,
                can_invite,
                template,
            } => {
                let id: String = random::<16>()?.iter().map(|b| format!("{b:02x}")).collect();
                json!({ "op": "invite", "ts": ts, "id": id, "psk": STANDARD.encode(**psk),
                        "can_invite": can_invite, "template": template })
            }
            Self::Remove { key } => json!({ "op": "remove", "ts": ts, "key": key }),
            Self::Leave => json!({ "op": "leave", "ts": ts }),
            Self::Allow { key, template } => {
                json!({ "op": "allow", "ts": ts, "key": key,
                        "allowed": template.is_some(), "template": template })
            }
        })
    }
}

/// One thing a member asked, and what is needed to read the answer.
pub struct ManageExchange {
    ephemeral: Zeroizing<[u8; 32]>,
    public: [u8; 32],
    shared: Zeroizing<Vec<u8>>,
}

impl ManageExchange {
    /// `server_public_key` is the server's session key this device already holds; `device` is this device's private
    /// key, which proves who is asking.
    pub fn start(
        server_public_key: &str,
        device: &[u8; 32],
        op: &Op,
        now_s: u64,
    ) -> Result<(Self, Vec<u8>), DoorError> {
        let server = key32(server_public_key)?;
        let device_public = MontgomeryPoint::mul_base_clamped(*device).to_bytes();
        let ephemeral = Zeroizing::new(random::<32>()?);
        let public = MontgomeryPoint::mul_base_clamped(*ephemeral).to_bytes();
        let es = dh(&ephemeral, &server).ok_or(DoorError::Key)?;
        let ss = dh(device, &server).ok_or(DoorError::Key)?;
        let who = seal(&*es, &[b"manage key", &public], &device_public).ok_or(DoorError::Key)?;
        let shared = Zeroizing::new([es.as_slice(), ss.as_slice()].concat());
        let request = Zeroizing::new(op.wire(now_s)?.to_string());
        let sealed = seal(
            &shared,
            &[b"manage request", &public, &device_public],
            request.as_bytes(),
        )
        .ok_or(DoorError::Key)?;
        let body = [public.as_slice(), &who, &sealed].concat();
        Ok((
            Self {
                ephemeral,
                public,
                shared,
            },
            body,
        ))
    }

    /// The server's answer to what was asked.
    pub fn finish(&self, reply: &[u8]) -> Result<Value, DoorError> {
        let (theirs, sealed) = split_reply(reply)?;
        let ee = dh(&self.ephemeral, &theirs).ok_or(DoorError::Reply)?;
        let material = Zeroizing::new([self.shared.as_slice(), ee.as_slice()].concat());
        let plain = open(&material, &[b"manage reply", &self.public, &theirs], sealed)
            .ok_or(DoorError::Reply)?;
        let answer: Value = serde_json::from_slice(&plain).map_err(|_| DoorError::Reply)?;
        match (
            answer.get("ok"),
            answer.get("error").and_then(Value::as_str),
        ) {
            (Some(ok), None) => Ok(ok.clone()),
            (None, Some("clock")) => answer
                .get("now")
                .and_then(Value::as_u64)
                .map_or(Err(DoorError::Reply), |now| Err(DoorError::Clock(now))),
            (None, Some(word)) => Err(refusal(word)),
            _ => Err(DoorError::Reply),
        }
    }
}

/// One person on a server, as the server lists them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub public_key: String,
    pub name: String,
    pub owner: bool,
    pub can_invite: bool,
    /// The name of whoever invited them, when the server knows and still lists them.
    pub invited_by: Option<String>,
    /// Whether this is the device that asked.
    pub me: bool,
}

/// Who this device is on a server, and who it may see there.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Members {
    pub me: Member,
    pub members: Vec<Member>,
}

impl Members {
    pub fn read(answer: Value) -> Result<Self, DoorError> {
        let list: Self = serde_json::from_value(answer).map_err(|_| DoorError::Reply)?;
        let fine = |m: &Member| {
            is_device_key(&m.public_key)
                && valid_name(&m.name)
                && m.invited_by.as_deref().is_none_or(valid_name)
        };
        (list.members.len() <= 64 && fine(&list.me) && list.members.iter().all(fine))
            .then_some(list)
            .ok_or(DoorError::Reply)
    }
}

// ------------------------------------------------------------------ over the network

/// Send one request to the door at `target` and give back the body of its answer. Plain HTTP/1.0, so that a proxy
/// on the way passes it on; what matters is sealed inside.
fn post(target: SocketAddr, path: &str, body: &[u8], wait: Duration) -> Result<Vec<u8>, DoorError> {
    let gone = |_: std::io::Error| DoorError::Unreachable;
    let started = Instant::now();
    let mut stream =
        TcpStream::connect_timeout(&target, wait.min(Duration::from_secs(6))).map_err(gone)?;
    stream.set_read_timeout(Some(wait)).map_err(gone)?;
    stream.set_write_timeout(Some(wait)).map_err(gone)?;
    let head = format!(
        "POST {path} HTTP/1.0\r\nHost: {}\r\nContent-Type: application/octet-stream\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        target.ip(),
        body.len()
    );
    stream.write_all(head.as_bytes()).map_err(gone)?;
    stream.write_all(body).map_err(gone)?;
    let mut all = Vec::new();
    let mut part = [0u8; 4096];
    loop {
        let read = stream.read(&mut part).map_err(gone)?;
        if read == 0 {
            break;
        }
        all.extend_from_slice(&part[..read]);
        if all.len() > MAX_REPLY || started.elapsed() > wait * 2 {
            return Err(DoorError::Reply);
        }
    }
    read_response(&all)
}

fn read_response(all: &[u8]) -> Result<Vec<u8>, DoorError> {
    let end = all
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(DoorError::NotThere)?;
    let head = std::str::from_utf8(&all[..end]).map_err(|_| DoorError::NotThere)?;
    let body = &all[end + 4..];
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(DoorError::NotThere)?;
    match status {
        200 => Ok(body.to_vec()),
        403 => Err(DoorError::WrongCode),
        409 => Err(refusal(std::str::from_utf8(body).unwrap_or(""))),
        429 => Err(DoorError::TooMany),
        _ => Err(DoorError::NotThere),
    }
}

/// Try each place the door may be reached at, in order; the first that is reachable answers.
fn post_any(
    targets: &[SocketAddr],
    path: &str,
    body: &[u8],
    wait: Duration,
) -> Result<Vec<u8>, DoorError> {
    let mut last = DoorError::Unreachable;
    for target in targets {
        match post(*target, path, body, wait) {
            Err(e @ DoorError::Unreachable) => last = e,
            other => return other,
        }
    }
    Err(last)
}

/// Redeem `code` for this device. Blocking; the server checks its new configuration before answering.
pub fn join(
    targets: &[SocketAddr],
    code: &JoinCode,
    name: &str,
    public_key: &str,
) -> Result<JoinAnswer, DoorError> {
    let (exchange, body) = JoinExchange::start(code, name, public_key)?;
    let reply = post_any(targets, JOIN_PATH, &body, Duration::from_secs(45))?;
    exchange.finish(&reply)
}

/// Ask the server something as a member. A clock that disagrees with the server's is allowed for once.
pub fn manage(
    targets: &[SocketAddr],
    server_public_key: &str,
    device: &[u8; 32],
    op: &Op,
    now_s: u64,
) -> Result<Value, DoorError> {
    let ask = |at: u64| {
        let (exchange, body) = ManageExchange::start(server_public_key, device, op, at)?;
        let reply = post_any(targets, MANAGE_PATH, &body, Duration::from_secs(45))?;
        exchange.finish(&reply)
    };
    match ask(now_s) {
        Err(DoorError::Clock(server_now)) => ask(server_now),
        other => other,
    }
}

// ------------------------------------------------------------------ what the clients make of it

fn public_of(private: &[u8; 32]) -> String {
    SessionKeys::from_private(*private).public_b64().to_owned()
}

/// What an inviter leaves with the server to hand to the person: the server's details with no device's key in them.
/// It is an ordinary invite (ADR-0013), so the person's client reads it as strictly as a pasted one.
pub fn template(
    label: &str,
    host: &str,
    credentials: &EndpointCredentials,
) -> Result<String, DoorError> {
    let session = credentials.session.as_ref().ok_or(DoorError::Key)?;
    let own = public_of(&*session.device_key_bytes().ok_or(DoorError::Key)?);
    Invite::new(
        label,
        host,
        credentials,
        session.device_address,
        &own,
        DeviceLogins::default(),
    )
    .and_then(|invite| invite.encode())
    .map_err(|_| DoorError::Key)
}

/// A server a device has just joined, ready to save.
pub struct Joined {
    pub label: String,
    pub host: String,
    pub credentials: EndpointCredentials,
}

/// The invite that what the server answered makes for this device, and its private key checked against it.
fn invite_from(answer: &JoinAnswer, device_private_key: &str) -> Result<Invite, DoorError> {
    let template = Invite::decode(&answer.template).map_err(|_| DoorError::Reply)?;
    let theirs = template
        .credentials()
        .session
        .as_ref()
        .ok_or(DoorError::Reply)?;
    if theirs.server_public_key != answer.server_public_key || theirs.session_port != answer.port {
        return Err(DoorError::Reply);
    }
    Invite::new(
        template.label(),
        template.host(),
        template.credentials(),
        answer.address,
        &public_of(&*key32(device_private_key)?),
        DeviceLogins {
            carrier_id: answer.carrier_id.as_deref(),
            hy2_login: answer.hy2_login.as_deref(),
        },
    )
    .map_err(|_| DoorError::Reply)
}

fn accepted(invite: Invite, device_private_key: &str) -> Result<Joined, DoorError> {
    let label = invite.label().to_owned();
    let host = invite.host().to_owned();
    let credentials = invite
        .accept(Secret::new(device_private_key.to_owned()))
        .map_err(|_| DoorError::Reply)?;
    Ok(Joined {
        label,
        host,
        credentials,
    })
}

/// Put what the server answered together with the device's own key.
pub fn joined(answer: &JoinAnswer, device_private_key: &str) -> Result<Joined, DoorError> {
    accepted(invite_from(answer, device_private_key)?, device_private_key)
}

// ------------------------------------------------------------------ a pass (ADR-0019)

pub use dnet_config::invite::PASS_PREFIX;

/// The pass for a device the server has just added: its private key and the invite made for it, packed short
/// (T269) so that a camera reads the code first time. Whoever holds the text holds the device's place on the
/// server, until that device is removed.
pub fn pass(answer: &JoinAnswer, device_private_key: &str) -> Result<String, DoorError> {
    let invite = invite_from(answer, device_private_key)?
        .packed()
        .map_err(|_| DoorError::Reply)?;
    let key = key32(device_private_key)?;
    let check = key_check(&key)?;
    // Sized once: a buffer that grows leaves the key behind in the memory it moved out of.
    let mut bytes = Zeroizing::new(Vec::with_capacity(key.len() + check.len() + invite.len()));
    bytes.extend_from_slice(&*key);
    bytes.extend_from_slice(&check);
    bytes.extend_from_slice(&invite);
    Ok(format!("{PASS_PREFIX}{}", URL_SAFE_NO_PAD.encode(&*bytes)))
}

/// The first bytes of the key's public half, carried beside it, so that a pass whose key was damaged on the way is
/// refused when it is read and not when it first fails to connect.
fn key_check(key: &[u8; 32]) -> Result<[u8; 4], DoorError> {
    let public = STANDARD
        .decode(public_of(key))
        .map_err(|_| DoorError::Key)?;
    public.first_chunk::<4>().copied().ok_or(DoorError::Key)
}

/// Read a pasted or scanned pass. `None` for text that is not one; words around it and line breaks are allowed, and
/// what is inside is checked as strictly as any invite.
#[must_use]
pub fn read_pass(pasted: &str) -> Option<Result<Joined, DoorError>> {
    if pasted.len() > invite::MAX_PASTE_LEN {
        return None;
    }
    let (_, rest) = pasted.split_once(PASS_PREFIX)?;
    Some(open_pass(rest))
}

/// How many lines a pasted pass may be broken into.
const MAX_PASS_PIECES: usize = 40;

fn open_pass(rest: &str) -> Result<Joined, DoorError> {
    // A message app may break a long link over lines: the pieces are put back together and the longest reading
    // is tried first, so that words after it fall away.
    let mut text = Zeroizing::new(String::with_capacity(rest.len()));
    let mut ends = Vec::new();
    for piece in rest.split_whitespace().take(MAX_PASS_PIECES) {
        let head = piece
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .unwrap_or(piece.len());
        if head == 0 {
            break;
        }
        text.push_str(&piece[..head]);
        ends.push(text.len());
        if head < piece.len() {
            break;
        }
    }
    ends.iter()
        .rev()
        .find_map(|end| opened(&text[..*end]))
        .ok_or(DoorError::Pass)
}

fn opened(token: &str) -> Option<Joined> {
    let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(token).ok()?);
    let (key, rest) = bytes.split_first_chunk::<32>()?;
    let (check, invite) = rest.split_first_chunk::<4>()?;
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(*key);
    if *check != key_check(&key).ok()? {
        return None;
    }
    let invite = Invite::unpacked(invite, &public_of(&key)).ok()?;
    let private = Zeroizing::new(STANDARD.encode(*key));
    accepted(invite, &private).ok()
}

/// Let one more device on to the server and answer with its pass: a code is made and redeemed here, for a key made
/// here. `invite` asks the server, as this member, to hold the code; `redeem` uses it.
pub fn add_device(
    address: Ipv4Addr,
    name: &str,
    can_invite: bool,
    template: String,
    invite: impl FnOnce(&Op) -> Result<(), DoorError>,
    redeem: impl FnOnce(&JoinCode, &str, &str) -> Result<JoinAnswer, DoorError>,
) -> Result<String, DoorError> {
    let code = JoinCode::new(address)?;
    invite(&Op::Invite {
        psk: code.psk()?,
        can_invite,
        template,
    })?;
    let keys = SessionKeys::generate().map_err(|_| DoorError::Key)?;
    let answer = redeem(&code, name, keys.public_b64())?;
    pass(&answer, keys.private_b64())
}

// ------------------------------------------------------------------ the server's side

const PROGRAM: &str = include_str!("door/dnet-door.py");
const INSTALL: &str = include_str!("door/install.sh");

fn unix_lines(text: &str) -> String {
    // A checkout on Windows may have turned the line ends; a server's shell would not take them.
    text.replace("\r\n", "\n")
}

/// The door's program, with the session's own constants filled in.
#[must_use]
pub fn program() -> String {
    unix_lines(PROGRAM)
        .replace("@@DOOR_PORT@@", &PORT.to_string())
        .replace(
            "@@SESSION_PORT@@",
            &dnet_config::session::SESSION_PORT.to_string(),
        )
        .replace(
            "@@MAX_DEVICES@@",
            &dnet_config::session::MAX_DEVICES.to_string(),
        )
}

/// The script that turns join codes on, on a server that is set up. Safe to run again. It holds no secret.
#[must_use]
pub fn install_script() -> String {
    unix_lines(INSTALL)
        .replace(
            "@@HEAD@@",
            crate::devices::head("turn on join codes").trim_end(),
        )
        .replace("@@DOOR_PROGRAM@@", program().trim_end())
        .replace("@@DOOR_PORT@@", &PORT.to_string())
        .replace("@@THROUGH_TUNNEL@@", &THROUGH_TUNNEL.to_string())
        .replace(
            "@@SESSION_ORIGIN@@",
            &dnet_config::session::SESSION_ORIGIN.to_string(),
        )
        .replace(
            "@@ORIGIN_PORT@@",
            &crate::bootstrap::ORIGIN_PORT.to_string(),
        )
}

#[cfg(test)]
mod tests;
