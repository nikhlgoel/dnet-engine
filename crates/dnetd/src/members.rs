// SPDX-License-Identifier: GPL-3.0-or-later
//! T262 — join codes and the people on a server, as the service does it (ADR-0018).
//!
//! The service holds the keys, so it is the service that talks to a server's door: the window only names a server and
//! says what it wants. Two things are remembered, both in memory only:
//!
//! - **The answer of an approved change** ([`Answers`]). The approval is given by another, elevated program, which
//!   gets the reply; the window asks again and is handed it, a failure included.
//! - **Nothing of a person added.** Their pass is handed to whoever asked and kept nowhere else (ADR-0019).
//!
//! How the door is reached is behind [`Door`], so the order of things is tested without a network.

use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use dnet_ipc::members::{Member, MemberList, PassMade};
use dnet_ipc::protocol::{IpcError, Request};
use dnet_provision::door::{self, targets, DoorError, JoinCode, Members, Op, CODE_LIFETIME_S};
use serde_json::Value;

use crate::devices::ServerFacts;

/// How long an approved change's answer waits to be asked for. As long as a code works.
pub const ANSWER_FOR_S: u64 = CODE_LIFETIME_S;
const MAX_ANSWERS: usize = 8;

/// How a server's door is reached.
pub trait Door: Send + Sync {
    fn join(
        &self,
        targets: &[SocketAddr],
        code: &JoinCode,
        name: &str,
        public_key: &str,
    ) -> Result<door::JoinAnswer, DoorError>;

    fn manage(
        &self,
        targets: &[SocketAddr],
        server_public_key: &str,
        device: &[u8; 32],
        op: &Op,
    ) -> Result<Value, DoorError>;

    /// The server's IPv4 address, which is what a code carries.
    fn resolve(&self, host: &str) -> Option<Ipv4Addr>;
}

/// The door over the real network. Its calls block.
pub struct NetworkDoor;

impl Door for NetworkDoor {
    fn join(
        &self,
        targets: &[SocketAddr],
        code: &JoinCode,
        name: &str,
        public_key: &str,
    ) -> Result<door::JoinAnswer, DoorError> {
        door::join(targets, code, name, public_key)
    }

    fn manage(
        &self,
        targets: &[SocketAddr],
        server_public_key: &str,
        device: &[u8; 32],
        op: &Op,
    ) -> Result<Value, DoorError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        door::manage(targets, server_public_key, device, op, now)
    }

    fn resolve(&self, host: &str) -> Option<Ipv4Addr> {
        if let Ok(ip) = host.parse() {
            return Some(ip);
        }
        (host, door::PORT)
            .to_socket_addrs()
            .ok()?
            .find_map(|a| match a {
                SocketAddr::V4(v4) => Some(*v4.ip()),
                SocketAddr::V6(_) => None,
            })
    }
}

/// Why a server could not be asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    NoSession,
    NoAddress,
    Door(DoorError),
}

impl From<DoorError> for Failure {
    fn from(error: DoorError) -> Self {
        Self::Door(error)
    }
}

impl From<Failure> for IpcError {
    fn from(failure: Failure) -> Self {
        let detail = match failure {
            Failure::NoSession => "this server has no private session, so it has no join codes; \
                                   run the newest setup script on it first"
                .to_owned(),
            Failure::NoAddress => {
                "this server's address could not be looked up, or it has no IPv4 \
                                   address; join codes need one"
                    .to_owned()
            }
            Failure::Door(DoorError::Unreachable) => {
                "DNet could not reach this server to do that. Connect to it first. If you are \
                 connected to it, adding people was never turned on for it: turn it on once"
                    .to_owned()
            }
            Failure::Door(error @ DoorError::Key) => {
                return IpcError::InternalError {
                    detail: error.to_string(),
                }
            }
            Failure::Door(error) => error.to_string(),
        };
        IpcError::InvalidRequest { detail }
    }
}

/// Ask the server `facts` something, as this device.
pub fn ask(
    door: &dyn Door,
    facts: &ServerFacts,
    through_tunnel: bool,
    op: &Op,
) -> Result<Value, Failure> {
    let session = facts
        .credentials
        .session
        .as_ref()
        .ok_or(Failure::NoSession)?;
    let key = session.device_key_bytes().ok_or(DoorError::Key)?;
    let address = door.resolve(&facts.host).ok_or(Failure::NoAddress)?;
    Ok(door.manage(
        &targets(address, through_tunnel),
        &session.server_public_key,
        &key,
        op,
    )?)
}

/// Give or take the right to add people. Giving it sends the server's details along: they are what a code made
/// by the other person hands out, so that only the owner says where a new person connects.
pub fn allow_op(facts: &ServerFacts, key: &str, allowed: bool) -> Result<Op, Failure> {
    let template = allowed
        .then(|| door::template(&facts.label, &facts.host, &facts.credentials))
        .transpose()?;
    Ok(Op::Allow {
        key: key.to_owned(),
        template,
    })
}

fn view(member: door::Member) -> Member {
    Member {
        key: member.public_key,
        name: member.name,
        owner: member.owner,
        can_invite: member.can_invite,
        invited_by: member.invited_by,
        me: member.me,
    }
}

/// Who is on the server, as far as this device may see.
pub fn list(
    door: &dyn Door,
    facts: &ServerFacts,
    through_tunnel: bool,
) -> Result<MemberList, Failure> {
    let read = Members::read(ask(door, facts, through_tunnel, &Op::List)?)?;
    Ok(MemberList {
        me: view(read.me),
        members: read.members.into_iter().map(view).collect(),
    })
}

/// Add a device to the server `facts`: the server is told to take one more, the join is done for that device, and
/// its pass is what comes back (ADR-0019). The server is only reached through the connection to it, or directly
/// where its door is open to the internet.
pub fn add_person(
    door: &dyn Door,
    facts: &ServerFacts,
    through_tunnel: bool,
    name: &str,
    can_invite: bool,
) -> Result<PassMade, Failure> {
    if facts.credentials.session.is_none() {
        return Err(Failure::NoSession);
    }
    let address = door.resolve(&facts.host).ok_or(Failure::NoAddress)?;
    let pass = door::add_device(
        address,
        name,
        can_invite,
        door::template(&facts.label, &facts.host, &facts.credentials)?,
        |op| match ask(door, facts, through_tunnel, op) {
            Ok(_) => Ok(()),
            Err(Failure::Door(error)) => Err(error),
            // The session and the address were both there above.
            Err(_) => Err(DoorError::Unreachable),
        },
        |code, name, key| door.join(&targets(address, through_tunnel), code, name, key),
    )?;
    Ok(PassMade { pass, can_invite })
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An approved change: what was asked, when it was approved and how it went.
type Answered = (Request, u64, Result<String, IpcError>);

/// The answers of approved changes, each handed over once.
#[derive(Default)]
pub struct Answers {
    waiting: Mutex<Vec<Answered>>,
}

impl Answers {
    fn current(&self, now_s: u64) -> MutexGuard<'_, Vec<Answered>> {
        let mut waiting = lock(&self.waiting);
        waiting.retain(|(_, at, _)| now_s.saturating_sub(*at) <= ANSWER_FOR_S);
        waiting
    }

    pub fn put(&self, request: Request, answer: Result<String, IpcError>, now_s: u64) {
        let mut waiting = self.current(now_s);
        waiting.retain(|(held, _, _)| *held != request);
        if waiting.len() >= MAX_ANSWERS {
            waiting.drain(..1);
        }
        waiting.push((request, now_s, answer));
    }

    pub fn take(&self, request: &Request, now_s: u64) -> Option<Result<String, IpcError>> {
        let mut waiting = self.current(now_s);
        let at = waiting.iter().position(|(held, _, _)| held == request)?;
        Some(waiting.remove(at).2)
    }
}

/// Changes whose result the person who asked needs to hear, though someone else approves them.
pub fn answers_later(request: &Request) -> bool {
    matches!(
        request,
        Request::CreateJoinCode { .. }
            | Request::RemoveMember { .. }
            | Request::SetMemberInvite { .. }
    )
}

/// A server's door played in memory, for the service's tests.
#[cfg(test)]
pub mod fake {
    use std::sync::Mutex;

    use dnet_config::invite::Invite;
    use serde_json::json;

    use super::*;

    /// What this device is to the server, and what the next join or request is told.
    #[derive(Default)]
    pub struct FakeDoor {
        pub owner: bool,
        pub can_invite: bool,
        /// Said instead of doing anything.
        pub refuse: Mutex<Option<DoorError>>,
        /// The last invite handed to the server: its key and template.
        invited: Mutex<Option<([u8; 32], String)>>,
        /// The public keys that asked to join, in order.
        pub joiners: Mutex<Vec<String>>,
        /// The requests made, by name, and the places they were sent.
        pub asked: Mutex<Vec<(String, Vec<SocketAddr>)>>,
    }

    pub fn key(c: char) -> String {
        // The last letter before the padding carries only two bits: "A" is always a good one.
        format!("{}A=", c.to_string().repeat(42))
    }

    impl FakeDoor {
        pub fn owner() -> Self {
            Self {
                owner: true,
                can_invite: true,
                ..Self::default()
            }
        }

        pub fn refusing(error: DoorError) -> Self {
            Self {
                refuse: Mutex::new(Some(error)),
                ..Self::owner()
            }
        }

        pub fn ops(&self) -> Vec<String> {
            lock(&self.asked).iter().map(|(op, _)| op.clone()).collect()
        }
    }

    impl Door for FakeDoor {
        fn join(
            &self,
            targets: &[SocketAddr],
            code: &JoinCode,
            name: &str,
            public_key: &str,
        ) -> Result<door::JoinAnswer, DoorError> {
            lock(&self.asked).push(("join".into(), targets.to_vec()));
            if let Some(error) = lock(&self.refuse).clone() {
                return Err(error);
            }
            lock(&self.joiners).push(public_key.to_owned());
            let invited = lock(&self.invited);
            let (psk, template) = invited.as_ref().ok_or(DoorError::WrongCode)?;
            if *psk != *code.psk()? {
                return Err(DoorError::WrongCode);
            }
            let read = Invite::decode(template).map_err(|_| DoorError::Reply)?;
            let session = read
                .credentials()
                .session
                .as_ref()
                .ok_or(DoorError::Reply)?;
            Ok(door::JoinAnswer {
                template: template.clone(),
                name: name.to_owned(),
                address: Ipv4Addr::new(10, 9, 0, 7),
                server_public_key: session.server_public_key.clone(),
                port: session.session_port,
                carrier_id: None,
                hy2_login: None,
            })
        }

        fn manage(
            &self,
            targets: &[SocketAddr],
            _server_public_key: &str,
            _device: &[u8; 32],
            op: &Op,
        ) -> Result<Value, DoorError> {
            let named = match op {
                Op::List => "list",
                Op::Invite { .. } => "invite",
                Op::Remove { .. } => "remove",
                Op::Leave => "leave",
                Op::Allow { .. } => "allow",
            };
            lock(&self.asked).push((named.into(), targets.to_vec()));
            if let Some(error) = lock(&self.refuse).clone() {
                return Err(error);
            }
            if let Op::Invite { psk, template, .. } = op {
                *lock(&self.invited) = Some((**psk, template.clone()));
            }
            let me = json!({
                "public_key": key('C'), "name": "first device", "owner": self.owner,
                "can_invite": self.can_invite, "invited_by": null, "me": true,
            });
            let other = json!({
                "public_key": key('B'), "name": "Ravi phone", "owner": false,
                "can_invite": false, "invited_by": "first device", "me": false,
            });
            Ok(match op {
                Op::List => json!({ "me": me, "members": [me, other] }),
                _ => json!({}),
            })
        }

        fn resolve(&self, host: &str) -> Option<Ipv4Addr> {
            host.parse().ok()
        }
    }
}
