// SPDX-License-Identifier: GPL-3.0-or-later
//! T262 — the wire form of join codes and of who may use a server (ADR-0018).
//!
//! `CreateJoinCode` answers with the new device's pass (ADR-0019), `ListMembers` with who is on the server. As with every reply,
//! the reader takes it as untrusted: a text that is not what was promised is refused, not shown.

use dnet_config::invite::PASS_PREFIX;
use serde_json::{json, Map, Value};

use crate::protocol::IpcError;

/// The most devices a list may carry.
pub const MAX_MEMBERS: usize = 64;
/// What `CreateJoinCode` answers with.
#[derive(Clone, PartialEq, Eq)]
pub struct PassMade {
    /// The new device's way in. It holds that device's private key: shown to the person, never logged.
    pub pass: String,
    /// Whether the person who uses it may add others.
    pub can_invite: bool,
}

impl std::fmt::Debug for PassMade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PassMade")
            .field("can_invite", &self.can_invite)
            .finish_non_exhaustive()
    }
}

/// One device on a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The device's public key: what a removal names.
    pub key: String,
    pub name: String,
    pub owner: bool,
    pub can_invite: bool,
    pub invited_by: Option<String>,
    /// Whether it is this computer.
    pub me: bool,
}

/// What `ListMembers` answers with: this device, and everyone it may see (itself among them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberList {
    pub me: Member,
    pub members: Vec<Member>,
}

/// The random text an asker puts in `CreateJoinCode`, so only it can collect the code.
#[must_use]
pub fn is_claim(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether `text` has the shape of a device's public key: 32 bytes in base64.
#[must_use]
pub fn is_member_key(text: &str) -> bool {
    text.len() == 44
        && text.ends_with('=')
        && text[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn invalid(detail: impl Into<String>) -> IpcError {
    IpcError::InvalidRequest {
        detail: detail.into(),
    }
}

fn object(wire: &str) -> Result<Map<String, Value>, IpcError> {
    match serde_json::from_str::<Value>(wire) {
        Ok(Value::Object(o)) => Ok(o),
        _ => Err(invalid("the reply is not an object")),
    }
}

fn name_of(value: Option<&Value>) -> Result<String, IpcError> {
    value
        .and_then(Value::as_str)
        .filter(|n| dnet_config::invite::valid_name(n))
        .map(str::to_owned)
        .ok_or_else(|| invalid("a name is missing or not an allowed name"))
}

fn flag(o: &Map<String, Value>, name: &str) -> Result<bool, IpcError> {
    o.get(name)
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid(format!("`{name}` is missing or not yes or no")))
}

fn member_value(m: &Member) -> Value {
    json!({
        "key": m.key, "name": m.name, "owner": m.owner, "can_invite": m.can_invite,
        "invited_by": m.invited_by, "me": m.me,
    })
}

fn member(value: Option<&Value>) -> Result<Member, IpcError> {
    let o = value
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("a device in the list is not an object"))?;
    let key = o
        .get("key")
        .and_then(Value::as_str)
        .filter(|k| is_member_key(k))
        .ok_or_else(|| invalid("`key` is not a device's key"))?;
    let invited_by = match o.get("invited_by") {
        None | Some(Value::Null) => None,
        given => Some(name_of(given)?),
    };
    Ok(Member {
        key: key.to_owned(),
        name: name_of(o.get("name"))?,
        owner: flag(o, "owner")?,
        can_invite: flag(o, "can_invite")?,
        invited_by,
        me: flag(o, "me")?,
    })
}

pub fn encode_pass_made(reply: &PassMade) -> String {
    json!({ "pass": reply.pass, "can_invite": reply.can_invite }).to_string()
}

pub fn decode_pass_made(wire: &str) -> Result<PassMade, IpcError> {
    let o = object(wire)?;
    let pass = o
        .get("pass")
        .and_then(Value::as_str)
        .filter(|p| {
            p.starts_with(PASS_PREFIX)
                && p.len() <= crate::devices::MAX_INVITE_CHARS
                && p.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or_else(|| invalid("`pass` is not a pass"))?;
    Ok(PassMade {
        pass: pass.to_owned(),
        can_invite: flag(&o, "can_invite")?,
    })
}

pub fn encode_member_list(reply: &MemberList) -> String {
    json!({
        "me": member_value(&reply.me),
        "members": reply.members.iter().map(member_value).collect::<Vec<_>>(),
    })
    .to_string()
}

pub fn decode_member_list(wire: &str) -> Result<MemberList, IpcError> {
    let o = object(wire)?;
    let items = o
        .get("members")
        .and_then(Value::as_array)
        .filter(|a| a.len() <= MAX_MEMBERS)
        .ok_or_else(|| invalid("`members` is missing or too long"))?;
    Ok(MemberList {
        me: member(o.get("me"))?,
        members: items
            .iter()
            .map(|m| member(Some(m)))
            .collect::<Result<_, _>>()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(c: char) -> String {
        format!("{}=", c.to_string().repeat(43))
    }

    fn a_member() -> Member {
        Member {
            key: key('A'),
            name: "Ravi phone".into(),
            owner: false,
            can_invite: true,
            invited_by: Some("first device".into()),
            me: true,
        }
    }

    #[test]
    fn t269_the_replies_round_trip() {
        let made = PassMade {
            pass: "DNET-PASS-1:a2V5.aW52aXRl".into(),
            can_invite: false,
        };
        assert_eq!(decode_pass_made(&encode_pass_made(&made)), Ok(made.clone()));
        assert!(!format!("{made:?}").contains("a2V5"), "{made:?}");
        let list = MemberList {
            me: a_member(),
            members: vec![a_member()],
        };
        assert_eq!(decode_member_list(&encode_member_list(&list)), Ok(list));
    }

    #[test]
    fn t262_a_reply_that_is_not_what_was_promised_is_refused() {
        for wire in [
            "{}",
            r#"{"pass":"DNET-INVITE-1:aW52aXRl","can_invite":false}"#,
            r#"{"pass":"DNET-PASS-1:a key","can_invite":false}"#,
            r#"{"pass":"DNET-PASS-1:<img>\u0007","can_invite":false}"#,
            r#"{"pass":"DNET-PASS-1:a2V5.aW52aXRl"}"#,
        ] {
            assert!(decode_pass_made(wire).is_err(), "{wire}");
        }
        let hostile = Member {
            name: "<img src=x>".into(),
            ..a_member()
        };
        let list = MemberList {
            me: a_member(),
            members: vec![hostile],
        };
        assert!(decode_member_list(&encode_member_list(&list)).is_err());
        let long = MemberList {
            me: a_member(),
            members: vec![a_member(); MAX_MEMBERS + 1],
        };
        assert!(decode_member_list(&encode_member_list(&long)).is_err());
    }
}
