// SPDX-License-Identifier: GPL-3.0-or-later
//! T262 — join codes and the people on a server, from a phone (ADR-0018). The same protocol a computer speaks
//! (`dnet_provision::door`); the app hands in what it stored for the server and gets back what to show.
//!
//! These calls go to the network and block for as long as the server takes, so the app gives them their own thread.

use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dnet_config::credentials::EndpointCredentials;
use dnet_provision::client_keys::SessionKeys;
use dnet_provision::door::{self, targets, DoorError, JoinCode, Members, Op, CODE_LIFETIME_S};
use serde_json::{json, Value};

use crate::{fields, join, text, Answer};

/// One thing asked of a server's door as a member of it.
type Manage<'a> = &'a dyn Fn(&[SocketAddr], &str, &[u8; 32], &Op) -> Result<Value, DoorError>;

fn over_the_network(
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

/// The server's IPv4 address, which is what a code carries.
fn resolve(host: &str) -> Result<Ipv4Addr, String> {
    if let Ok(address) = host.parse() {
        return Ok(address);
    }
    (host, door::PORT)
        .to_socket_addrs()
        .ok()
        .and_then(|mut found| {
            found.find_map(|a| match a {
                SocketAddr::V4(v4) => Some(*v4.ip()),
                SocketAddr::V6(_) => None,
            })
        })
        .ok_or_else(|| {
            "this server's address could not be looked up, or it has no IPv4 address".to_owned()
        })
}

fn said(error: DoorError) -> String {
    match error {
        DoorError::Unreachable => {
            "the server could not be reached. If join codes were never turned \
             on for this server, turn them on from DNet Engine on a computer"
                .to_owned()
        }
        other => other.to_string(),
    }
}

/// What the app stored about the server: how to reach it and this phone's keys for it.
struct Server {
    host: String,
    credentials: EndpointCredentials,
    /// Whether the phone is connected to this very server.
    connected: bool,
}

fn server(args: &Value) -> Result<Server, String> {
    Ok(Server {
        host: text(args, "host")?.to_owned(),
        credentials: EndpointCredentials::from_plaintext_json(
            text(args, "credentials")?.as_bytes(),
        )
        .map_err(|_| "what is stored for this server could not be read".to_owned())?,
        connected: args.get("connected").and_then(Value::as_bool) == Some(true),
    })
}

fn ask(server: &Server, manage: Manage<'_>, op: &Op) -> Result<Value, String> {
    let session =
        server.credentials.session.as_ref().ok_or_else(|| {
            "this server is set up in an older way: it has no join codes".to_owned()
        })?;
    let key = session
        .device_key_bytes()
        .ok_or_else(|| said(DoorError::Key))?;
    let address = resolve(&server.host)?;
    manage(
        &targets(address, server.connected),
        &session.server_public_key,
        &key,
        op,
    )
    .map_err(said)
}

fn view(member: &door::Member) -> Value {
    json!({
        "key": member.public_key, "name": member.name, "owner": member.owner,
        "canInvite": member.can_invite, "invitedBy": member.invited_by, "me": member.me,
    })
}

/// Join the server a code was made for, with the key the app made for it.
pub(crate) fn join_code(args: &Value) -> Answer {
    let code = JoinCode::parse(text(args, "code")?).map_err(said)?;
    // Joining again would take a second place on the server and leave the first one dead.
    let held = args.get("held").and_then(Value::as_array);
    if held
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|host| resolve(host) == Ok(code.address()))
    {
        return Err("this phone already has that server: remove it first".to_owned());
    }
    let private = text(args, "privateKey")?;
    let bytes: [u8; 32] = STANDARD
        .decode(private)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "this phone's key could not be read".to_owned())?;
    let public = SessionKeys::from_private(bytes).public_b64().to_owned();
    // The code carries the address, so there is nothing stored to reach it through a tunnel with.
    let answer = door::join(
        &targets(code.address(), false),
        &code,
        text(args, "name")?,
        &public,
    )
    .map_err(said)?;
    let joined = door::joined(&answer, private).map_err(said)?;
    join::server_fields(&joined.label, &joined.host, &joined.credentials)
}

/// Who is on the server, as far as this phone may see.
pub(crate) fn list(args: &Value) -> Answer {
    list_with(args, &over_the_network)
}

fn list_with(args: &Value, manage: Manage<'_>) -> Answer {
    let answer = ask(&server(args)?, manage, &Op::List)?;
    let read = Members::read(answer).map_err(said)?;
    fields(json!({
        "me": view(&read.me),
        "members": read.members.iter().map(view).collect::<Vec<_>>(),
    }))
}

/// Make a code that lets one more device on.
pub(crate) fn make_code(args: &Value) -> Answer {
    make_code_with(args, &over_the_network)
}

fn make_code_with(args: &Value, manage: Manage<'_>) -> Answer {
    let server = server(args)?;
    let can_invite = args.get("canInvite").and_then(Value::as_bool) == Some(true);
    let code = JoinCode::new(resolve(&server.host)?).map_err(said)?;
    let op = Op::Invite {
        psk: code.psk().map_err(said)?,
        can_invite,
        template: door::template(text(args, "label")?, &server.host, &server.credentials)
            .map_err(said)?,
    };
    ask(&server, manage, &op)?;
    fields(json!({
        "code": code.text(), "validForSeconds": CODE_LIFETIME_S, "canInvite": can_invite,
    }))
}

/// Remove someone, give or take the right to add people, or leave.
pub(crate) fn change(args: &Value) -> Answer {
    change_with(args, &over_the_network)
}

fn change_with(args: &Value, manage: Manage<'_>) -> Answer {
    let server = server(args)?;
    let key = || text(args, "key").map(str::to_owned);
    let what = text(args, "change")?;
    let op = match what {
        "remove" => Op::Remove { key: key()? },
        "allow" => Op::Allow {
            key: key()?,
            template: Some(
                door::template(text(args, "label")?, &server.host, &server.credentials)
                    .map_err(said)?,
            ),
        },
        "disallow" => Op::Allow {
            key: key()?,
            template: None,
        },
        "leave" => Op::Leave,
        _ => return Err("this version of the app does not know that change".to_owned()),
    };
    match ask(&server, manage, &op) {
        // Already gone from the server is as good as having left it.
        Err(reason) if what == "leave" && reason == DoorError::NotAMember.to_string() => {}
        other => {
            other?;
        }
    }
    fields(json!({}))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use dnet_config::credentials::{RealityBundle, SessionBundle};
    use dnet_config::reality::{
        RealityCredentials, RealityEndpointParams, RealityPublicKey, TargetDomain, VlessFlow,
    };
    use dnet_config::secret::Secret;

    use super::*;

    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    fn server_args(connected: bool) -> Value {
        let credentials = EndpointCredentials {
            session: Some(SessionBundle {
                device_private_key: Secret::new(key(5)),
                server_public_key: key(6),
                device_address: Ipv4Addr::new(10, 9, 0, 2),
                session_port: dnet_config::session::SESSION_PORT,
                carrier_id: None,
                hy2_login: None,
            }),
            // A session rides one of these; which one does not matter here.
            reality: Some(RealityBundle {
                server_port: 443,
                credentials: RealityCredentials {
                    uuid: Secret::new("3f2a9c1e-5b7d-4e8a-9f10-2c4b6d8e0a12"),
                    short_id: Secret::new("0123456789abcdef"),
                },
                endpoint: RealityEndpointParams {
                    target_domain: TargetDomain::parse("www.example.com").unwrap(),
                    public_key: RealityPublicKey::parse(
                        "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
                    )
                    .unwrap(),
                    flow: VlessFlow::Vision,
                },
            }),
            ..EndpointCredentials::default()
        };
        json!({
            "host": "203.0.113.7",
            "label": "Home",
            "connected": connected,
            "credentials": String::from_utf8(credentials.to_plaintext_json().unwrap()).unwrap(),
        })
    }

    fn with(mut args: Value, name: &str, value: Value) -> Value {
        args[name] = value;
        args
    }

    fn asked(seen: &RefCell<Vec<Vec<SocketAddr>>>) -> Vec<Vec<String>> {
        seen.borrow()
            .iter()
            .map(|t| t.iter().map(ToString::to_string).collect())
            .collect()
    }

    #[test]
    fn t262_the_door_is_asked_through_the_tunnel_only_when_connected_to_that_server() {
        let seen = RefCell::new(Vec::new());
        let manage = |targets: &[SocketAddr], _: &str, _: &[u8; 32], _: &Op| {
            seen.borrow_mut().push(targets.to_vec());
            Ok(json!(true))
        };
        for connected in [false, true] {
            let args = with(server_args(connected), "change", json!("leave"));
            change_with(&args, &manage).unwrap();
        }
        assert_eq!(
            asked(&seen),
            [
                vec!["203.0.113.7:80".to_owned()],
                vec!["192.0.2.1:80".to_owned(), "203.0.113.7:80".to_owned()],
            ]
        );
    }

    #[test]
    fn t262_leaving_a_server_that_already_forgot_the_phone_succeeds_and_nothing_else_does() {
        let gone = |_: &[SocketAddr], _: &str, _: &[u8; 32], _: &Op| Err(DoorError::NotAMember);
        let leave = with(server_args(false), "change", json!("leave"));
        assert!(change_with(&leave, &gone).is_ok());
        let remove = with(
            with(server_args(false), "change", json!("remove")),
            "key",
            json!(key(9)),
        );
        assert!(change_with(&remove, &gone).is_err());
        let owner = |_: &[SocketAddr], _: &str, _: &[u8; 32], _: &Op| Err(DoorError::OwnerStays);
        assert_eq!(
            change_with(&leave, &owner).unwrap_err(),
            "the owner cannot be removed"
        );
        let nonsense = with(server_args(false), "change", json!("burn"));
        assert!(change_with(&nonsense, &gone).is_err());
    }

    #[test]
    fn t262_a_code_is_shown_only_once_the_server_has_taken_it() {
        let args = with(server_args(false), "canInvite", json!(true));
        let taken = |_: &[SocketAddr], _: &str, _: &[u8; 32], op: &Op| {
            assert!(matches!(
                op,
                Op::Invite {
                    can_invite: true,
                    ..
                }
            ));
            Ok(json!(true))
        };
        let made = make_code_with(&args, &taken).unwrap();
        let code = JoinCode::parse(made["code"].as_str().unwrap()).unwrap();
        assert_eq!(code.address(), Ipv4Addr::new(203, 0, 113, 7));
        assert_eq!(made["validForSeconds"], json!(600));

        let refused = |_: &[SocketAddr], _: &str, _: &[u8; 32], _: &Op| Err(DoorError::NotAllowed);
        assert_eq!(
            make_code_with(&args, &refused).unwrap_err(),
            DoorError::NotAllowed.to_string()
        );
    }

    #[test]
    fn t262_the_list_reads_as_the_page_expects_and_a_damaged_one_is_refused() {
        let member = json!({
            "public_key": key(7), "name": "first device", "owner": true,
            "can_invite": true, "invited_by": null, "me": true,
        });
        let good = |_: &[SocketAddr], _: &str, _: &[u8; 32], _: &Op| {
            Ok(json!({ "me": member, "members": [member] }))
        };
        let read = list_with(&server_args(false), &good).unwrap();
        assert_eq!(read["me"]["canInvite"], json!(true));
        assert_eq!(read["members"][0]["name"], json!("first device"));

        let bad = |_: &[SocketAddr], _: &str, _: &[u8; 32], _: &Op| Ok(json!({ "me": 1 }));
        assert!(list_with(&server_args(false), &bad).is_err());
    }

    #[test]
    fn t262_a_code_for_a_server_the_phone_already_has_is_not_used_up() {
        let code = JoinCode::new(Ipv4Addr::new(203, 0, 113, 7)).unwrap().text();
        let args = json!({
            "code": code, "name": "phone", "privateKey": key(5), "held": ["203.0.113.7"],
        });
        assert!(join_code(&args).unwrap_err().contains("already has"));
    }

    #[test]
    fn t262_a_mistyped_code_is_refused_before_anything_is_sent() {
        let args = json!({ "code": "nope", "name": "phone", "privateKey": key(5) });
        assert_eq!(join_code(&args).unwrap_err(), DoorError::Code.to_string());
    }
}
