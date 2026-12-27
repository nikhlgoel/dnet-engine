// SPDX-License-Identifier: GPL-3.0-or-later
//! T262, T269 — the people on a server, and adding one, from a phone (ADR-0018, ADR-0019). The same protocol a
//! computer speaks (`dnet_provision::door`); the app hands in what it stored for the server and gets back what to
//! show. The app's own connections stay outside its tunnel, so while connected it hands in `via`: a loopback port of
//! the network core that leads to the server's door through the tunnel.
//!
//! These calls go to the network and block for as long as the server takes, so the app gives them their own thread.

use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::{SystemTime, UNIX_EPOCH};

use dnet_config::credentials::EndpointCredentials;
use dnet_provision::door::{self, targets, DoorError, JoinAnswer, JoinCode, Members, Op};
use serde_json::{json, Value};

use crate::{fields, text, Answer};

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
        DoorError::Unreachable | DoorError::NotThere => {
            "DNet could not reach this server to do that. Connect to it first. If you are connected, \
             adding people was never turned on for it: do that once from DNet Engine on a computer"
                .to_owned()
        }
        other => other.to_string(),
    }
}

/// What the app stored about the server: how to reach it and this phone's keys for it.
struct Server {
    host: String,
    credentials: EndpointCredentials,
    /// The core's loopback port that leads to this server's door, while the phone is connected to this very server.
    via: Option<u16>,
}

fn server(args: &Value) -> Result<Server, String> {
    Ok(Server {
        host: text(args, "host")?.to_owned(),
        credentials: EndpointCredentials::from_plaintext_json(
            text(args, "credentials")?.as_bytes(),
        )
        .map_err(|_| "what is stored for this server could not be read".to_owned())?,
        via: args
            .get("via")
            .and_then(Value::as_u64)
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0),
    })
}

/// Where this server's door is asked: through the tunnel when there is one, else straight at its own port.
fn places(server: &Server, address: Ipv4Addr) -> Vec<SocketAddr> {
    let direct = targets(address, false);
    match server.via {
        Some(port) => std::iter::once(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .chain(direct)
            .collect(),
        None => direct,
    }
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
        &places(server, address),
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

/// How a code made here is used here (`door::join`), so tests can stand in for the server.
type Redeem<'a> = &'a dyn Fn(&[SocketAddr], &JoinCode, &str, &str) -> Result<JoinAnswer, DoorError>;

/// Let one more device on, and answer with the text it scans or pastes.
pub(crate) fn add_person(args: &Value) -> Answer {
    add_person_with(args, &over_the_network, &door::join)
}

fn add_person_with(args: &Value, manage: Manage<'_>, redeem: Redeem<'_>) -> Answer {
    let server = server(args)?;
    let can_invite = args.get("canInvite").and_then(Value::as_bool) == Some(true);
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("Friend");
    let session = server.credentials.session.as_ref().ok_or_else(|| {
        "this server is set up in an older way: people cannot be added from here".to_owned()
    })?;
    let key = session
        .device_key_bytes()
        .ok_or_else(|| said(DoorError::Key))?;
    let address = resolve(&server.host)?;
    let places = places(&server, address);
    let template =
        door::template(text(args, "label")?, &server.host, &server.credentials).map_err(said)?;
    let pass = door::add_device(
        address,
        name,
        can_invite,
        template,
        |op| manage(&places, &session.server_public_key, &key, op).map(drop),
        |code, name, public| redeem(&places, code, name, public),
    )
    .map_err(said)?;
    fields(json!({ "pass": pass, "canInvite": can_invite }))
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

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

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
            "via": connected.then_some(41000),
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
    fn t269_the_door_is_asked_through_the_core_only_when_connected_to_that_server() {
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
                vec!["127.0.0.1:41000".to_owned(), "203.0.113.7:80".to_owned()],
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

    fn answered(public_key: &str) -> JoinAnswer {
        let template = door::template(
            "Home",
            "203.0.113.7",
            &EndpointCredentials::from_plaintext_json(
                server_args(false)["credentials"]
                    .as_str()
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!public_key.is_empty());
        JoinAnswer {
            template,
            name: "Friend".to_owned(),
            address: Ipv4Addr::new(10, 9, 0, 3),
            server_public_key: key(6),
            port: dnet_config::session::SESSION_PORT,
            carrier_id: Some("1f0e0d0c-0b0a-4908-8706-050403020100".to_owned()),
            hy2_login: None,
        }
    }

    #[test]
    fn t269_adding_someone_gives_a_pass_that_another_phone_reads_without_asking_for_anything() {
        let taken: Manage<'_> = &|_, _, _, op| {
            assert!(matches!(
                op,
                Op::Invite {
                    can_invite: false,
                    ..
                }
            ));
            Ok(json!({ "expires": 1 }))
        };
        let redeemed = RefCell::new(Vec::new());
        let redeem: Redeem<'_> = &|_, _, name, public| {
            redeemed.borrow_mut().push(name.to_owned());
            Ok(answered(public))
        };
        let made = add_person_with(&server_args(true), taken, redeem).unwrap();
        assert_eq!(*redeemed.borrow(), ["Friend"]);
        let read = crate::join::read_invite(&json!({ "invite": made["pass"] })).unwrap();
        assert_eq!(read["host"], "203.0.113.7");
        assert_eq!(read["methods"], json!(["reality"]));
    }

    #[test]
    fn t269_nothing_is_redeemed_when_the_server_will_not_take_the_code() {
        let refused: Manage<'_> = &|_, _, _, _| Err(DoorError::NotAllowed);
        let never: Redeem<'_> = &|_, _, _, _| panic!("redeemed");
        assert_eq!(
            add_person_with(&server_args(true), refused, never).unwrap_err(),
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
}
