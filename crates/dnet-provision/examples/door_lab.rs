// SPDX-License-Identifier: GPL-3.0-or-later
//! T262 — join codes against a real server: the product's client code and the server program the setup script
//! installed, in the server lab (`testing/server-lab`). Every step has an expected answer, refusals included.
//!
//! ```text
//! door_lab <owner-credentials.json> <door host:port> <server-ip-in-codes> [code|pass [host-the-joiner-uses] | check <pass-file>]
//! ```
//!
//! With `code` or `pass` it only makes one for the server and prints it (to try on a phone or a computer), and with
//! `check <file>` it uses the pass in the file. Without,
//! it runs the whole story and leaves the server with the owner alone. **Lab servers only**: it adds and removes
//! devices.

use std::net::{Ipv4Addr, SocketAddr};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use dnet_config::credentials::EndpointCredentials;
use dnet_provision::client_keys::SessionKeys;
use dnet_provision::door::{self, DoorError, JoinCode, Members, Op};

struct Member {
    credentials: EndpointCredentials,
}

struct Lab {
    host: String,
    door: Vec<SocketAddr>,
    ip: Ipv4Addr,
    failed: u32,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Lab {
    fn check(&mut self, what: &str, fine: bool) {
        println!("{} {what}", if fine { "PASS" } else { "FAIL" });
        self.failed += u32::from(!fine);
    }

    fn ask(&self, who: &Member, op: &Op) -> Result<serde_json::Value, DoorError> {
        let session = who.credentials.session.as_ref().ok_or(DoorError::Key)?;
        let key = session.device_key_bytes().ok_or(DoorError::Key)?;
        door::manage(&self.door, &session.server_public_key, &key, op, now())
    }

    fn list(&self, who: &Member) -> Result<Members, DoorError> {
        Members::read(self.ask(who, &Op::List)?)
    }

    fn code(&self, who: &Member, can_invite: bool) -> Result<JoinCode, DoorError> {
        let code = JoinCode::new(self.ip)?;
        let template = door::template("Lab server", &self.host, &who.credentials)?;
        self.ask(
            who,
            &Op::Invite {
                psk: code.psk()?,
                can_invite,
                template,
            },
        )?;
        Ok(code)
    }

    /// What "Add someone" does in both apps (ADR-0019): a pass for a new device.
    fn pass(&self, who: &Member, name: &str, can_invite: bool) -> Result<String, DoorError> {
        door::add_device(
            self.ip,
            name,
            can_invite,
            door::template("Lab server", &self.host, &who.credentials)?,
            |op| self.ask(who, op).map(drop),
            |code, name, key| door::join(&self.door, code, name, key),
        )
    }

    fn join(&self, code: &JoinCode, name: &str) -> Result<(Member, SessionKeys), DoorError> {
        let keys = SessionKeys::generate().map_err(|_| DoorError::Key)?;
        let member = self.join_with(code, name, &keys)?;
        Ok((member, keys))
    }

    fn join_with(
        &self,
        code: &JoinCode,
        name: &str,
        keys: &SessionKeys,
    ) -> Result<Member, DoorError> {
        let typed = JoinCode::parse(&code.text().to_lowercase())?;
        let answer = door::join(&self.door, &typed, name, keys.public_b64())?;
        let joined = door::joined(&answer, keys.private_b64())?;
        Ok(Member {
            credentials: joined.credentials,
        })
    }
}

fn in_server(command: &str) -> String {
    Command::new("docker")
        .args(["exec", "dnet-serverlab", "sh", "-c", command])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn key_of(members: &Members, name: &str) -> String {
    members
        .members
        .iter()
        .find(|m| m.name == name)
        .map(|m| m.public_key.clone())
        .unwrap_or_default()
}

fn story(lab: &mut Lab, owner: &Member) -> Result<(), DoorError> {
    // Whatever an earlier run left: the owner can remove anybody.
    for member in lab.list(owner)?.members {
        if !member.me {
            lab.ask(
                owner,
                &Op::Remove {
                    key: member.public_key,
                },
            )?;
        }
    }
    let at_start = lab.list(owner)?;
    lab.check("the owner is told they are the owner", at_start.me.owner);
    lab.check(
        "the owner removed everyone else",
        at_start.members.len() == 1,
    );

    let code = lab.code(owner, false)?;
    let (friend, friend_keys) = lab.join(&code, "Friend phone")?;
    lab.check("a friend joins with the code", true);
    let logins = friend.credentials.session.as_ref();
    lab.check(
        "the friend got logins of their own",
        logins.is_some_and(|s| s.carrier_id.is_some() && s.hy2_login.is_some()),
    );
    let config = in_server("cat /var/lib/dnet/primary/server.json");
    let address = logins
        .map(|s| s.device_address.to_string())
        .unwrap_or_default();
    lab.check(
        "the core's configuration holds the friend's key and address",
        config.contains(friend_keys.public_b64()) && config.contains(&format!("{address}/32")),
    );
    lab.check(
        "the core is running on that configuration",
        in_server("systemctl is-active dnet-primary").trim() == "active",
    );
    lab.check(
        "asking again with the same key is answered again",
        lab.join_with(&code, "Friend phone", &friend_keys).is_ok(),
    );
    lab.check(
        "a used code takes no second device",
        matches!(lab.join(&code, "Intruder"), Err(DoorError::WrongCode)),
    );
    let guess = JoinCode::new(lab.ip)?;
    lab.check(
        "a code that was never made is refused",
        matches!(lab.join(&guess, "Intruder"), Err(DoorError::WrongCode)),
    );

    let seen = lab.list(&friend)?;
    lab.check(
        "the friend sees only themself and may not invite",
        seen.members.len() == 1 && seen.me.name == "Friend phone" && !seen.me.can_invite,
    );
    lab.check(
        "the friend cannot make a code",
        matches!(lab.code(&friend, false), Err(DoorError::NotAllowed)),
    );

    let friend_key = friend_keys.public_b64().to_owned();
    lab.ask(
        owner,
        &Op::Allow {
            key: friend_key.clone(),
            template: Some(door::template("Lab server", &lab.host, &owner.credentials)?),
        },
    )?;
    lab.check(
        "allowed by the owner, the friend may invite",
        lab.list(&friend)?.me.can_invite,
    );
    lab.check(
        "but cannot pass that right on",
        matches!(lab.code(&friend, true), Err(DoorError::OwnerOnly)),
    );
    let second = JoinCode::new(lab.ip)?;
    lab.ask(
        &friend,
        &Op::Invite {
            psk: second.psk()?,
            can_invite: false,
            template: door::template("Somewhere else", "198.51.100.66", &friend.credentials)?,
        },
    )?;
    let guest_keys = SessionKeys::generate().map_err(|_| DoorError::Key)?;
    let typed = JoinCode::parse(&second.text())?;
    let answer = door::join(&lab.door, &typed, "Friend phone", guest_keys.public_b64())?;
    let joined = door::joined(&answer, guest_keys.private_b64())?;
    lab.check(
        "a friend cannot send a new person to another machine",
        joined.host == lab.host && joined.label == "Lab server",
    );
    let guest = Member {
        credentials: joined.credentials,
    };
    let all = lab.list(owner)?;
    lab.check(
        "a taken name gets a number",
        all.members.iter().any(|m| m.name == "Friend phone 2"),
    );
    lab.check(
        "the owner sees who invited whom",
        all.members
            .iter()
            .any(|m| m.name == "Friend phone 2" && m.invited_by.as_deref() == Some("Friend phone")),
    );
    lab.check(
        "the guest cannot invite",
        matches!(lab.code(&guest, false), Err(DoorError::NotAllowed)),
    );
    let owner_key = all.me.public_key.clone();
    lab.check(
        "nobody removes the owner",
        matches!(
            lab.ask(&friend, &Op::Remove { key: owner_key }),
            Err(DoorError::OwnerStays)
        ) && matches!(lab.ask(owner, &Op::Leave), Err(DoorError::OwnerStays)),
    );
    lab.check(
        "a guest cannot remove the person who invited them",
        matches!(
            lab.ask(
                &guest,
                &Op::Remove {
                    key: friend_key.clone()
                }
            ),
            Err(DoorError::NotAllowed)
        ),
    );
    lab.ask(
        &friend,
        &Op::Remove {
            key: key_of(&all, "Friend phone 2"),
        },
    )?;
    lab.check(
        "the friend removes the guest they invited",
        matches!(lab.list(&guest), Err(DoorError::NotAMember))
            && !in_server("cat /var/lib/dnet/primary/server.json")
                .contains(guest_keys.public_b64()),
    );

    let spent = lab.code(owner, false)?;
    let (_, spent_keys) = lab.join(&spent, "Intruder")?;
    lab.ask(
        owner,
        &Op::Remove {
            key: spent_keys.public_b64().to_owned(),
        },
    )?;
    lab.check(
        "a removed device cannot use its code to come back",
        matches!(
            lab.join_with(&spent, "Intruder", &spent_keys),
            Err(DoorError::WrongCode)
        ),
    );
    let stranger = Member {
        credentials: {
            let mut credentials = owner.credentials.clone();
            if let Some(session) = credentials.session.as_mut() {
                let keys = SessionKeys::generate().map_err(|_| DoorError::Key)?;
                session.device_private_key =
                    dnet_config::secret::Secret::new(keys.private_b64().to_owned());
            }
            credentials
        },
    };
    lab.check(
        "somebody who is not on the server is told so and nothing else",
        matches!(lab.list(&stranger), Err(DoorError::NotAMember)),
    );

    let left_over = lab.code(&friend, false)?;
    lab.ask(&friend, &Op::Leave)?;
    lab.check(
        "after leaving, the friend is not a member",
        matches!(lab.list(&friend), Err(DoorError::NotAMember)),
    );
    lab.check(
        "their unused code died with them",
        matches!(lab.join(&left_over, "Late"), Err(DoorError::WrongCode)),
    );

    let old = lab.code(owner, false)?;
    in_server(
        "python3 -c 'import json;p=\"/var/lib/dnet/door/codes.json\";c=json.load(open(p));\
         [x.update(expires=1) for x in c];json.dump(c,open(p,\"w\"))'",
    );
    lab.check(
        "a code past its ten minutes is refused",
        matches!(lab.join(&old, "Late"), Err(DoorError::WrongCode)),
    );
    // The wrong codes above used up this address's attempts, as they are meant to: let a few come back.
    std::thread::sleep(std::time::Duration::from_secs(30));
    let pass = lab.pass(owner, "Pass phone", false)?;
    let read = door::read_pass(&pass).ok_or(DoorError::Pass)??;
    let added = Member {
        credentials: read.credentials,
    };
    let me = lab.list(&added)?.me;
    lab.check(
        "a pass alone is enough to be on the server",
        read.host == lab.host && me.name == "Pass phone" && !me.can_invite,
    );
    lab.ask(owner, &Op::Remove { key: me.public_key })?;
    lab.check(
        "and removing that person ends it",
        matches!(lab.list(&added), Err(DoorError::NotAMember)),
    );
    let at_end = lab.list(owner)?;
    lab.check(
        "the server is left as it began",
        at_end.members.len() == at_start.members.len(),
    );
    Ok(())
}

fn run() -> Result<u32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The script that turns join codes on, to run on the lab server.
    if args.first().map(String::as_str) == Some("script") {
        print!("{}", door::install_script());
        std::process::exit(0);
    }
    if args.len() < 3 {
        return Err(
            "usage: door_lab <owner-credentials.json> <door host:port> <ip-in-codes> [code [host]]"
                .into(),
        );
    }
    let stored = std::fs::read(&args[0]).map_err(|e| e.to_string())?;
    let owner = Member {
        credentials: EndpointCredentials::from_plaintext_json(&stored)
            .map_err(|e| e.to_string())?,
    };
    let mut lab = Lab {
        door: vec![args[1].parse().map_err(|_| "bad door address")?],
        ip: args[2].parse().map_err(|_| "bad server address")?,
        failed: 0,
        // What the inviter's client would have stored for the server; a phone on the emulator reaches it elsewhere.
        host: args
            .get(4)
            .map_or_else(|| "203.0.113.9".to_owned(), Clone::clone),
    };
    if args.get(3).map(String::as_str) == Some("code") {
        let code = lab.code(&owner, false).map_err(|e| e.to_string())?;
        println!("{}", code.text());
        std::process::exit(0);
    }
    if args.get(3).map(String::as_str) == Some("pass") {
        println!(
            "{}",
            lab.pass(&owner, "Lab guest", true)
                .map_err(|e| e.to_string())?
        );
        std::process::exit(0);
    }
    // `check <file>`: the pass in the file, read from a screen say, is used as the new device would.
    if args.get(3).map(String::as_str) == Some("check") {
        let text = std::fs::read_to_string(args.get(4).ok_or("which file?")?)
            .map_err(|e| e.to_string())?;
        let read = door::read_pass(&text)
            .ok_or("not a pass")?
            .map_err(|e| e.to_string())?;
        let added = Member {
            credentials: read.credentials,
        };
        let me = lab.list(&added).map_err(|e| e.to_string())?.me;
        println!("on {} at {} as {}", read.label, read.host, me.name);
        std::process::exit(0);
    }
    story(&mut lab, &owner).map_err(|e| format!("stopped: {e}"))?;
    Ok(lab.failed)
}

fn main() {
    match run() {
        Ok(0) => println!("all passed"),
        Ok(failed) => {
            println!("{failed} failed");
            std::process::exit(1);
        }
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(1);
        }
    }
}
