// SPDX-License-Identifier: GPL-3.0-or-later
//! T262 — join codes and the door's protocol. The server's side is `dnet-door.py`; what is tested here is that the
//! client writes what ADR-0018 says and refuses everything else. The two sides are run against each other in the
//! server lab.

use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

const IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

#[test]
fn a_code_is_sixteen_characters_and_reads_back() {
    let code = JoinCode::new(IP).unwrap();
    let text = code.text();
    assert_eq!(text.len(), 19, "{text}");
    assert_eq!(text.matches('-').count(), 3, "{text}");
    let read = JoinCode::parse(&text).unwrap();
    assert_eq!(read.address(), IP);
    assert_eq!(read.text(), text);
}

#[test]
fn a_code_is_read_however_a_person_types_it() {
    let text = JoinCode::new(IP).unwrap().text();
    let sloppy = format!("  {}  ", text.to_lowercase().replace('-', " "));
    assert_eq!(JoinCode::parse(&sloppy).unwrap().text(), text);
    // The letters that are mistaken for digits are read as those digits.
    let confused = text.replace('0', "O").replace('1', "l");
    assert_eq!(JoinCode::parse(&confused).unwrap().text(), text);
}

#[test]
fn two_codes_for_one_server_differ() {
    assert_ne!(
        JoinCode::new(IP).unwrap().text(),
        JoinCode::new(IP).unwrap().text()
    );
}

#[test]
fn a_mistyped_code_is_noticed() {
    let text = JoinCode::new(IP).unwrap().text();
    let mut missed = 0;
    // Change each character in turn: the check byte catches almost all of them.
    for (i, was) in text.char_indices() {
        if was == '-' {
            continue;
        }
        let other = if was == '7' { '8' } else { '7' };
        let mut typed = text.clone();
        typed.replace_range(i..=i, &other.to_string());
        if JoinCode::parse(&typed).is_ok() {
            missed += 1;
        }
    }
    assert!(missed <= 2, "{missed} of 16 typos were accepted");
    for bad in [
        "",
        "hello",
        &text[..15],
        &format!("{text}A"),
        "UUUU-UUUU-UUUU-UUUU",
    ] {
        assert!(JoinCode::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn an_address_no_server_can_have_is_not_put_in_a_code() {
    for bad in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::BROADCAST,
    ] {
        assert!(JoinCode::new(bad).is_err(), "{bad}");
    }
}

#[test]
fn the_key_from_a_code_does_not_depend_on_the_server_it_names() {
    // Fixed by ADR-0018, so a phone and a computer get the same key from the same code.
    let a = JoinCode::from_parts(IP, [1, 2, 3, 4, 5]);
    let b = JoinCode::from_parts(Ipv4Addr::new(198, 51, 100, 7), [1, 2, 3, 4, 5]);
    assert_eq!(a.psk().unwrap(), b.psk().unwrap());
    assert_ne!(
        a.psk().unwrap(),
        JoinCode::from_parts(IP, [1, 2, 3, 4, 6]).psk().unwrap()
    );
}

/// A door written from the ADR, to hold the client to it.
struct TestDoor {
    static_private: [u8; 32],
}

impl TestDoor {
    fn new() -> Self {
        Self {
            static_private: [42; 32],
        }
    }

    fn public_b64(&self) -> String {
        STANDARD.encode(MontgomeryPoint::mul_base_clamped(self.static_private).to_bytes())
    }

    fn join(&self, body: &[u8], psk: &[u8; 32], answer: &Value) -> Option<Vec<u8>> {
        let e: [u8; 32] = body[..32].try_into().ok()?;
        let request = open(psk, &[b"join request".as_slice(), &e], &body[32..])?;
        let request: Value = serde_json::from_slice(&request).ok()?;
        assert_eq!(request["name"], "Ravis phone");
        let f_private = [7; 32];
        let f = MontgomeryPoint::mul_base_clamped(f_private).to_bytes();
        let shared = dh(&f_private, &e)?;
        let material = [shared.as_slice(), psk].concat();
        let sealed = seal(
            &material,
            &[b"join reply".as_slice(), &e, &f],
            answer.to_string().as_bytes(),
        )?;
        Some([f.as_slice(), &sealed].concat())
    }

    /// The device key it proves, what it asked, and the reply.
    fn manage(&self, body: &[u8], answer: &Value) -> Option<([u8; 32], Value, Vec<u8>)> {
        let e: [u8; 32] = body[..32].try_into().ok()?;
        let es = dh(&self.static_private, &e)?;
        let client: [u8; 32] = open(&*es, &[b"manage key".as_slice(), &e], &body[32..80])?
            .try_into()
            .ok()?;
        let both = [es.as_slice(), dh(&self.static_private, &client)?.as_slice()].concat();
        let request = open(
            &both,
            &[b"manage request".as_slice(), &e, &client],
            &body[80..],
        )?;
        let request: Value = serde_json::from_slice(&request).ok()?;
        let f_private = [9; 32];
        let f = MontgomeryPoint::mul_base_clamped(f_private).to_bytes();
        let material = [both.as_slice(), dh(&f_private, &e)?.as_slice()].concat();
        let sealed = seal(
            &material,
            &[b"manage reply".as_slice(), &e, &f],
            answer.to_string().as_bytes(),
        )?;
        Some((client, request, [f.as_slice(), &sealed].concat()))
    }
}

fn answer() -> Value {
    json!({
        "template": "t", "name": "Ravis phone", "address": "10.9.0.3",
        "server_public_key": STANDARD.encode([3u8; 32]), "port": 25182,
    })
}

#[test]
fn a_join_with_the_right_code_gets_the_answer() {
    let code = JoinCode::new(IP).unwrap();
    let key = STANDARD.encode([5u8; 32]);
    let (exchange, body) = JoinExchange::start(&code, "Ravis phone", &key).unwrap();
    let reply = TestDoor::new()
        .join(&body, &code.psk().unwrap(), &answer())
        .expect("the door reads the request");
    let got = exchange.finish(&reply).unwrap();
    assert_eq!(got.name, "Ravis phone");
    assert_eq!(got.address, Ipv4Addr::new(10, 9, 0, 3));
    assert_eq!(got.carrier_id, None);
}

#[test]
fn a_reply_that_does_not_know_the_code_is_refused() {
    let code = JoinCode::new(IP).unwrap();
    let other = JoinCode::new(IP).unwrap();
    let key = STANDARD.encode([5u8; 32]);
    let (exchange, body) = JoinExchange::start(&code, "Ravis phone", &key).unwrap();
    // A door without the code cannot even read the request ...
    assert!(TestDoor::new()
        .join(&body, &other.psk().unwrap(), &answer())
        .is_none());
    // ... and what it makes up is not believed.
    let (_, other_body) = JoinExchange::start(&other, "Ravis phone", &key).unwrap();
    let forged = TestDoor::new()
        .join(&other_body, &other.psk().unwrap(), &answer())
        .unwrap();
    assert_eq!(exchange.finish(&forged).unwrap_err(), DoorError::Reply);
    for short in [&[][..], &[0u8; 31], &[0u8; 80]] {
        assert_eq!(exchange.finish(short).unwrap_err(), DoorError::Reply);
    }
}

#[test]
fn the_join_request_shows_neither_the_name_nor_the_key() {
    let code = JoinCode::new(IP).unwrap();
    let key = STANDARD.encode([5u8; 32]);
    let (_, body) = JoinExchange::start(&code, "Ravis phone", &key).unwrap();
    let seen = String::from_utf8_lossy(&body);
    assert!(!seen.contains("Ravis") && !seen.contains(&key));
}

#[test]
fn a_member_proves_who_they_are_and_reads_the_answer() {
    let door = TestDoor::new();
    let device = [11u8; 32];
    let (exchange, body) = ManageExchange::start(
        &door.public_b64(),
        &device,
        &Op::Remove {
            key: STANDARD.encode([8u8; 32]),
        },
        1_000_000,
    )
    .unwrap();
    let (proved, request, reply) = door
        .manage(&body, &json!({"ok": {"removed": true}}))
        .unwrap();
    assert_eq!(proved, MontgomeryPoint::mul_base_clamped(device).to_bytes());
    assert_eq!(request["op"], "remove");
    assert_eq!(request["ts"], 1_000_000);
    assert_eq!(exchange.finish(&reply).unwrap()["removed"], true);
}

#[test]
fn what_the_door_refuses_is_said_in_words() {
    let door = TestDoor::new();
    let device = [11u8; 32];
    let cases = [
        ("not_allowed", DoorError::NotAllowed),
        ("owner_only", DoorError::OwnerOnly),
        ("not_a_member", DoorError::NotAMember),
        ("owner_stays", DoorError::OwnerStays),
        ("full", DoorError::Full),
        ("something new", DoorError::Server),
    ];
    for (word, meaning) in cases {
        let (exchange, body) =
            ManageExchange::start(&door.public_b64(), &device, &Op::List, 5).unwrap();
        let (_, _, reply) = door.manage(&body, &json!({ "error": word })).unwrap();
        assert_eq!(exchange.finish(&reply).unwrap_err(), meaning, "{word}");
    }
    let (exchange, body) =
        ManageExchange::start(&door.public_b64(), &device, &Op::List, 5).unwrap();
    let (_, _, reply) = door
        .manage(&body, &json!({"error": "clock", "now": 99}))
        .unwrap();
    assert_eq!(exchange.finish(&reply).unwrap_err(), DoorError::Clock(99));
}

#[test]
fn a_request_to_one_server_cannot_be_read_by_another() {
    let device = [11u8; 32];
    let (_, body) =
        ManageExchange::start(&TestDoor::new().public_b64(), &device, &Op::List, 5).unwrap();
    let stranger = TestDoor {
        static_private: [43; 32],
    };
    assert!(stranger.manage(&body, &json!({"ok": {}})).is_none());
}

#[test]
fn the_server_program_is_filled_in() {
    let program = program();
    assert!(!program.contains("@@"), "a value was left unfilled");
    assert!(program.contains("SPDX-License-Identifier"));
}

#[test]
fn the_install_script_holds_no_secret_and_turns_the_door_on() {
    let script = install_script();
    assert!(!script.contains("@@"), "a value was left unfilled");
    for needed in [
        "dnet-door",
        "python3-cryptography",
        "192.0.2.1",
        "systemctl",
        "DNET-DOOR-REPORT",
    ] {
        assert!(script.contains(needed), "{needed}");
    }
    assert!(
        !script.contains('\r'),
        "a shell script with Windows line ends"
    );
}

/// The root part's rules (who may do what) are in the server's program, so they are tested by running it.
#[test]
fn the_server_program_keeps_its_rules() {
    let python = ["python3", "python"]
        .into_iter()
        .find(|name| {
            std::process::Command::new(name)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .expect("Python 3 is needed to test the server's program");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dnet-door");
    std::fs::write(&path, program()).unwrap();
    let run = std::process::Command::new(python)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/door/test_door.py"
        ))
        .arg(&path)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// The inviter's own stored details for a server, as a client holds them.
fn owners_details() -> EndpointCredentials {
    use dnet_config::credentials::{RealityBundle, SessionBundle};
    use dnet_config::reality::{
        RealityCredentials, RealityEndpointParams, RealityPublicKey, TargetDomain, VlessFlow,
    };
    EndpointCredentials {
        session: Some(SessionBundle {
            device_private_key: Secret::new(STANDARD.encode([5u8; 32])),
            server_public_key: STANDARD.encode([3u8; 32]),
            device_address: Ipv4Addr::new(10, 9, 0, 2),
            session_port: 25182,
            carrier_id: None,
            hy2_login: None,
        }),
        reality: Some(RealityBundle {
            server_port: 443,
            credentials: RealityCredentials {
                uuid: Secret::new("3f2a9c1e-5b7d-4e8a-9f10-2c4b6d8e0a12"),
                short_id: Secret::new("0123456789abcdef"),
            },
            endpoint: RealityEndpointParams {
                target_domain: TargetDomain::parse("www.example.com").unwrap(),
                public_key: RealityPublicKey::parse("jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0")
                    .unwrap(),
                flow: VlessFlow::Vision,
            },
        }),
        ..EndpointCredentials::default()
    }
}

/// What the server answers when the inviter's client redeems its own code for a new device.
fn added(private: &[u8; 32]) -> String {
    let template = template("Home server", "203.0.113.9", &owners_details()).unwrap();
    let answer = JoinAnswer {
        template,
        name: "Friend".to_owned(),
        address: Ipv4Addr::new(10, 9, 0, 3),
        server_public_key: STANDARD.encode([3u8; 32]),
        port: 25182,
        carrier_id: Some("1f0e0d0c-0b0a-4908-8706-050403020100".to_owned()),
        hy2_login: None,
    };
    pass(&answer, &STANDARD.encode(private)).unwrap()
}

#[test]
fn a_pass_carries_a_whole_server_in_one_text() {
    let text = added(&[7u8; 32]);
    assert!(text.starts_with(PASS_PREFIX) && !text.contains(char::is_whitespace));
    // The camera library reads codes up to about 700 characters every time, and denser ones only sometimes.
    assert!(text.len() <= 700, "{} characters", text.len());
    // As a chat app may hand it on: words around it, and broken over lines.
    let wrapped: Vec<&str> = text
        .as_bytes()
        .chunks(60)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    for pasted in [
        text.clone(),
        format!("here you go:\n{}\nenjoy", wrapped.join("\n")),
    ] {
        let got = read_pass(&pasted).expect("it is a pass").unwrap();
        assert_eq!(
            (got.label.as_str(), got.host.as_str()),
            ("Home server", "203.0.113.9")
        );
        let session = got.credentials.session.expect("a session");
        assert_eq!(*session.device_key_bytes().unwrap(), [7u8; 32]);
        assert_eq!(session.device_address, Ipv4Addr::new(10, 9, 0, 3));
    }
}

#[test]
fn a_damaged_pass_is_refused_and_other_text_is_not_a_pass() {
    let bytes = |text: &str| {
        URL_SAFE_NO_PAD
            .decode(text.strip_prefix(PASS_PREFIX).unwrap())
            .unwrap()
    };
    let text = added(&[7u8; 32]);
    // Another device's key in front of this invite.
    let mut swapped = bytes(&text);
    swapped[..32].copy_from_slice(&bytes(&added(&[8u8; 32]))[..32]);
    let swapped = format!("{PASS_PREFIX}{}", URL_SAFE_NO_PAD.encode(swapped));
    assert!(read_pass(&swapped).expect("it looks like a pass").is_err());
    assert!(read_pass(&text[..text.len() / 2])
        .expect("cut short")
        .is_err());
    assert!(read_pass("DNET-PASS-1:nothing").expect("no key").is_err());
    assert!(read_pass("DNET-INVITE-1:abc").is_none() && read_pass("hello").is_none());
}
