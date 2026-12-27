// SPDX-License-Identifier: GPL-3.0-or-later
//! T269 — a short binary form of the JSON an invite holds, so that a pass fits a QR code a camera reads first
//! time (ADR-0019). Field names become one byte, and keys written as base64, hex or a UUID become their raw
//! bytes. Every value reads back exactly as it was written; what the values may be is checked by whoever reads
//! them, as for any invite.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{Map, Number, Value};

/// Field names and fixed values, sent as one byte each. **Only ever add at the end**: a pass made by one
/// version is read by another.
const WORDS: &[&str] = &[
    "version",
    "label",
    "host",
    "device_public_key",
    "credentials",
    "hysteria2",
    "auth_password",
    "obfs",
    "kind",
    "obfs_password",
    "server_port",
    "trust",
    "server_name",
    "spki_sha256",
    "measure_origin",
    "reality",
    "flow",
    "public_key",
    "short_id",
    "target_domain",
    "uuid",
    "session",
    "carrier_id",
    "device_address",
    "device_private_key",
    "hy2_login",
    "server_public_key",
    "session_port",
    "salamander",
    "pinned_public_key",
    "xtls-rprx-vision",
];

const NULL: u8 = 0;
const FALSE: u8 = 1;
const TRUE: u8 = 2;
const UINT: u8 = 3;
const TEXT: u8 = 4;
const BASE64: u8 = 5;
const BASE64_URL: u8 = 6;
const HEX: u8 = 7;
const UUID: u8 = 8;
const WORD: u8 = 9;
const OBJECT: u8 = 10;
const ARRAY: u8 = 11;
/// In a field name's place: the name follows as text.
const SPELLED: u8 = 0xff;

/// Deeper or wider than anything an invite holds.
const MAX_DEPTH: usize = 8;
const MAX_ITEMS: u64 = 64;

/// `None` for a number that is not a whole, positive one, or a value deeper than [`unpack`] reads.
pub(crate) fn pack(value: &Value) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    write(value, 0, &mut out)?;
    Some(out)
}

/// The value, if `bytes` hold exactly one.
pub(crate) fn unpack(bytes: &[u8]) -> Option<Value> {
    let mut rest = bytes;
    let value = read(&mut rest, 0)?;
    rest.is_empty().then_some(value)
}

fn write(value: &Value, depth: usize, out: &mut Vec<u8>) -> Option<()> {
    if depth > MAX_DEPTH {
        return None;
    }
    match value {
        Value::Null => out.push(NULL),
        Value::Bool(false) => out.push(FALSE),
        Value::Bool(true) => out.push(TRUE),
        Value::Number(n) => {
            out.push(UINT);
            varint(n.as_u64()?, out);
        }
        Value::String(text) => string(text, out),
        Value::Object(fields) => {
            out.push(OBJECT);
            varint(fields.len() as u64, out);
            for (name, field) in fields {
                match word(name) {
                    Some(index) => out.push(index),
                    None => {
                        out.push(SPELLED);
                        sized(name.as_bytes(), out);
                    }
                }
                write(field, depth + 1, out)?;
            }
        }
        Value::Array(items) => {
            out.push(ARRAY);
            varint(items.len() as u64, out);
            for item in items {
                write(item, depth + 1, out)?;
            }
        }
    }
    Some(())
}

/// The shortest way of writing `text` that reads back as exactly `text`.
fn string(text: &str, out: &mut Vec<u8>) {
    if let Some(index) = word(text) {
        out.extend([WORD, index]);
    } else if let Some(bytes) = uuid_bytes(text) {
        out.push(UUID);
        out.extend(bytes);
    } else if let Some(bytes) = hex_bytes(text) {
        out.push(HEX);
        sized(&bytes, out);
    } else if let Some(bytes) = decoded(&STANDARD, text).filter(|_| text.ends_with('=')) {
        out.push(BASE64);
        sized(&bytes, out);
    } else if let Some(bytes) = decoded(&URL_SAFE_NO_PAD, text) {
        out.push(BASE64_URL);
        sized(&bytes, out);
    } else {
        out.push(TEXT);
        sized(text.as_bytes(), out);
    }
}

fn word(text: &str) -> Option<u8> {
    let index = WORDS.iter().position(|w| *w == text)?;
    u8::try_from(index).ok()
}

/// Only long strings: a short word is as short spelled, and a key is never short.
fn decoded(engine: &impl Engine, text: &str) -> Option<Vec<u8>> {
    if text.len() < 20 {
        return None;
    }
    let bytes = engine.decode(text).ok()?;
    (engine.encode(&bytes) == text).then_some(bytes)
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes();
    let lower = |d: &u8| d.is_ascii_digit() || (b'a'..=b'f').contains(d);
    let (pairs, odd) = digits.as_chunks::<2>();
    if digits.len() < 16 || !odd.is_empty() || !digits.iter().all(lower) {
        return None;
    }
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A UUID written the usual way: lower-case, in groups of 8, 4, 4, 4 and 12.
fn uuid_bytes(text: &str) -> Option<Vec<u8>> {
    if text.len() != 36 {
        return None;
    }
    let bytes = hex_bytes(&text.replace('-', ""))?;
    (bytes.len() == 16 && uuid_text(&bytes) == text).then_some(bytes)
}

fn uuid_text(bytes: &[u8]) -> String {
    let hex = to_hex(bytes);
    [0..8, 8..12, 12..16, 16..20, 20..32]
        .into_iter()
        .filter_map(|r| hex.get(r))
        .collect::<Vec<_>>()
        .join("-")
}

fn varint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push((n & 0x7f) as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn sized(bytes: &[u8], out: &mut Vec<u8>) {
    varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn byte(rest: &mut &[u8]) -> Option<u8> {
    let (first, after) = rest.split_first()?;
    *rest = after;
    Some(*first)
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if n > rest.len() {
        return None;
    }
    let (taken, after) = rest.split_at(n);
    *rest = after;
    Some(taken)
}

fn number(rest: &mut &[u8]) -> Option<u64> {
    let mut n = 0u64;
    for shift in (0..64).step_by(7) {
        let b = byte(rest)?;
        n |= u64::from(b & 0x7f).checked_shl(shift)?;
        if b & 0x80 == 0 {
            return Some(n);
        }
    }
    None
}

fn counted<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = usize::try_from(number(rest)?).ok()?;
    take(rest, n)
}

fn spelled(rest: &mut &[u8]) -> Option<String> {
    String::from_utf8(counted(rest)?.to_vec()).ok()
}

fn known(rest: &mut &[u8]) -> Option<String> {
    let index = usize::from(byte(rest)?);
    WORDS.get(index).map(|w| (*w).to_owned())
}

fn read(rest: &mut &[u8], depth: usize) -> Option<Value> {
    if depth > MAX_DEPTH {
        return None;
    }
    Some(match byte(rest)? {
        NULL => Value::Null,
        FALSE => Value::Bool(false),
        TRUE => Value::Bool(true),
        UINT => Value::Number(Number::from(number(rest)?)),
        TEXT => Value::String(spelled(rest)?),
        BASE64 => Value::String(STANDARD.encode(counted(rest)?)),
        BASE64_URL => Value::String(URL_SAFE_NO_PAD.encode(counted(rest)?)),
        HEX => Value::String(to_hex(counted(rest)?)),
        UUID => Value::String(uuid_text(take(rest, 16)?)),
        WORD => Value::String(known(rest)?),
        OBJECT => {
            let count = number(rest).filter(|n| *n <= MAX_ITEMS)?;
            let mut fields = Map::new();
            for _ in 0..count {
                let name = if rest.first() == Some(&SPELLED) {
                    byte(rest)?;
                    spelled(rest)?
                } else {
                    known(rest)?
                };
                let value = read(rest, depth + 1)?;
                // A name twice would let one field hide another.
                if fields.insert(name, value).is_some() {
                    return None;
                }
            }
            Value::Object(fields)
        }
        ARRAY => {
            let count = number(rest).filter(|n| *n <= MAX_ITEMS)?;
            let mut items = Vec::new();
            for _ in 0..count {
                items.push(read(rest, depth + 1)?);
            }
            Value::Array(items)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn t269_every_value_reads_back_exactly_as_it_was_written() {
        let value = json!({
            "version": 1,
            "a field nobody listed": [true, false, null, 0, 65535, u64::MAX],
            "uuid": "0f8fad5b-d9cb-469f-a165-70867728950e",
            "device_public_key": STANDARD.encode([7u8; 32]),
            "public_key": URL_SAFE_NO_PAD.encode([200u8; 32]),
            "spki_sha256": "00ff".repeat(16),
            "flow": "xtls-rprx-vision",
            "label": "",
            // Near misses of the packed forms stay as they are written.
            "server_name": "0F8FAD5B-D9CB-469F-A165-70867728950E",
            "target_domain": "ABCDEF0123456789",
            "host": "abcdefghijklmnopqrstu",
            "short_id": "not/base64url+at all, and long enough",
        });
        assert_eq!(unpack(&pack(&value).unwrap()), Some(value));
    }

    #[test]
    fn t269_a_number_that_is_not_whole_is_not_packed() {
        assert_eq!(pack(&json!(1.5)), None);
        assert_eq!(pack(&json!(-1)), None);
    }

    #[test]
    fn t269_a_name_twice_is_refused() {
        // An object of two fields, both "version".
        assert_eq!(unpack(&[OBJECT, 2, 0, NULL, 0, TRUE]), None);
    }
}
