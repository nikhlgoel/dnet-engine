// SPDX-License-Identifier: GPL-3.0-or-later
//! T260 — joining a server from a phone: a key pair made here, a request that carries only the public half, and the
//! owner's invite read with the private half (ADR-0013, the same invite a computer reads).

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dnet_config::credentials::EndpointCredentials;
use dnet_config::invite::Invite;
use dnet_config::secret::Secret;
use dnet_config::transport::{hysteria_streams, reality_streams};
use dnet_provision::client_keys::SessionKeys;
use dnet_provision::devices::DeviceRequest;
use dnet_provision::door;
use serde_json::{json, Value};

use crate::{fields, text, Answer};

/// Make this phone's key and the text to send to the person who runs the server.
pub(crate) fn request(args: &Value) -> Answer {
    let name = text(args, "name")?;
    let keys = SessionKeys::generate().map_err(|_| "a key could not be made".to_owned())?;
    let request = DeviceRequest::new(name, keys.public_b64()).map_err(|e| e.to_string())?;
    fields(json!({
        "name": name,
        "privateKey": keys.private_b64(),
        "publicKey": keys.public_b64(),
        "text": request.encode(),
    }))
}

/// Read what was pasted or scanned: a pass, which carries its own key (ADR-0019), or an invite made for this phone's.
pub(crate) fn read_invite(args: &Value) -> Answer {
    let pasted = text(args, "invite")?;
    if let Some(read) = door::read_pass(pasted) {
        let joined = read.map_err(|e| e.to_string())?;
        return server_fields(&joined.label, &joined.host, &joined.credentials);
    }
    let private = text(args, "privateKey")?;
    let bytes: [u8; 32] = STANDARD
        .decode(private)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "this phone's key could not be read: ask to join again".to_owned())?;
    let invite = Invite::decode(pasted).map_err(|e| e.to_string())?;
    if invite.device_public_key() != SessionKeys::from_private(bytes).public_b64() {
        return Err("this invite was made for another device: send your request again".to_owned());
    }
    let label = invite.label().to_owned();
    let host = invite.host().to_owned();
    let credentials = invite
        .accept(Secret::new(private.to_owned()))
        .map_err(|e| e.to_string())?;
    server_fields(&label, &host, &credentials)
}

/// A server as the app keeps it: what it is called, where it is, the ways a phone can reach it, and its details.
pub(crate) fn server_fields(label: &str, host: &str, credentials: &EndpointCredentials) -> Answer {
    let mut methods = Vec::new();
    if hysteria_streams(credentials) {
        methods.push("hy2");
    }
    if reality_streams(credentials) {
        methods.push("reality");
    }
    if methods.is_empty() {
        return Err(
            "this server is set up in an older way: ask the person who runs it to update it"
                .to_owned(),
        );
    }
    let stored = credentials.to_plaintext_json().map_err(|e| e.to_string())?;
    let stored = String::from_utf8(stored).map_err(|_| "the invite is damaged".to_owned())?;
    fields(json!({
        "label": label,
        "host": host,
        "methods": methods,
        "credentials": stored,
    }))
}
