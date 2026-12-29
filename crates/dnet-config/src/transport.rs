// SPDX-License-Identifier: GPL-3.0-or-later
//! T260 — the settings a saved server's credentials give each connection method the primary core carries itself,
//! shared by the service on a computer and the app on a phone (moved from the service, ADR-0016).

use dnet_core::feed::applied::ClientDefinitions;
use dnet_core::profile::ProfileKind;

use crate::credentials::EndpointCredentials;
use crate::hysteria2::{Hysteria2ClientParams, Hysteria2Settings, Hysteria2Transport};
use crate::primary::PrimaryTransport;
use crate::reality::{RealityClientParams, RealitySettings, RealityTransport};

/// Whether the REALITY carrier of this endpoint carries a person's connections directly, as streams, instead of
/// carrying the session (T213, ADR-0010).
///
/// Over a TCP carrier the session puts a tunnel's packets inside one TCP connection, so each application's TCP
/// connection is carried inside another one. On a mobile network that melts down under ordinary load: measured on
/// the owner's computer, name lookups through such a tunnel timed out after ten seconds and the connection was
/// declared dead about thirty seconds after it came up. Streams have no inner tunnel, so they have no inner timers
/// fighting the outer ones.
///
/// Only a server that made this device its own login on the carrier can do it, so the login is also the proof: a
/// server set up before that has none, refuses everything else a carrier is asked for, and keeps being used through
/// the session. Hysteria 2 stays on the session, because its packets ride QUIC datagrams and not a stream.
pub fn reality_streams(credentials: &EndpointCredentials) -> bool {
    credentials.reality.is_some()
        && credentials
            .session
            .as_ref()
            .is_some_and(|s| s.carrier_id.is_some())
}

/// Whether the Hysteria 2 carrier of this endpoint carries a person's connections directly, as QUIC streams, instead of
/// carrying the session (T216). The session puts a second TCP stack at each end inside QUIC datagrams: measured on the
/// owner's Wi-Fi it gave about a quarter of what the Wi-Fi itself gives, while carrying streams is what the protocol was
/// made for. As for REALITY, only a server that made this device its own login can do it, and that login is the proof.
pub fn hysteria_streams(credentials: &EndpointCredentials) -> bool {
    credentials.hysteria2.is_some()
        && credentials
            .session
            .as_ref()
            .is_some_and(|s| s.hy2_login.is_some())
}

/// The transport settings of a primary-core profile. Built here, owned by the caller, because
/// [`PrimaryTransport`] only borrows them.
pub enum OwnedTransport {
    Hysteria2(Hysteria2Transport),
    VlessReality(RealityTransport),
}

impl OwnedTransport {
    pub fn borrowed(&self) -> PrimaryTransport<'_> {
        match self {
            OwnedTransport::Hysteria2(t) => PrimaryTransport::Hysteria2(t),
            OwnedTransport::VlessReality(t) => PrimaryTransport::VlessReality(t),
        }
    }
}

/// The transport for a profile the primary core carries itself, or `None` for AmneziaWG (which has
/// its own core) or when the endpoint has no credentials for the profile.
///
/// `client` is what an applied profile feed says about the client-only parameters (ADR-0002 §6); where
/// it says nothing, the bundled defaults apply. The endpoint's own parameters always come from its
/// stored credentials.
pub fn primary_transport(
    kind: ProfileKind,
    credentials: &EndpointCredentials,
    client: &ClientDefinitions,
) -> Option<OwnedTransport> {
    match kind {
        ProfileKind::AmneziaWg => None,
        ProfileKind::Hysteria2 => credentials.hysteria2.as_ref().map(|bundle| {
            let mut login = bundle.credentials.clone();
            // The device's own password where the server made one: the shared one is not accepted for streams.
            if let Some(own) = credentials
                .session
                .as_ref()
                .and_then(|s| s.hy2_login.as_ref())
            {
                login.auth_password = own.clone();
            }
            OwnedTransport::Hysteria2(Hysteria2Transport {
                settings: Hysteria2Settings {
                    client: hysteria2_client(client),
                    endpoint: bundle.endpoint.clone(),
                },
                credentials: login,
            })
        }),
        ProfileKind::VlessReality => credentials.reality.as_ref().map(|bundle| {
            let mut login = bundle.credentials.clone();
            // The device's own login where the server made one: the shared one is not accepted by such a server.
            if let Some(own) = credentials
                .session
                .as_ref()
                .and_then(|s| s.carrier_id.as_ref())
            {
                login.uuid = own.clone();
            }
            OwnedTransport::VlessReality(RealityTransport {
                settings: RealitySettings {
                    client: reality_client(client),
                    endpoint: bundle.endpoint.clone(),
                },
                credentials: login,
            })
        }),
    }
}

/// Hysteria 2's client parameters: the feed's where it gave one, the bundled default where not.
fn hysteria2_client(client: &ClientDefinitions) -> Hysteria2ClientParams {
    let bundled = Hysteria2ClientParams::default();
    Hysteria2ClientParams {
        bbr_profile: client.hysteria2.bbr_profile.unwrap_or(bundled.bbr_profile),
        chrome_parrot: client
            .hysteria2
            .chrome_parrot
            .unwrap_or(bundled.chrome_parrot),
    }
}

/// REALITY's client parameters: the feed's where it gave one, the bundled default where not.
fn reality_client(client: &ClientDefinitions) -> RealityClientParams {
    RealityClientParams {
        utls_fingerprint: client
            .reality
            .utls_fingerprint
            .unwrap_or(RealityClientParams::default().utls_fingerprint),
    }
}
