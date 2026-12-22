# ADR-0010: Carry ordinary traffic as streams over a TCP carrier

**Status**: **Accepted** 2026-11-16, option A, narrowed (section 5). The owner said to decide technical matters and to use
whatever it takes to use the whole line; the security-relevant parts below were reviewed against the real core and a
real server before being kept.
**Task**: T210, T212, T213

---

## 1. The problem, measured

On a phone tether (a network that blocks UDP) the only carrier that works is VLESS+REALITY over TCP. The session
(ADR-0008) is a WireGuard-type tunnel with its own network stack, and over a TCP carrier its packets ride one TCP
connection, so each application's TCP connection is carried inside another TCP connection. Measured 2026-11-16 on the
owner's computer, same minutes: direct to Cloudflare 174 Mbit/s; the tunnel over REALITY gave a few Mbit/s on a good
minute and stalled or reset large downloads on a bad one. The server itself is not the limit (its own connection
measures 1.6 to 2.4 Gbit/s). That TCP-in-TCP is the cause is a reading of the design and has **not** been proved by a
capture on both ends.

## 2. What was checked and found (2026-11-16)

The server's configuration (`dnet-provision/src/bootstrap.rs`) refuses everything a carrier user asks for except the
session's own UDP port: `{ "inbound": ["hy2-in","reality-in"], "action": "reject" }`. A client that tried to send
ordinary streams over the carrier was connected, and then every stream was closed by the server at once (tried with a
plain proxy core against the owner's server, same day). So streams over a carrier need a **server change**, which is a
change of what a leaked carrier credential allows.

## 3. The decision this needs

Allow, on a carrier inbound, ordinary outbound streams to the public internet, so that a TCP carrier can carry
applications' connections directly (no inner session on that path), and keep the session for what needs it.

What the session gives today and a carrier would not, unless it is rebuilt:

1. **Per-device keys.** Each device has its own WireGuard key, so one friend's access can be removed without touching the
   others. The carriers have **one** credential for every device. Opening streams on a carrier makes that single
   credential an open proxy: removing a friend would no longer remove their access. Needs **one carrier user per device**
   (a user list in the server's carrier inbounds, and a credential per device in the invite).
2. **Private addresses stay closed.** The session refuses private ranges (`ip_is_private`), which includes the cloud
   provider's metadata address. A carrier stream must refuse them too, after resolving names on the server.
3. **Fair share.** The per-connection rate script applies to the session's address; it would have to apply to carrier
   streams too.
4. **Moving between carriers without ending connections** (ADR-0008's headline) is lost on the stream path: a switch
   would end connections, as it does on the AmneziaWG path today.

## 4. Options

- **A (recommended).** Per-device carrier users, streams allowed on the TCP carrier only, private ranges refused, rate
  rule extended; the client uses streams when the winning carrier is TCP and the session when it is UDP. Cost: server
  script, invite format, client config, fairness, a security review, a rerun of every server's setup script.
- **B.** Keep the session everywhere and make the TCP carrier less harmful (smaller inner packets, congestion settings
  inside the session, parallel carrier connections). Cheaper, no server change, **unproven** to reach line speed.
- **C.** Find a UDP carrier that survives such networks (QUIC on 443, another port), and measure it first. Does not need
  any of the above where it works; does nothing where UDP is blocked outright.

Recommendation: measure B and C first (a day), because they are free of the security trade-off, then do A only if the
measurements say TCP carriers are still far below the line.

## 5. What was decided and built (2026-11-16)

Option A, with these limits:

- **Per-device logins.** The server gives each device its own REALITY login (a random UUID kept in the device list
  beside the device's key, `devices.json`). Taking a device off the server takes its login off with it. The device
  holds it in its credentials (`session.carrier_id`, stored form version 3), received in the report of the add script
  and in the invite for a friend; the owner's own login never goes into an invite (a test holds this).
- **The shared login stays, for the session only.** The old shared REALITY login is still accepted so a device that
  has not been given its own keeps working, but a rule (`auth_user: dnet`) refuses everything except the session
  port for it, as before. A leak of it is no more than it was.
- **A device login is treated like the session**: names are resolved on the server, and anything private (loopback,
  link-local such as the cloud metadata address, 10/8, 172.16/12, 192.168/16) is refused, apart from the measurement
  origin, which maps to the server's own loopback origin exactly as in the session. The server's account is also
  kept from those ranges by its own firewall rules (the layer below).
- **Hysteria 2 stays on the session**, because its packets ride QUIC datagrams and there is no stream in a stream.
- **The client** uses streams over REALITY exactly when it holds a device login (`plan::reality_streams`): the
  presence of the login is the proof that the server can do it. Without one, nothing changes. A session that starts on
  Hysteria 2 no longer offers REALITY as a second carrier on such a server; moving to REALITY is a restart.
- **Verified on the two real servers** (a plain proxy core, 2026-11-16): the device login reaches public sites
  (200), is refused 169.254.169.254, 127.0.0.1:22 and 10.0.0.1, reaches the measurement origin (the server answers);
  the shared login is refused a public site.

Not done, and said so: **per-device rate sharing** (the fairness script keys on the session's addresses, so streams
share the server's exit by TCP's ordinary fairness, not by a per-device cap), **removing a device's login on the
servers of friends already added** (their credentials predate it, so they keep using the session until they are given
theirs again with a new invite).

## 6. Security review (2026-11-16) and what it changed

A review of the change found no critical or high issue. It found, and this change made:

- **The door's connection limit was written for one connection per device.** With streams each connection a device makes is a
  connection to the door, so 5 a second (burst 20) per address would have stalled a busy page. It is now 50 a second
  (burst 200). It lives in a chain of its own (`DNET-DOOR`, `DNET-DOOR6`) that is emptied and rebuilt on every run: the
  first version of the rule sat in `INPUT` itself and a second run of the script **left the old stricter rule beside the new
  one** (found by looking at the live firewall, not by the tests). The earlier forms are removed. Checked on both servers: one
  rule, and 60 parallel connections through a device login all succeeded.
- **The setup report carried every device's login**; it now carries only the first device's (the one the client is making
  credentials for).
- **A damaged device list** now says that no device can be added or removed until it is repaired.
- **The logging switch** says once, at warn level, that it is on.
- **More ranges checked on both real servers** with a device login: 0.0.0.0, 100.64.0.1, `[::ffff:10.0.0.1]`, `[::1]`
  and `[fd00::1]` are all refused (as are 169.254.169.254, 127.0.0.1 and 10.0.0.1).

Left as it is, and said so: **the exit's connection cap is shared by all devices** (60 new connections a second for the
account, burst 300), so one device can use it up and slow the others: this assumes the people on a server trust each other,
which is the project's use (the owner and friends).

## 7. Hysteria 2 too (2026-12-03, T216)

Section 3 left Hysteria 2 on the session "because its packets ride QUIC datagrams and there is no stream in a stream". That
reasoning was wrong in the way that matters. Carrying ordinary connections *directly* as QUIC streams puts nothing inside
anything (there is no inner connection at all), and it is what the protocol was made for. The session is the thing with the
second stack: on the owner's upstairs Wi-Fi it gave 2.8 / 8.9 / 9.0 Mbit/s for 1 / 4 / 8 downloads while the Wi-Fi itself gives
35 to 44; as direct QUIC streams, with a password of the device's own, **49 / 59 / 53**. So both carriers now do the same:
a device with its own login on a carrier uses that carrier directly; one without keeps the session. The cost named in
section 3 is paid again for this carrier and is the same one: moving between carriers without ending connections
(ADR-0008's headline) is gone for a device that has both logins, and a move is a restart.
Per-device passwords, the shared password confined to the session, and the session's safety rules for a device login (names
resolved, private ranges refused, the origin mapped) are exactly as for REALITY; the same layer below (the account's firewall
rules) backs them up.
