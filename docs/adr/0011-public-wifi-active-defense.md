# ADR-0011: Noticing and blocking an attack on a public network, not striking back

**Status**: **Accepted, narrowed.** The owner asked for this and said to decide the technical and legal limits myself.
Decided here: detect, block locally, log in detail, notify. **Never** contact, "warn", or act against the other
device. That part of what was asked is refused outright (section 2), not deferred — no future task should reopen it
without a human owner reading section 2 again and a lawyer's sign-off, because what was asked for is a crime in most
places regardless of who the device is pointed at.
**Task**: proposed here as T222-T227 (tasks.md), none built yet.

---

## 1. What was asked, in the owner's words

> "someone maliciously trying to attack or gain access of our device when we are connected on a public network...
> firstly our software sends them a warning... if they still try... then our system keeps the user protected...
> sends some kind of attack or ... reverse attack or a defense attack back as a recoil."

Plus: a notification centre in the window, mirrored to a native Windows toast, with a detail view (the other side's
IP, what was seen, when) kept for the owner's own use or to hand to authorities.

## 2. The part this refuses: "warning" the other side, or hitting back

Sending anything to a device because it is suspected of attacking you — a "stop or else" packet, let alone a
payload that does something to it — is **initiating contact with a computer the owner does not own and has no
authorization to touch**, over a network (someone else's public Wi-Fi) the owner also doesn't own. That is true
whether the packet is framed as a warning, a defensive reflex, or a "recoil": the law (most countries' unauthorized-
access and computer-misuse statutes; in the US, the CFAA covers this specifically, and it is a crime even when you
were attacked first — "hacking back" has no self-defense exception anywhere this product ships) does not care about
the framing, only that bytes meant to affect another system were sent without its owner's permission.

It also does not survive contact with how detection actually works: every signal available here (an ARP reply
claiming the gateway's address, an unexpected device probing the host's ports, a deauth frame) identifies a MAC or
IP, not a person, and addresses are trivial to spoof or misattribute — shared library Wi-Fi, a captive-portal
gateway doing something unusual, or another security tool scanning for its own reasons all look similar from here. An
automatic strike against the wrong, innocent device is not a hypothetical edge case; it is the ordinary failure mode
of this kind of detector, and this product runs widely enough that it would happen.

What this buys instead, built properly: detection, a local block, a full log, and a loud notification, which is
everything the owner actually wants *for themselves* (staying safe, having the other side's address on record for
authorities) without the part that is a crime and that risks hitting an innocent device. This is the only part of
this ADR not open to being revisited by a later task; it would need a new ADR, read by the owner, saying so
explicitly.

## 3. What a public network actually threatens here, and what already helps

The owner's own device, on a network it does not control, reached by other devices on the same network segment. In
scope for v1 (a Windows laptop; the service already runs Tier 2 session and stream carriers, which already hide the
real traffic from the network and already refuse private-address destinations — ADR-0008, ADR-0010):

1. **ARP/gateway impersonation (the classic public-Wi-Fi MITM).** A device on the segment answers for the gateway's
   address with its own MAC, so traffic that has not yet entered the tunnel goes through it first. `netwatch.rs`
   already reacts to a **gateway change** (`GatewayChange`, used today to follow a legitimate new router);  a change
   where the new MAC does not match what DHCP most recently handed out, with no corresponding Wi-Fi reassociation,
   is the one case worth telling the owner about. Response: nothing new routes through the suspect gateway until the
   tunnel is up (already true, fail-closed, ADR already accepted), log it, notify.
   **Built as T224** (2026-12-13): reads the neighbour table the system already keeps (no packet sent, no privilege), per
   adapter, and tells one network from another by the Wi-Fi name (not by the system's network identifier, which is derived
   from the router's own hardware address and would change with the thing being watched). One change is a Warning, three
   in ten minutes Critical. **It cannot see:** an attacker who copies the router's hardware address exactly, or who is the
   router (a fake access point with the same name); poisoning that began before the first reading; one shorter than the 5 s
   between readings; IPv6 neighbour discovery; and it reports a persistent single poisoning once (the new address becomes the
   remembered one, or a router replaced for good would warn for ever).
2. **Unsolicited inbound probing of the host while on the network** (port scans, SMB/NetBIOS probes — the traffic
   Windows' own public-network firewall profile is supposed to stop, and mostly does; this adds visibility and a
   record, not a new control). Windows Filtering Platform already gives callback-based visibility into blocked
   connections without a new always-on packet capture. **Built as T226** (2026-12-14), and measured to work differently
   from what this paragraph assumed: the engine's event feed does **not** report refused unicast inbound connections by
   default, nor with the packet-drop audit policy on; it does under its port-scan keyword, which the service adds to the
   engine's event collection (**an engine-wide option: it adds events only, no rule, no filter, no audit policy**; the last
   feed that needed it removes it again, and it is re-checked every 30 s because the setting is shared with other software).
   Those events carry no direction, so they count only when no program owns them. **What it cannot do:** a flood of
   events can fill the queue (attempts are then counted, logged and let go, so a flood can hide a scan); a forged source
   address (the router's) produces a notice that names an innocent address; IPv6 is not read.
3. **Rogue DHCP** (a second DHCP server answering, often paired with #1). Detectable by watching for more than one
   DHCP server reply on the segment within a lease cycle.
4. **Out of scope for v1, named so it is not silently forgotten:** 802.11 deauth/disassoc frames (needs monitor-mode
   access to the Wi-Fi radio, which the Windows driver model does not give an ordinary application without a
   specialized adapter — a real gap on this platform, not an oversight) and anything on a phone (ADR-0005/Android-on-
   hold).

None of this needs new privileged surface beyond what `dnetd` already has (it is already SYSTEM, already parses
network configuration, already owns the routes): it needs new *code*, which is exactly why it gets its own review
before a line of it is merged, same as every change here touching routing or the privileged process.

## 4. The notification centre

A new `SecuritySignal` event, alongside the existing `ConnectionEvent` the engine already emits (same shape:
`Telemetry::record`, already wired to the window over the existing IPC and already has a severity-worthy sibling in
`Degraded`/`ProfileBlocked`). Levels: Info, Notice, Warning, Critical — each configurable by the owner to be silent,
in-app only, or also a native toast (`tauri-plugin-notification`, not wired up yet — checked, absent from both
`Cargo.toml` and `capabilities/default.json`). Every signal carries what was seen (the kind), when, and the facts
useful to hand to someone else later (source address, port, the gateway's claimed vs. remembered MAC) behind a
"details" disclosure in the window, never only a bare toast. A new drawer (reusing `Drawer.svelte`'s pattern) lists
history; a bell with an unread count sits where the version chip is today. The underlying event is a new, typed,
small surface over the same control pipe the window already reads from — no new window capability, no `@html`, same
cleaning rule as every other string from the service (the contributor rules, R4).

## 5. Phasing (T222-T227, none started)

- **T222**: `SecuritySignal` type end to end — engine event, IPC encoding (`dnet-ipc`), a `GetSignals`/push path,
  window drawer and bell, settings for per-level routing, tests at each layer. No detector yet; this is plumbing,
  and the first thing fed through it on purpose is the gateway-impersonation check below, not a synthetic test
  event, so the feature is proven against something real from the day it ships.
- **T223**: Windows toast via `tauri-plugin-notification` (capability, permission, one real notification, one test
  that the window never panics without the OS notification permission granted).
- **T224**: gateway-impersonation detection in `netwatch.rs`'s existing gateway-change path (section 3.1): a security
  review before merge, since it reads link-layer data the process does not read today.
- **T225**: rogue-DHCP detection (3.3). Same review gate.
- **T226**: the host-probe signal (3.2), reading WFP's own block log rather than adding a packet filter.
- **T227**: a written note (this file, section 2, restated) linked from the contributor rules' rules list, so later work
  reads the refusal before it reads the rest of this ADR.

Each of T222-226 lands as its own reviewed, tested change, in the same small-commits discipline as everything else
here (the contributor rules) — not as one pass that touches the privileged process five ways at once.
