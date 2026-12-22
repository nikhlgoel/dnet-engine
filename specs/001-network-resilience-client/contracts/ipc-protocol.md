# Contract: dnet-tray ⇄ dnetd IPC

**Transport**: Windows named pipe `\\.\pipe\DNetEngine\control`
**Framing**: 4-byte little-endian length prefix, then UTF-8 JSON
**Owner crate**: `dnet-ipc` (shared by both sides)

This contract is written before implementation and becomes the first failing test suite
(Constitution Principle IV).

---

## Authorization

The privilege boundary lives here. `dnet-tray` is unprivileged; `dnetd` is LocalSystem.

1. **Pipe ACL.** Created with an explicit SDDL granting `GENERIC_READ | GENERIC_WRITE` to
   `Authenticated Users` and full control to `SYSTEM` and `Administrators`. It is never created with
   a `NULL` DACL.
2. **Per-connection identity check.** On accept, `dnetd` calls `ImpersonateNamedPipeClient`, captures
   the client token, and reverts immediately. It records the client SID and session ID.
3. **Mutating operations require the interactive console user.** Any request in the *Mutating* class
   below is rejected unless the client's session ID equals the active console session and the client
   SID matches the logged-on user. Read-only requests need only an authenticated caller.
4. **No request is trusted for content.** All paths, patterns, addresses, and identifiers are
   validated server-side. The tray is treated as hostile input (Principle V).

**Rejection is explicit**: `Err(Unauthorized { reason })`. Silent no-ops are a defect.

---

## Request classes

| Class | Requests | Authorization |
|---|---|---|
| **Read-only** | `GetVersion`, `GetState`, `GetSession`, `GetPaths`, `GetStats`, `GetComponents`, `GetGuard`, `ListEndpoints`, `ListProfiles`, `ListRules`, `GetDiagnostics`, `ListPending` | Authenticated caller |
| **Mutating** | `Connect`, `Disconnect`, `AddEndpoint`, `RemoveEndpoint`, `SetEndpointEnabled`, `AddRule`, `RemoveRule`, `SetProfileParams`, `EnableBrutal`, `DisableBrutal`, `SetEncryptedDnsHandling`, `SetKillSwitch`, `ReleaseGuard`, `Shutdown`, `WatchApp`, `GetLog`, `GetSignals`, `StartProvisioning`, `CancelProvisioning`, `RejectChange` | Interactive console user |
| **Approval** | `ApproveChange` | An **elevated** client in the console session (any account: a standard user who types an administrator's credentials into the Windows prompt runs the approver as that administrator) |
| **Stream** | `Subscribe` | Authenticated caller |

---

## Core messages

### `GetVersion → ProtocolVersion` (T132)

The first thing a client asks. The service answers it itself, to any authenticated caller, without
consulting any state:

```jsonc
{ "protocol_version": 1, "min_protocol_version": 1, "service_version": "0.1.0" }
```

- `protocol_version` is the newest version the service speaks; `min_protocol_version` the oldest
  client it still serves. A client speaking `c` can talk to it when `min_protocol_version <= c <=
  protocol_version`; outside that range the client stops and tells the user which end to update.
- `protocol_version` goes up when a change would break an existing client (a request or field removed
  or changed in meaning, a rule an old client would trip over). Adding a request, or an optional field
  a client may ignore, does not change it. `service_version` is for people, never for deciding.
- Both numbers are integers from 1; `service_version` is at most 64 characters of letters, digits and
  `. - + _`. A client treats the reply as untrusted input and refuses anything else.
- A service that answers `GetVersion` with `InvalidRequest` predates this request; a client treats
  it as incompatible rather than assuming it is fine.
- This is the same idea as Docker's engine API version negotiation: the engine and the programs that
  drive it are updated separately, and must be able to tell whether they still understand each other.

### `GetState → StateSnapshot`

```jsonc
{
  "status": "Disconnected | Probing | Connected | Failed",
  "active_profile":  { "id": "...", "kind": "AmneziaWg", "tier": "Tier1" } | null,
  "active_endpoint": { "id": "...", "label": "oracle-mumbai" } | null,
  "carrying_path":   { "kind": "Wifi", "quality": { "loss": 0.02, "rtt_ms": 43 } } | null,
  "standby_paths":   [ { "kind": "Cellular", "role": "Standby" } ],
  "failure":         { "cause": "AllProfilesBlocked", "detail": "..." } | null,
  "warnings":        [ "Tier2ProfileActive", "BrutalEnabled", "EncryptedDnsOverridden" ]
}
```

> **Implemented shape (T125, 2026-10-20).** `carrying_path` and `standby_paths` are **absent** until
> Phase 7 can produce them; an empty list would claim there is no standby path. `routing_posture`
> is added: `{"posture":"Tunnelled","tier":"Tier1"}` or `{"posture":"FailClosed"}`. It is the posture
> the engine **decided**, not proof that the OS enforces it. `failure` also carries `title`, `detail`
> and `action`. `active_profile` and `active_endpoint` are set only while `Connected`.
> A snapshot that contradicts itself (connected with nothing active, failed with no cause, tunnelled
> while not connected, a posture tier that differs from the profile's) is refused by the encoder and
> by the decoder.

**Contract requirements**
- `tier` is **always** present on an active profile. The UI must be able to show it without a second
  request (FR-016b).
- `failure.cause` is one of the seven distinguishable `FailureCause` variants. `"Unknown"` is not a
  permitted value (FR-039, SC-020).
- `warnings` surfaces every state the user consented to but should not forget.

### `GetPaths → PathsReply` and `GetStats → StatsReply` (T144)

Added so the interface can show the networks and the session without inventing anything. Both are
read-only. **Additive:** the protocol version is not raised (an addition never raises it, see
`GetVersion`); a service that predates them answers `InvalidRequest` ("unknown request"), which a
client shows as "this service cannot say", never as an empty list.

```jsonc
// GetPaths
{ "as_of_unix_ms": 1730000000000,      // when this was true, by the service's clock
  "watching": true,                    // false: nothing is connected, so nothing is being looked at
  "paths": [ { "id": "7", "kind": "Wifi | Cellular | Ethernet | Other",
               "name": "Hostel-5G" | null,           // cleaned, at most 64 characters
               "role": "Carrying | Standby | Unusable",
               "measured": true,                     // false: nothing below may be read as fine
               "quality": "Good | Poor | Unusable" | null,
               "rtt_ms": 43.3 | null, "jitter_ms": 4.0 | null, "loss": 0.023 | null,
               "trace_ms": [40.1, null, 45.5],       // at most 64; null is a lost probe
               "typical_ms": [38.0, 52.0] | null } ],   // 10th-90th percentile, once there are enough
  "degraded": { "path": "7", "quality": "Poor", "staying": "OnlyPath" } | null }

// GetStats
{ "connected": true, "connected_for_s": 11520, "network_changes": 2,
  "changes_that_drop_connections": 1,  // changes under a Tier 2 profile
  "method_switches": 1, "endpoint_switches": 0,
  "degraded_periods": 1, "longest_degraded_s": 6 }  |  { "connected": false }
```

- **Nothing is claimed that was not measured.** A network with no recent measurement has
  `measured: false` and `null` for `quality`, `rtt_ms`, `jitter_ms` and `loss`; a reply that says
  otherwise is refused by the decoder. A client must not read `null` as "fine".
- **Never stale as current.** `as_of_unix_ms` lets a client say "last known"; the service stamps every
  reply. A network whose probes have gone quiet reads as unmeasured, not as its last value.
- **A network name is untrusted text** (chosen by whoever runs the access point): control and
  direction-changing characters are removed and the length capped on both ends. It can reveal where a
  person is: it is shown only locally and kept out of the diagnostics bundle by default (T112).
  Recent Windows may refuse to give it until the user allows location access; the name is then
  `null` and the network is shown by its kind.
- **Counters, not comparisons.** `GetStats` counts what happened (events the engine recorded). There
  is no drop counter or interruption length because nothing measures when traffic stopped; and no
  "improvement" figure, because that needs a comparison nobody has made. `longest_degraded_s` is how
  long the carrying network was poor with no way out (`Degraded` to `Recovered`).
- Interface ids are decimal strings; every bound above is enforced by the decoder (a client refuses
  more than 32 networks, a trace over 64 readings, a latency over a day, loss outside 0 to 1, more
  than one carrying network, or stats that contradict themselves).

### `GetSignals → { signals }` (T222, ADR-0011)

What the product noticed about an attack on the network the computer is on, newest first, for the person to read.
**Additive** (an older service answers `InvalidRequest` "unknown request": a client says it cannot report, never "nothing
was noticed"). **It carries addresses** (an IP, a hardware address: the owner's own record, the point of the feature), unlike
the other reads, so like `GetLog` it is in the **Mutating** class: the interactive console user only (a different signed-in
account, a remote session or another process of the same user is refused), answered before the store is taken so it works
when the store does not. The product never sends it anywhere. Nothing answers or acts on the device a signal names
(ADR-0011 §2). Found by the security review of T222 (2026-12-13); the first version had it read-only.

```jsonc
{ "signals": [
  { "id": 7, "kind": "GatewayImpersonation", "level": "Warning",
    "first_at_unix_ms": 1730000000000, "last_at_unix_ms": 1730000030000, "count": 3,
    "title": "Another device is answering for your router",
    "facts": [["Router's address", "192.168.1.1"], ["Now claimed by", "aa:bb:cc:00:00:99"]] } ] }
```

- The reply also carries **`"watchers": [ { "watcher": "Router"|"Dhcp"|"Probes", "state": "Starting"|"Running"|"Degraded"|"Stopped", "note": "…" } ]`**: what each
  watcher can see. A list of notices is only worth reading beside it: a client must not say "nothing was noticed" unless every
  watcher is `Running`. `note` is a fixed sentence from the service (cleaned and at most 120 characters), and a `Degraded` or
  `Stopped` watcher with no note is refused by the decoder. At most 8 watchers, none twice.
- `kind` is one of `GatewayImpersonation`, `RogueDhcp`, `InboundProbe`; `level` one of `Info`, `Notice`, `Warning`,
  `Critical`. A closed list: a new kind is a task and a review, not a string.
- **Bounds, enforced by the service when it records and again by every decoder:** at most 200 signals (and, whatever the
  words, at most 512 KiB of reply: the oldest are left out, never the newest), 12 facts each, a
  title of at most 120 characters, a label of 40 and a value of 200; hostile and control characters removed on both
  ends by one shared rule (`dnet_core::security_signal::is_hostile`; the words can come from the network); ids strictly decreasing (newest first); `first_at_unix_ms` no later than
  `last_at_unix_ms`; `count` at least 1; an empty title or label is refused.
- **No flood.** The same kind with the same title **and the same subject (its first detail)** inside one minute of the last sighting is that signal seen again
  (`count` and `last_at_unix_ms` move, the level only ever rises), not a new row. When the log is full, room is made by
  letting go of the least serious, then the oldest, so a flood of minor sightings cannot push out a serious one.

### `ListEndpoints → { endpoints }` and `ListRules → { rules, encrypted_dns }` (T146, T100)

Read-only. The window draws exactly these fields, and `dnet-view` copies only these out of the reply.

```jsonc
// ListEndpoints: at most 64. `address` is host:port as the service will dial it; credentials are never returned.
{ "endpoints": [ { "id": "<uuid>", "label": "oracle-mumbai", "address": "203.0.113.9:44443",
                   "enabled": true, "health": "Unknown | Healthy | Degraded | Unreachable" } ] }

// ListRules: the rule list, and the encrypted-name choice that rides along with it (no request of its own
// was warranted for two booleans).
{ "rules": [ { "id": "<uuid>", "kind": "domain | domain_suffix | ip_cidr | application | dns_port | encrypted_dns_port",
               "value": "example.com", "precedence": 1, "action": "Bypass",
               "reliability": "Deterministic | BestEffort", "builtin": true } ],
  "encrypted_dns": { "block": true,            // false: the person opted out (SetEncryptedDnsHandling)
                     "needs_disclosure": false // true until the first-run disclosure has been shown and answered
                   } }
```

- `id`, `kind` and `value` were added with T108 (additive). `value` is the name, range, program path or port
  the rule matches. Like the endpoint hosts beside it, it is visible to any authenticated caller (Read-only).
- `reliability` is `BestEffort` for application rules and `Deterministic` for address and domain rules (Principle
  VI); a window shows the difference in the row itself, never in a tooltip.
- A client treats a list that is not in this form as an error with a reason, never as an empty list: "no
  endpoints" and "could not read the endpoints" are different things to tell a person.

### `Connect { endpoint: Option<EndpointId>, profile: Option<ProfileId> } → Accepted`

Both fields `null` means "choose for me" — the single-control path (FR-036).

- `profile` is 1 to 64 of `a-z`, `0-9`, `-`, not starting or ending with `-`. `endpoint` is a UUID
  in hyphenated form. `acknowledge_tier2` must be a boolean if present. Anything else is
  `InvalidRequest`; a malformed selector is never ignored. A named `profile` is tried alone and no
  other is substituted. A named `endpoint` is validated but the engine cannot yet honour one, so the
  daemon answers `InvalidRequest` saying so rather than connecting elsewhere.
- If the selection resolves to a `Tier2` profile while a `Tier1` profile is viable, the server
  responds `Err(TierDowngradeRequiresConsent { profile, tier })`. The tray must re-issue with
  `acknowledge_tier2: true`. Consent is not inferable from the first request (FR-016b).
- Progress is delivered on the `Subscribe` stream, not as a blocking response.
- **Remembered (T147).** An accepted `Connect` is remembered with its `profile`; any `Disconnect`
  forgets it, even one answered `NotConnected`. A service that starts with a connect remembered
  connects again with the same selection, after start-up recovery and only if it may connect at all.
  Nothing on the wire changes; a client that wants the product off after a restart sends
  `Disconnect`.
- **Kept trying (T148).** While a connect is remembered and nothing is connected or being
  connected, the service connects again on its own with the same selection (backing off from 15 s to
  5 min, sooner on a network change). Clients see it as an ordinary connect on the `Subscribe`
  stream; `Disconnect` ends it.

### `GetComponents → ComponentsReply` (T170, IPC-28)

Every part of the connection with its state and why (ADR-0008 section 3.6): each network, the connection, the endpoint
carrying it, the routing decision and a sign-in page in the way. Read-only and **additive** (no version bump; a service
that predates it answers `InvalidRequest` "unknown request", which a client shows as "this service cannot say").

```jsonc
{ "as_of_unix_ms": 1730000000000,
  "overall": "Unknown | Off | Starting | Ok | Degraded | Blocked | Failed",   // the worst part (order in dnet_core::registry)
  "components": [ { "kind": "NetworkPath | CarrierLeaf | Session | Endpoint | CoreProcess | Adapter | Routes | DnsHandling | Guard | CaptivePortal",
                    "id": "interface-7",            // opaque, 1 to 64 characters
                    "state": "Unknown | Off | Starting | Ok | Degraded | Blocked | Failed",
                    "reason": "Wi-Fi: carrying the connection, but lossy or slow",   // the part's own words, never cut, at most 512 characters
                    "changed_ago_ms": 30000,        // how long before as_of the state last changed (an age, not a clock)
                    "latency_ms": 95 | null, "loss_permille": 34 | null, "restarts": 2 | null } ] }   // at most 128 components
```

- **Nothing here names a person's things.** No endpoint label or address, no network name, no credential: ids are opaque,
  and the service builds each reason from its own fixed words and `dnet_core::failure::explain` titles.
- **A part with no facts is absent, not fine.** Today the service reports networks, the connection, the endpoint, the
  routing decision and the sign-in page; the transport processes, the adapter, name-server handling, the guard and each
  carrier are not reported yet, and a client must not read their absence as healthy. A network nobody has measured is `Unknown`.
- **The routing reading is a decision.** It says so in its words: nothing at the operating-system level enforces it yet.
- **Strict, as every client-side decoder here:** an unknown kind or state, a duplicate part, a number out of range, a reason
  over the bound or a count over 128 is refused; hostile characters are removed on both ends; nothing is cut.
- **The summary is checked against the parts.** `overall` is computed by the service from the parts it writes (the same
  `dnet_core::registry::roll_up` a client can run), and a decoder refuses a reply whose `overall` differs: Ok over a Failed part,
  or Ok over no parts, contradicts itself. A part the decoder would refuse (an id empty once cleaned or too long, a reason too
  long) is left out by the service, so one odd part cannot make a client refuse the whole reply.
- **Age is counted from the moment the service first saw the state.** The service looks at its facts once a second for as long
  as it runs (and again when asked), so `changed_ago_ms` is the real age to within a second, whether or not anyone asked.
  A state that flips and flips back inside one second is not seen.

### Quit completely: `Shutdown` (T214)

`Shutdown` -> `{ "accepted": true }`. Class **Mutating** (the signed-in person, like `Disconnect`). The service turns the
connection off, forgets that it was left on (so it does not connect again at the next start), and, a moment after answering,
stops itself by the path the system's own stop takes: the tunnel comes down, the firewall guard comes out, and the
transport programs end. It never leaves traffic blocked. The answer means *accepted*: the control pipe goes away with the
service, so a client that wants to know it has stopped watches the service (`sc query`) and the programs, as the tray does.
It cannot be refused for a connection that is up or being made (it is what ends them). The person who may send it may already
`Disconnect`, so it gives no one more than they had.

### The window ended from outside: `WatchApp` (T240)

`WatchApp { "pid": <whole number, 1 or more> }` -> `{ "accepted": true }`. Class **Mutating** (the signed-in person). The window
program tells the service its own process id. The service accepts only the id of **this installation's own `dnet-tray.exe`** (the
one beside the service's program; the path is read from the process, not claimed by the client) and keeps a handle to it; any other
id is an `InvalidRequest`, and a build that cannot look at processes answers "not available". Asking again for an id already
watched is not an error. When that process ends with **a non-zero exit code** (ended from Task Manager, crashed) and no other window
has announced itself within 8 seconds, the service does what `Shutdown` does. It does not, and says so in its log, when the kill
switch is on (its job is to hold the line while the program is not there), when a quit is already under way, or when nobody is signed
in at the console (a log-off or shutdown ends the window too, and the connection is meant to survive that). A window that closes
itself (exit code 0) never causes a quit. The request grants nothing to act on a process: it only asks to be watched.

### The service's log: `GetLog` (T219)

`GetLog { "lines": N }` -> `{ "lines": [ "…", … ] }`, `N` a whole number from 1 to 2000 (anything else, a missing or extra field, is
`InvalidRequest`). Class **Mutating**: it is a read, but the log lives in a folder only administrators can open, so the service
reads it as itself and hands the tail to the interactive console user and no one else (a caller who is not that user is refused
by the class check, as for any change). **It is answered before the domain store and its gate, like `GetGuard`**: it takes no
lock and is not refused while recovery has failed or the configuration was refused, which is exactly when it is needed.

The reply holds the last `N` lines, oldest first, from the current file and the one before it if the current one is short. Each
file is opened **once**, as itself (a reparse point, link or junction is not followed and is refused; a directory or anything
that is not an ordinary file is refused; hard links cannot be told apart and are not), and only its last megabyte is read, the
first line of a cut read being dropped as a half line. Each line has every hostile character (`netview::is_hostile`: controls,
bidirectional and zero-width characters, separators, tags) made into `?` and is cut to 300 characters with an ellipsis; the whole
is held to 400 KB (the oldest lines go first), which is at most about 820 KB as JSON, inside a frame (1 MiB). A log that is not
there is an empty list; one that cannot be read is an `InternalError`, never an empty list.

What the log holds is what the service logs: decisions and reasons, errors, **the address of the person's server, the gateway
and host-route addresses it sets, and requests it refused with the caller's session and account identifiers**; never a credential
and never where the person goes on the network (see `logfile`). It also holds history from before the current console user
signed in (the log is the machine's, not the user's). The person who may ask already sees the decisions through `GetState` and
`Subscribe`; this adds the history across restarts, which `events` does not keep.

### The kill switch: `GetGuard`, `SetKillSwitch`, `ReleaseGuard` (T161, IPC-30; ADR-0006 §5a)

The person's choice to keep a firewall guard in while a connection is up, and the way to take it out. All three are
**additive** (no version bump); a service that predates them answers `InvalidRequest` "unknown request", which a client
shows as "this service cannot say" and offers nothing for.

```jsonc
// GetGuard (Read-only)                 -> { "kill_switch": true|false, "guard_in": true|false|null }
//   guard_in is null when the firewall could not be asked; that is not the same as false.
// SetKillSwitch { "enabled": bool }    -> { "kill_switch": bool, "saved": bool, "guard_in": bool|null, "effect": "words" }
//   on: nothing is put in until the next connection (the reply says so, and says when one is up now that it is not covered).
//   off: a guard that is in comes out at once.  saved:false means the choice stands only until the service stops.
// ReleaseGuard                         -> { "kill_switch": bool, "guard_in": false, "effect": "words" }
//   Asks the firewall itself rather than trusting what the service believes is in; leaves the person's choice as it was.
```

- **When the guard is in.** After the tunnel is up, if the choice is on and the connection can be covered (a session
  connection with a control port; an AmneziaWG connection cannot yet, and is refused with the reason before anything is
  started). A guard that cannot be put in stops the tunnel and fails the connection with the reason: a connection without
  the protection that was asked for is not what the person chose.
- **When it comes out.** On the person's own `Disconnect`, on `SetKillSwitch { false }`, on `ReleaseGuard`, on
  `dnetd release-guard`, on uninstall, and on a start-up recovery **while the switch is off**. **Not** on a failure, a
  restart of the tunnel, the service stopping, **or a start-up recovery while the switch is on**: a crash or a reboot
  must not hand the traffic back, which is the point of a kill switch. Recovery then reverses every other leftover change
  as ever (and still fails if one cannot be reversed), keeps the guard in the firewall and on the journal, and the
  service's own connection logic replaces it when the connection is back.
- **The way out is never behind anything else.** The three requests are answered before the service takes its domain
  store, so `ReleaseGuard` neither waits for a slow request nor fails on a store poisoned by a panic elsewhere. It is
  also exempt from the strict gate that refuses Mutating requests while recovery has failed or the saved configuration is
  refused (T038): those are the situations in which it is needed. (`SetKillSwitch` meets that gate like any change.) It
  removes only the guard's own rules, by the provider's key, and removing what is not there is not an error. When the
  service does not answer at all, `dnetd release-guard` does the same removal from an elevated prompt with no service
  and no console session. Failure is `InternalError` with words that name both.
- **Default and damage.** Off until turned on. The choice sits in its own small file beside the configuration; a file
  that is there but cannot be read, or is not what this build wrote, reads as **on**: protection once asked for is not
  quietly taken away by a damaged record.

### Setting up the person's own server (T150, IPC-26)

```jsonc
{ "request": "PrepareServer", "arch": "amd64" }     // or "arm64"
   // -> { "arch": "amd64", "script": "<text>", "ports": [{"protocol":"udp","port":51820}, ...,
   //        {"protocol":"udp","port":32768,"last_port":60999}], "valid_for_s": 21600 }
   //    `last_port` is optional (T231): present only on a range, always above `port`; a client refuses a reply where it is not.
{ "request": "FinishServer", "label": "my server", "host": "203.0.113.10", "report": "<pasted text>" }
   // -> { "endpoint": "<uuid>" }
```

Both are Mutating, strict, and bounded; nothing a client sent is repeated in an error. `arch` is `amd64` or `arm64`
(the kind of processor the server has; the script checks it before installing anything). `label` and `host` follow the
rules of `AddEndpoint`. `report` is the text the script printed, with up to 32 KiB around it and no control character
except line breaks and tabs. The service keeps the keys **in memory only**, for 6 hours; a second `PrepareServer` for the
same kind returns the same script until the setup is used or expires. The result must carry the client key of the script
that is waiting, or it is refused. `FinishServer` is idle-only. A build without a downloads list answers
`InternalError` ("not available in this build"). The reply to `PrepareServer` is read by clients as untrusted input.

### Configuration requests (Phase 9a, IPC-17 to IPC-21)

```jsonc
{ "request": "AddEndpoint", "label": "home", "host": "203.0.113.9",
  "credentials": { "version": 1, "hysteria2": { ... }, "reality": { ... } } }   // -> { "endpoint": "<uuid>" }
{ "request": "RemoveEndpoint",     "endpoint": "<uuid>" }                       // -> { "applied": true }
{ "request": "SetEndpointEnabled", "endpoint": "<uuid>", "enabled": false }     // -> { "applied": true }
{ "request": "SetEncryptedDnsHandling", "block": false }
   // -> { "block": true }   |   { "block": false, "consequence": "<what allowing costs>" }
```

- **Strict.** Each request names exactly its fields: an unknown field, a missing one, `null` and a
  value of the wrong type are `InvalidRequest`, never ignored or defaulted. There is no `port`: each
  connection method in `credentials` carries its own server port, and a second answer would only
  disagree with the first.
- **Checked by the rules the saved configuration applies.** `label` is 1 to 64 printable ASCII
  characters. `host` is an IPv4 address, never a host name and not yet an IPv6 address: what the connection refuses (`plan`) is
  refused when the server is added, not at the first connect. A name would be looked up on the network the computer
  is on, before the tunnel exists, and that network could answer with an address of its own. A saved file from
  before may still hold either; it loads, and the connect refuses it with its own reason. Not an unspecified,
  multicast or broadcast address. `credentials` is the stored form of a credential set, with at
  least one connection method. A request that passes can always be saved.
- **Errors never repeat what the client sent**: not a label, a host, a credential, nor the name of an
  unknown field. They name the field at fault, or list the fields the request takes.
- **Idle only.** These are accepted only while nothing is connected or being connected; otherwise
  `InvalidRequest` says to disconnect first. The engine and what it drives were built from the
  endpoints and rules of the moment, and replacing them under a live tunnel would leave it running
  on a configuration nobody can see. When accepted, the change is saved first, then applied, and the
  next connect uses it.
- **All or nothing.** The sealed credentials, the saved configuration and the in-memory store change
  together or not at all. A failure to save is `InternalError`, and the service is as it was.
  Removing an endpoint writes the file first and forgets its credentials second, so a failure leaves
  a stray sealed blob at worst, never an endpoint without credentials.
- **Removing an endpoint that holds cloud resources is refused**: it would leave them running and
  billed, and the request has no way to say they should be cleaned up. That goes through provisioning.
- **`SetEncryptedDnsHandling { block: false }` is the one-action opt-out (FR-025a).** Its reply
  carries the consequence, which the interface must show; a client treats a reply without it as
  malformed. `block: true` needs no consent. The choice is saved, and a restart keeps it.
- At most 64 endpoints; a label already in use is refused. The credentials arrive over the control
  pipe, which only the interactive console user can use (Mutating class), and are sealed on arrival;
  they are never returned by any request.

### `AddRule` and `RemoveRule` (T108, IPC-25)

```jsonc
{ "request": "AddRule", "kind": "domain_suffix", "value": "example.com", "action": "bypass" } // -> { "rule": "<uuid>" }
{ "request": "RemoveRule", "rule": "<uuid>" }                                                // -> { "applied": true }
```

- `kind` is `domain` (that name), `domain_suffix` (that name and every name under it), `ip_cidr` or
  `application`; `action` is `tunnel` or `bypass`. Port matchers, `Capture` and `Reject` belong to the
  built-in set and are refused. The pattern gets the rule model's own checks (a name a connection could
  carry; a range that is one and is not inside the FakeIP pool). Strict, and nothing is repeated back.
- **The precedence is the service's.** A person's rule goes after every other rule and never below 200
  (`USER_RULES_START`), whatever the encrypted-DNS choice, so no request can put one ahead of DNS
  capture, the endpoint bypass or the encrypted-DNS block. A saved file that does is refused.
- `application` is accepted by the grammar but **refused by this build's service**: connections are not yet
  attributed to programs in `dnetd`, so such a rule would do nothing, and calling it "best effort" would not
  be true (Principle VI). The refusal says to use a rule for the site or the address.
- At most 128 of a person's rules. Idle only, saved before applied, used from the next connection. A built-in
  rule cannot be removed; an unknown id is `InvalidRequest`.

### `EnableBrutal` and `DisableBrutal` → `{ applied }` (T105, IPC-24)

```jsonc
{ "request": "EnableBrutal", "profile": "hy2-default", "up_mbps": 50, "down_mbps": 200,
  "warning_revision": 1 }                                                    // -> { "applied": true }
{ "request": "DisableBrutal", "profile": "hy2-default" }                    // -> { "applied": true }
```

- Brutal ignores loss and so takes capacity from everyone else on the access point (FR-006). It is
  off unless a person turns it on having been shown the warning, `dnet_core::profile::brutal_warning()`,
  which every client shows in those words (the window's copy is pinned to it by a test).
- `warning_revision` is the revision of the warning that was shown. Only `BRUTAL_WARNING_REVISION` is
  accepted; any other is `InvalidRequest` saying to show the current warning. The service records the
  acknowledgement under that revision **at its own time**; a client cannot supply one.
- Both directions are required, each a whole number of Mbit/s from 1 to 1,000,000. Zero would
  half-enable Brutal (CC-04). Strict like every configuration request: an unknown, missing, `null` or
  mistyped field is `InvalidRequest`, and no error repeats a value.
- Only a Hysteria 2 profile has the setting; any other, or an unknown id, is `InvalidRequest`. Idle
  only, saved before it is applied, used from the next connection; a failure to save changes nothing.
- `ListProfiles` reports `"brutal": true|false` for each profile; a connected snapshot carries the
  `BrutalEnabled` warning while it is on.
- Additive: `EnableBrutal` previously took no fields and was always refused as not available, so no
  client depended on it. The protocol version is unchanged.

### `ImportFeed { keys?, feed? } → { imported, changes }` (T066a, IPC-23)

Hands the service signed profile-feed documents it did not fetch (ADR-0002 §7, offline import).

```jsonc
{ "request": "ImportFeed", "keys": "<DSSE envelope, text>", "feed": "<DSSE envelope, text>" }
// -> { "imported": true, "changes": ["Updated"] }     // [] when the service already had these
```

- **At least one of `keys` and `feed`;** each at most 262,144 bytes (the cap every source is held to);
  anything else, or an unknown field, is `InvalidRequest` (never repeated back). The request is
  `Mutating` (interactive console user), but it grants no privilege: an import can install only what the
  signing keys already authorised.
- **Keys are taken first,** so a feed signed under new keys can travel with them. If the keys are taken
  and the feed is refused, the error says so ("the keys document was taken, but the feed was refused: …");
  the keys stay.
- **Every check a fetched document gets,** plus feed step 8: a trial configuration for every bundled
  profile with the proposed values, through the generators a real connection uses. One profile that
  would not generate refuses the whole feed. A refusal is `InvalidRequest` naming the profile and the
  rule; a failure to save is `InternalError` and nothing has changed.
- **Applied from the next connection.** The client section goes into the definitions the next
  configuration is generated from; a tunnel already up is never regenerated. The endpoint section is
  **never applied**: it is staged for the person to approve for their own server.
- A build with no trust anchor (the key ceremony, T066d, has not happened) answers `InternalError`
  "not available in this build yet".
- `changes` names, in order: `Updated`, `Evicted` (a new keys document dropped the key the applied feed
  depended on, rule R), `OutOfDate`, `Discarded` (a stored document no longer verified at start-up).

### `FetchFeed → { started, route }` (T066b, IPC-23)

Check for updated definitions now, because the person asked. Takes no field: what to fetch and from where
are compiled in, and a request that names a place is refused.

```jsonc
{ "request": "FetchFeed" }  // -> { "started": true, "route": "tunnel" | "physical" }
```

- **Which network (D2).** Through the tunnel while one carries traffic; **directly over the physical
  network when disconnected**, which is the one flow that bypasses the fail-closed posture and exists only
  because this request was made. The reply says which, so the interface can say it too.
- **The result arrives as an event** (`DefinitionsChanged`: `Updated`, or `CheckFailed` with a coarse
  `reason` of `Unreachable` or `Refused`). A check that is already under way is `ServiceBusy` (retryable).
- **A scheduled check never goes out on its own over the physical network:** the service checks at start-up
  plus every six hours with jitter, but only while a tunnel carries traffic. A scheduled check that finds
  nothing is logged, not announced.
- **What is fetched is not trusted.** HTTPS to the two compiled-in hosts only, each URL (and each of at most
  two redirects) checked before it is requested, no proxy, no cookie, a fixed `User-Agent`, 30 seconds, and
  no more than 256 KiB; then the same verification and trial generation as an import.
- A build with no trust anchor answers `InternalError` "not available in this build yet".

### Sharing a server: a friend's device joins (T188, IPC-29; ADR-0008 "Share a server")

Four requests, in the order a friend and an owner use them. The private key of a device is made on that device
and never leaves it: the invite carries the server's access details and the public half of the friend's key.

```jsonc
// On the friend's computer:
{ "request": "RequestJoin", "name": "Ravi laptop" }
   // -> { "name": "...", "text": "DNET-DEVICE-REQUEST {...}", "valid_for_s": 21600 }      (public material only)
// On the owner's computer, with the text the friend sent:
{ "request": "PrepareDevice", "endpoint": "<uuid>", "text": "<the friend's text>" }
   // -> { "name": "...", "script": "<text for the server>", "valid_for_s": 21600 }
{ "request": "FinishDevice", "endpoint": "<uuid>", "text": "<the friend's text>", "report": "<what the script printed>" }
   // -> { "name": "...", "address": "10.9.0.3", "invite": "DNET-INVITE ..." }
// Back on the friend's computer:
{ "request": "AcceptInvite", "invite": "<the invite>", "label": "optional name for the server" }
   // -> { "endpoint": "<uuid>" }
```

- All four are Mutating, strict (an unknown field is refused) and bounded. `name` is 1 to 32 letters, digits, spaces,
  dots, dashes or underscores. `text` and `invite` are pasted text of up to 16 KiB, with no control character except
  line breaks and tabs; `report` follows the rule of `FinishServer`'s. `label` follows the rules of `AddEndpoint`. A
  `endpoint` that is not a real id is refused.
- **Nothing a person pasted is repeated in an error**, and every reply is read by the window as untrusted input: a
  reply that is not what was promised (a missing or empty field, a text of the wrong kind, one past its limit) is
  refused, not shown.
- **A waiting request is bound to what it was made for.** `RequestJoin` keeps the private key in memory only, for 6
  hours, and `AcceptInvite` is refused unless the invite names *this* device's public key. `PrepareDevice` refuses a
  server that has no private session of its own, and keeps at most 8 prepared requests. `FinishDevice` makes an invite
  only for a request the service prepared, for the server it was prepared for, and only if the server key and port in
  the result are the ones the service already holds. A paste that fails keeps waiting, so it can be pasted again; a
  success consumes it.
- **Held for approval** (see the next section): `FinishDevice` and `AcceptInvite`. What waits is shown to the person
  who approves it ("Making an invite for the device ... on the server ..."; "Adding the server ... at ... from a
  friend's invite"). An approved invite waits 10 minutes to be asked for, once, and is then dropped.
- `AcceptInvite` is idle-only, like `AddEndpoint`. A build without the configurator answers `InternalError` ("not
  available in this build").

### Changes held for approval (T160, IPC-27; ADR-0008 F13)

A request that changes where traffic goes is **held**, not applied, until an elevated client approves it:
`AddEndpoint`, `FinishServer`, `FinishDevice`, `AcceptInvite`, `SetEndpointEnabled` with `enabled: true`,
`AddRule` with `action: "bypass"` and `ImportFeed`. Everything that can only tighten the connection (removing or turning off a server, a rule that
tunnels, captures or rejects, the encrypted-DNS choice, Brutal) is applied as before. The refusal is the error
`ApprovalRequired`; **nothing was applied**:

```jsonc
{ "error": "ApprovalRequired", "retryable": false,
  "detail": "Adding the server \"home\" at 203.0.113.9 waits for approval (change a1b2c3d4). Approve it with `dnetctl approve a1b2c3d4` and answer the Windows prompt; it is dropped after ten minutes" }
```

```jsonc
{ "request": "ListPending" }                       // -> { "pending": [ { "id": "a1b2c3d4", "what": "Adding the server ...",
                                                   //                     "proposed_unix_ms": 0, "expires_unix_ms": 600000 } ] }
{ "request": "ApproveChange", "id": "a1b2c3d4" }   // -> the reply the held request would have had (Approval class)
{ "request": "RejectChange",  "id": "a1b2c3d4" }   // -> { "applied": true }                         (Mutating class)
```

- The `id` is 1 to 32 lower-case letters and digits. It names a change; it is **not** a secret, because approval
  is decided by the caller's token and not by knowing the id. Both requests carry nothing else: the change applied
  is exactly the one held, never one the caller sends.
- A change waits **ten minutes**, at most **eight** wait at once (a ninth is `InvalidRequest`, so a flood cannot
  push out the one a person is looking at), and asking again for exactly the same change returns the same id
  without extending its time.
- A change that applying would refuse **now** is refused now, with the reason applying would give, and is not
  held: nobody is asked to approve what cannot be made (a name in use, a pasted result that does not match the
  setup waiting, a rule the store would not take, a connection that is up, a build that cannot make the change).
  The check changes and saves nothing. An `ImportFeed` is held unchecked: taking its documents is what checks them.
- A change that fails when approved (the store changed while it waited: a name taken since, a connection up
  since) stays held until it expires, so the person need not ask again.
- `what` is for the person, built by the service from cleaned text; the credentials a held request carries never
  appear in `ListPending`.
- `ApproveChange` is refused as `Unauthorized` unless the client's token is elevated **as the service reads it**
  (`TokenElevation`); a client's own claim counts for nothing. The reply names the cause, and the service is
  not asked.

### `Subscribe → stream<ConnectionEvent>`

Every event carries `because`. Event variants mirror `ConnectionEvent` in
[data-model.md](../data-model.md) §5.1.

```jsonc
{ "event": "ProfileSelected", "profile": "hy2-default",
  "because": "AmneziaWG probe timed out after 6s; Hysteria 2 carried 1.2 Mbit/s" }
```

**Contract requirement**: `because` is never empty and never restates the event name.

**Stream behaviour (T125).**
- The reply to `Subscribe` is `{"subscribed":true,"backlog":N}`, then the `N` events of the current
  session that are still held (at most 256, oldest dropped), then live events with no gap and no repeat.
- Each event carries `seq`, a number that never repeats within one run of the daemon. A gap in `seq`
  is how a client sees that events were missed.
- A client that reads too slowly receives `{"event":"EventsLost","missed":N,"because":"..."}` in place
  of what it missed, and the stream continues.
- The connection is **one-way** after `Subscribe`. Any further byte from the client is answered with
  `InvalidRequest` and the connection is closed. Open a second connection to send requests.
- At most 16 subscriptions exist at once; the 17th gets `ServiceBusy` (retryable). A subscriber that
  does not accept a write within 10 s is dropped. Closing the connection frees the slot (IPC-09).
- 64-bit interface ids (`PathChanged.from`/`to`, `Degraded.path`, `Recovered.path`) are decimal strings.

**Definitions (T066a, ADR-0002 §6).** One more event, additive, sent when it happens (not tied to a
connection, so a client that connects later learns the state from its status, not by replay):

```jsonc
{ "event": "DefinitionsChanged", "change": "Updated", "sequence": "17", "endpoint_updates": 2,
  "because": "connection method definitions updated (sequence 17); 2 of them also propose a change to your server, which waits for your approval" }
{ "event": "DefinitionsChanged", "change": "Evicted" | "OutOfDate" | "Discarded", "because": "..." }
{ "event": "DefinitionsChanged", "change": "CheckFailed", "reason": "Unreachable" | "Refused", "because": "..." }
```

`sequence` is a decimal string (64 bits). `OutOfDate` is sent once per expired feed, when a client next asks
for the state; the definitions stay in use, because reverting would only substitute older ones.

**Degradation (T084, FR-019).** Two events, additive (a client that does not know them shows them like
any other event: name, number, `because`):

```jsonc
{ "event": "Degraded", "path": "7", "quality": "Poor", "staying": "OnlyPath",
  "because": "the network carrying your connection is slow or dropping packets, and it is the only network available, so there is nothing to switch to" }
{ "event": "Recovered", "path": "7",
  "because": "the network carrying your connection is working normally again" }
```

- `quality` is `Poor` or `Unusable`, never `Good` (the encoder refuses it). `staying` is why the
  connection is not moving: `OnlyPath`, `NoBetterPath`, `Proving`, `Dwell` or `Budget`.
- `Degraded` is sent only after the carrying path has stayed poor for as long as the failover machine
  waits before leaving a path, so it means "it would have moved if it could"; it is sent again only
  when it says something new (another reason, or `Poor` to `Unusable`). `Recovered` is sent only after
  a `Degraded`, once the path has stayed good for 10 s. A path that is not being measured is neither.
- Neither event is a move or a failure, and neither says that the connection was moved.
- Only profiles the service steers are measured, so only for those can these be sent. A profile that
  is only observed has no quality to report (limit, not a promise of silence meaning "fine").

### `StartProvisioning { provider, region } → JobId`

Progress streams as `ProvisioningStage` transitions. See
[provisioning.md](./provisioning.md).

- `Err(CapacityUnavailable { region, alternatives: [{ region, added_rtt_ms }] })` is a **normal,
  retryable** outcome, not a failure (US2-2).

### `GetDiagnostics → DiagnosticBundle`

**Contract requirement**: the bundle MUST NOT contain credential material, and MUST NOT contain
browsing destinations unless the user has explicitly enabled destination logging for this session
(FR-035). A test asserts that a bundle produced after a session containing a known domain does not
contain that domain.

---

## Error model

```jsonc
{ "error": "Unauthorized" | "InvalidRequest" | "TierDowngradeRequiresConsent"
          | "CapacityUnavailable" | "NotConnected" | "ServiceBusy" | "InternalError"
          | "ApprovalRequired",
  "detail": "human-readable, actionable",
  "retryable": true }
```

`InternalError` must still carry an actionable `detail`. A bare internal error reaching the UI is a
defect.

---

## Contract tests (written first)

| ID | Assertion |
|---|---|
| IPC-01 | Unprivileged non-console client issuing `Connect` receives `Unauthorized`; routing state is unchanged. **Directly verifies SC-019.** |
| IPC-02 | Pipe is never created with a NULL DACL; SDDL matches the specification exactly. |
| IPC-03 | Every `FailureCause` variant round-trips and is distinguishable; `"Unknown"` fails to deserialize. |
| IPC-04 | `Connect` resolving to Tier 2 while Tier 1 is viable returns `TierDowngradeRequiresConsent`. |
| IPC-05 | `StateSnapshot` with an active profile always includes a non-null `tier`. |
| IPC-06 | Every emitted `ConnectionEvent` has a non-empty `because` that differs from the event name. |
| IPC-07 | `DiagnosticBundle` contains no credential material and no browsing destinations by default. |
| IPC-08 | Malformed frames, oversized lengths, and truncated payloads are rejected without panicking or leaking the connection. |
| IPC-09 | A client disconnecting mid-request leaves no orphaned server task. |
| IPC-10 | `Connect` selectors are validated server-side and every request round-trips. |
| IPC-11 | A `StateSnapshot` round-trips; an inconsistent one cannot be encoded or decoded. |
| IPC-12 | Every `ConnectionEvent` encodes with a `because` that explains it; a producer that supplies none is an error, not a blank. |
| IPC-13 | The event bus replays the session, bounds its memory, numbers events and caps subscribers. |
| IPC-14 | A subscription is one-way, bounded and ends when the client goes; verified over a real pipe in `pipe_stream.rs`. |
| IPC-16 | `GetPaths` and `GetStats` replies round-trip; an unmeasured network claims nothing and a reply that says otherwise is refused; names are cleaned on both ends; every bound is enforced; contradictory stats are refused; the decoders never panic on arbitrary input (property tests, with a check that the generator reaches acceptance). |
| IPC-12b | `Degraded` and `Recovered` encode with a `because` that differs by reason and by band, name the path as a decimal string, never claim a move, and a `Degraded` of a good network is an error. |
| IPC-17 | Each configuration request round-trips and carries exactly the fields it names. |
| IPC-18 | An unknown, missing or mistyped field is `InvalidRequest`, never ignored or defaulted. |
| IPC-19 | An endpoint's label, address and credentials are checked by the rules the saved configuration applies; there is no port of its own. |
| IPC-20 | No error repeats a value from the request (including an unknown field's name), and nothing that prints a request shows a secret. |
| IPC-21 | The decoder never panics on damaged or hostile text. |
| IPC-22 | (daemon) A change is saved, applied and followed by a rebuilt orchestrator; a failure at any step leaves the store, the file and the sealed credentials as they were; nothing is changed while a connection is up or being made; an endpoint holding cloud resources is not removed. |
| IPC-25 | `AddRule` names what it matches (`domain`, `domain_suffix`, `ip_cidr`, `application`), the value and `tunnel` or `bypass`, and `RemoveRule` a rule id; both are Mutating and strict; what only the built-in set may have, and any pattern the rule model refuses, is refused; nothing is repeated; (daemon) the service gives the precedence, never below 200, refuses program rules in this build, holds at most 128, saves them, and never removes a built-in. |
| IPC-26 | `PrepareServer` names the kind of processor (`amd64`, `arm64`) and `FinishServer` the name, the address and the pasted result; both are Mutating, strict and bounded; nothing is repeated; the reply to `PrepareServer` is refused by a client unless it is exactly the promised shape; (daemon) the keys are in memory only, the same script returns until used or expired, a result from another script is refused, a failed save keeps the keys, and the call is idle-only. |
| IPC-24 | `EnableBrutal` names a profile, both directions and the warning revision shown, and `DisableBrutal` a profile; both are Mutating, strict, bounded (1 to 1,000,000 Mbit/s), accept only the warning in force, round-trip, and never repeat what was sent; (daemon) only a Hysteria 2 profile, idle only, saved with the service's time, nothing changed on failure. |
| IPC-23 | `ImportFeed` carries the keys document, the feed, or both, each within the size cap, and nothing else; an unknown field is refused without being repeated. |
| IPC-15 | `GetVersion` is answered by the dispatch itself for any authenticated caller, never reaches the service, and tells an unauthenticated caller nothing; the reply has exactly the contracted keys; a client refuses a reply that is malformed, out of range, or from a service that predates the request. |
| IPC-27 | The three new requests have the classes the design gives them; the console user **without** elevation cannot approve and the service is never asked; an elevated client in the console session can, whatever its account; an elevated client in another session cannot; withdrawing and listing need no elevation; ids that are not short plain names, and any extra field, are refused; the held reply names what waits, the change id and the command that approves it. (daemon) a held change is not applied or saved, approving applies exactly it once, a withdrawn one never applies, the same change twice is one change, tightening changes are not held, at most eight wait, the list shows no credential, and a change applying would refuse now (a name in use, a result that does not match, a program rule, a build without the configurator or the setup) is refused with that reason and not held. |
| IPC-28 | `GetComponents` is Read-only and round-trips (every request does); the reply round-trips and an age never goes negative; hostile characters are removed on both ends and a reason is never cut; an unknown kind or state, an empty or over-long id, an over-long reason, a negative age, a loss above 100%, a restart count out of range, a duplicate part and more than 128 parts are each refused; the largest possible reply is far below a frame. (daemon) the reply is one a client can read; nothing connected reads as Off; asking again changes nothing; a state that holds keeps its age and a state that changes restarts it; no endpoint label and no network name reaches a reading; no reason the service can write is longer than a client accepts. (`dnetctl`) the parts are shown with state, age and reason, `--json` is the service's own answer, an old service is told apart from an empty answer, and an unreadable answer is not shown. |
| IPC-29 | The four sharing requests (`RequestJoin`, `PrepareDevice`, `FinishDevice`, `AcceptInvite`) are Mutating, round-trip, take exactly their fields and no other, and refuse a name that is not plain, a server that is not a real id, and pasted text that is empty, too long or has control characters, never repeating what was sent; their replies round-trip and a reply that is not what was promised is refused. (daemon) a request is bound to the key made for it; an invite for another device is refused; a result for a request that was not prepared, another server, or another server key or port is refused; a failed paste keeps waiting and a success consumes it; at most 8 are prepared; `FinishDevice` and `AcceptInvite` are held for approval and show what they do. (The tests of the wire form are named `ipc_27_*` in `crates/dnet-ipc/tests/devices.rs`, from before IPC-27 was taken by approvals.) |
| IPC-30 | `GetGuard` is Read-only; `SetKillSwitch` and `ReleaseGuard` are Mutating; all three round-trip, take exactly their fields (`enabled` is a boolean and nothing else), and an unknown field or a missing or non-boolean `enabled` is refused with the field named. The service: with nothing attached all three answer "not available"; off and out until turned on; on waits for the next connection and says so; off takes a guard that is in out and touches the firewall for nothing else; a guard that will not come out is an error naming `dnetctl guard-release` and the choice still stands; `ReleaseGuard` works while recovery has failed or the configuration is refused and leaves the choice as it was; an unsaved choice is said to be unsaved. The orchestrator releases after the stop on the person's disconnect and never on a failure or on shutdown. `dnet-view` reads each reply strictly (an answer to the other question is not a yes; the service's own words are shown whole), against the service's real replies |
