# What decides how fast and how smooth the connection is: measurements and what to do (T227)

Measured 2026-12-13 on the owner's computer (Wi-Fi, a home line in north India), against a test server in a cloud
region in the same country, with the scripts in `testing/real-network/` (`Compare-Speed.ps1`, `Measure-Responsiveness.ps1`). Small
transfers on purpose (the owner's line is throttled after heavy tests). One afternoon, one line, one server: **read these as
"what was seen once", not as laws.** Anything not measured says so.

## 1. How an internet connection spends its time (the model used here)

A page, a call or a game feels fast or slow because of four things, and they are separate:

| What | Felt as | In this product |
|---|---|---|
| **Round-trip time (RTT)**: the distance there and back, plus every queue on the way | every click, every new connection, game ping | the tunnel adds one extra stretch (home → Mumbai server → destination) |
| **Per-connection setup**: handshakes before the first byte | the first byte of every new page element | depends on the carrier: see §3 |
| **Throughput**: how much per second once flowing | downloads, 4K video | limited by the line, then by the carrier (§4) |
| **Queueing under load ("bufferbloat")**: delay added when the line is busy | lag while someone downloads | §5 |

Loss and jitter are what make the four worse: a lost packet is a wait of one RTT or more, and a congestion controller that reads
loss as "slow down" gives up speed for it.

## 2. Measured

| | Direct | Hysteria 2 (UDP) | REALITY (TCP) |
|---|---|---|---|
| Median time to first byte of a tiny request to 1.1.1.1, line quiet | 82 ms (jitter 21) | **88 ms (jitter 10-12)** | **230 ms** (jitter 20) |
| The same while 4 downloads run | 65 ms (noise) | 138 ms (+50; p95 177-260) | 225 ms (p95 510) |
| First request on a connection / second on the **same** connection | n/a | 85-115 ms / 60-80 ms | **200-230 ms / 60-75 ms** |
| Throughput, 1 / 8 connections, Mbit/s (three runs differ a lot) | 12 / 54 | 90 / 74, 99 / 77 | 45 / 150, 111 / 68 |
| First lookup of a name, median | 33 ms | **8 ms** | not measured |

Reading it, one line each:

- **Hysteria 2 costs about 6 ms of delay at rest** and its jitter was lower than the bare line's. The tunnel is not what makes this line jittery.
- **REALITY costs about 140 ms on every new connection** (200-230 ms for the first request, 60-75 ms for the next on the same
  connection): that is the TCP handshake, then the TLS handshake of REALITY, then the request, about two extra round trips, paid
  again by every connection a page opens. This is the single largest cost found.
- **Throughput was the same within the noise** for both methods and about the line's own (the 8-connection figures moved by a factor of two between runs).
  The differences between methods that earlier runs showed are not stable enough to act on.
- **Names are answered faster through the tunnel** (8 ms against 33): the program answers at once with a stand-in address and the
  server does the real lookup, close to where the answer is wanted.
- **The direct path MTU of this Wi-Fi is below 1500** (a 1352-byte packet that must not be split did not get through; 1252 did).
  Through the tunnel the question does not arise for streams (they are carried whole). Not measured: what a browser's QUIC (UDP)
  traffic does through Hysteria 2's datagrams.
- **No IPv6** on this line at all, so an IPv6 leak could not be tested here.

## 3. What was tried

- **Server kernel settings** (`/etc/sysctl.d/99-dnet-tuning.conf` on the fast server): socket buffers 4 to 16 MiB (QUIC wants large
  ones), `fq` as the queue discipline (BBR paces better with it), `tcp_notsent_lowat`, no slow-start after idle, MTU probing, a
  longer receive backlog. **Result: no measurable change** (+49 ms under load against +51 before; throughput within the noise).
  They were left in (harmless, reversible, the file says how to undo) but they are **not** added to the server setup script:
  a change that did nothing does not belong there. BBR was already on.

## 4. What to do, in order of what was measured

1. **Cut the per-connection cost of the TCP method (~140 ms).** Two ways, with a real trade:
   - *Multiplexing* (many connections as streams of one REALITY connection): a new connection costs about one round trip. But the
     `xtls-rprx-vision` flow the servers use today **cannot be used together with it**, and Vision is what keeps a tunnel from
     showing TLS-inside-TLS, which is what a blocking network looks for. So this trades some resistance to detection for speed.
   - *Keep Vision, pre-open spare connections* so a new connection finds one waiting. Hides the handshakes, costs idle
     connections and needs the core to support it (or a small pool of our own in front of it). Not checked.
   - *TCP Fast Open* (the first data rides in the opening packet, saving one of the three round trips): **tried 2026-12-14 on
     both ends (a `tcp_fast_open` field on the client's VLESS outbound and on the server's REALITY listener, kernel `tcp_fastopen=3`)
     and the connection then failed in the lab ("could not connect")**. It may be the lab's virtual network that drops a SYN that
     carries data, which is also what some real middleboxes do, so it could not be shown to work and was **taken out again on
     both ends** (server config restored from its backup). Not worth shipping unproven: on a network that drops such a SYN it
     would turn a slow connection into none.
   This is the TCP method, which is the one used when UDP is blocked (a phone tether, a restricted Wi-Fi): the next phase of work.
   Needs its own ADR and a measurement with detection in mind, not speed alone.
2. **Find where the +50 ms under load is.** Hysteria 2's own send queue, the home line's buffer, or the program's relay are all
   possible; the direct figure was too noisy to say the line is innocent. A way to tell: the same test with the line capped to
   a rate below its limit. A fixed sending rate (Brutal) is **not** the fix: it sends at its set rate whatever the loss, which is
   why it is behind a warning.
3. **A server closer or a second one**: the RTT floor from this line to Mumbai is about what the tunnel adds. Not checked:
   other regions (the cloud CLI session had expired).
4. **Check browser QUIC through the datagram path** (fragmentation of large UDP packets), and a throughput run on a faster line:
   this line may be the limit for everything above ~100 Mbit/s.

## 5. Not worth doing (looked at, reasons)

- More kernel tuning on the server without a measured problem (see §3).
- Changing the congestion controller: BBR is on both ends already.
- Faster name lookups: already faster than direct.
