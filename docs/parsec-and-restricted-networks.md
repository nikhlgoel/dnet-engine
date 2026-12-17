# Parsec (and other remote tools) on a restrictive network: why it fails, what was fixed, what is still the cloud's to allow (T231)

Written 2026-12-17 from what was measured on the owner's two servers, the owner's computer and the lab. **Nothing here was tried on
a college network** (the project's rule is never to test a live institutional network); each college-specific item says what it
rests on.

## 1. How Parsec connects, and what each step needs from the network

1. **Names** (`kessel-ws.parsec.app` and others) must resolve to their *real* addresses, quickly.
2. **TCP 443** to Parsec's websocket server: the two computers swap their addresses through it.
3. **UDP 3478** to Parsec's STUN server: each computer learns its own public address and port.
4. **UDP, both ways, at the same moment** between the two public addresses (hole punching). **Parsec has no relay**: if the two
   cannot reach each other directly, it stops with `-6023`.

A restrictive network (a college, an office) typically: lets out only TCP 80 and 443 (often through an inspecting proxy), blocks or
slows all other UDP, answers names itself, and filters TLS by site name. Each of those breaks one step above for a computer that is
*not* using DNet Engine. With DNet Engine the computer's traffic leaves through one connection to our server, and the steps become the
server's: that is what the rest of this page is about.

## 2. Does one of you need DNet Engine, or both? (your example: you on a 5G hotspot, a friend on the college network)

**Only the one on the restrictive network needs it**, and it works if the other side can be reached by the *address it showed Parsec*.
What decides it is the kind of NAT each side is behind, not who runs DNet Engine:

| The computer that is NOT on DNet Engine (you, on the hotspot) | Result with the college friend on DNet Engine |
|---|---|
| a NAT that keeps one public port per local port and accepts replies (most home routers, many mobile carriers) | works |
| a strict mobile carrier (carrier-grade NAT that picks a new public port per destination: common on mobile data) | works **only if the friend's exit accepts a stranger's packet** (§4). Otherwise `-6023` |

So the hotspot case is the risky one, and §4 is what makes it work. **If both of you are on DNet Engine** the two exits are public
addresses of our servers and the strict-carrier problem disappears: this is the most reliable combination. Two friends on the same
server also work (the packets turn round in the cloud, measured earlier).

## 3. Why Parsec could fail with DNet Engine connected on a restrictive network, in the order it is met

| # | Reason | Status |
|---|---|---|
| 1 | **The carriers could not be reached from the college at all.** The servers answered only on TCP 8443, UDP 44443 and UDP 51820; a network that lets out only 80 and 443 blocks all three, and DNet Engine never connects. **This is the biggest one.** | Server defaults are now **443** for both carriers (§5). The live servers listen on 443 too. **The cloud's firewall now allows it (§6, added 2026-12-17): measured from outside, TCP 443 is open on both servers and both methods connect on 443 from the owner's computer.** |
| 2 | UDP blocked: the QUIC method (Hysteria 2) fails and the TCP method (REALITY) must carry everything, UDP included | Works. Measured through the TCP method, 2026-12-17: names, TCP 443, STUN over UDP, one public port for every server all pass (`Check-RemoteTools.ps1`). Slower (about 140 ms more per new connection, `docs/performance-research.md`). |
| 3 | A **sign-in page** the network wants first: the connection reads as failed | Fixed (T229): "Open login page" opens Windows' own address, the state clears within 5 s of the network opening, a harmless redirect is no portal. |
| 4 | **Names**: the network's resolver, or a stalled lookup, froze Parsec for 11 s | Fixed (T218): answered at once; real addresses for Parsec's helper names. |
| 5 | **The site the TCP method imitates is `www.example.com`** on both servers. A college that filters by site name may block an unknown or "uncategorised" name where it would allow a well-known one. | **Done for the fast server's 443 listener**: it now imitates `www.microsoft.com` (TLS 1.3 and h2 checked from the server) and the owner's endpoint 'Fast server on 443' uses that name. The 8443 listener keeps the old name because issued credentials name it; the micro server still has the placeholder. Not tried on a filtering network. |
| 6 | **The network opens and inspects TLS** (a proxy with its own certificate): the TCP method's handshake meets the proxy, not our server | Cannot be fixed from here. The method is built to be mistaken for the real site; a network that terminates TLS for everything defeats any such method. |
| 7 | **The friend is reached by no one**: hole punching needs the exit to accept a stranger's packet when the other side is a strict carrier | Done and measured through both methods (§4, §6): `Check-OpenExit.py` says OPEN. |
| 8 | Windows: IPv6 switched off (Parsec insists, `-6112`) | `Check-RemoteTools.ps1` says so. |
| 9 | DNS over HTTPS inside a browser or Parsec bypassing the tunnel's names | Blocked by default (the "encrypted name lookups" setting). |

## 4. The open exit (what makes the strict-carrier hotspot case work)

Measured on the live server: through either carrier the Parsec pre-flight passes and the exit keeps one public port per local port
(`nat_check.py`). What was missing is the other half of a "full cone" NAT: **accepting a packet from an address the connection never
spoke to**. Two layers decide it:

* **The server's own firewall and the core.** Done and measured 2026-12-17: with the exit's UDP range open on the machine
  (`INPUT ! -i awg0 -p udp --dport 32768:60999 -j ACCEPT`, never from the tunnel's own side), a packet sent to the port a connection
  uses reached that connection (test: `testing/real-network/Check-OpenExit.py` and a packet sent from the server's other port). The
  core's socket for a connection is not tied to one peer, so it relays what arrives.
* **The cloud's firewall** (Oracle's security list). It is stateful and remembers only the address a connection spoke to. Measured after the rule in §6 was added: **a packet from another address reaches the connection** (`Check-OpenExit.py` says OPEN, through both methods).

Cost of opening it, plainly: anyone can send a packet to a port that someone's live connection uses, as with any home router that is
not strict; only an open connection answers. The same range is used by the server's own outgoing UDP (its name lookups, its clock),
so a stranger can also send a datagram to such a socket without the firewall's connection tracking dropping it first; that weakens
the server's defence against a forged name answer, and matters little because the server resolves almost nothing. `open_exit` in the
server plan turns it all off. A cleaner design (the core's sockets in a port range of their own) is T232's neighbour, not done.

## 5. What was changed in the code and on the servers

* `dnet-provision`: a server is now made with the carriers on **443** (TCP for the REALITY method, UDP for Hysteria 2), the exit's
  UDP range open (`Ports::open_exit`, on by default) and the cloud rules to match (`Ports::rules`, including a range rule:
  `PortRule::last_port`). The carrier's account gets the one capability that binds port 443 (`CAP_NET_BIND_SERVICE`) and nothing else;
  without it the core did not start (measured). The script's firewall line is `! -i awg0` only: the real iptables refuses two `-i`
  flags (the first version took the server down for a minute on the live machine, 2026-12-17; fixed and rechecked; the container
  check `testing/server-firewall` was not run: Docker was off).
* **Both live servers** (backups `*.bak-T231`): extra listeners on TCP 443 and UDP 443 beside the old ports (same keys, same rules:
  the new inbounds are in every route rule that names the old ones), the instance firewall accepts them and the exit's range, the
  unit has the capability. The old ports still work (checked from the owner's computer, both methods).
* `testing/real-network/Check-OpenExit.py`: says OPEN or CLOSED for §4. `Check-RemoteTools.ps1` for the rest.

## 6. What only the cloud's owner can do (the Oracle console; the CLI is not installed here and its session had expired)

On **both** servers' subnet security list (or network security group), add **ingress** rules, source `0.0.0.0/0`, stateful:

1. **TCP, destination port 443** (the REALITY method on the port a college allows).
2. **UDP, destination port 443** (the Hysteria 2 method).
3. **UDP, destination ports 32768-60999** (the open exit, §4).

No egress rule is needed (the default one allows everything out). Leave "stateless" off. Source CIDR must be filled in.

**Done on 2026-12-17 for the account's `dnet-vcn`**, and measured from outside afterwards: TCP 443 open on both servers; `Check-OpenExit.py`
says OPEN through both methods. A new endpoint carries ports 443 (`Add-MyServer.ps1` with a credentials file whose Hysteria 2 and
REALITY `server_port` are 443). **An endpoint issued before this still points at 8443 and 44443 and, on a college that lets out only 80
and 443, cannot connect: each person who has one needs the new credentials.** The second server has the same rules and listeners but
no new credentials were made for it.

## 7. What to do for a friend on the college network, once §6 is done

1. The friend installs DNet Engine and your invite for the 443 endpoint; turns it on. (If the college makes a sign-in page appear, signs
   in on it first: the button opens the right page, and DNet Engine connects by itself a few seconds after the network opens.)
2. Both run `Check-RemoteTools.ps1` (only the friend needs DNet connected). Everything must say OK.
3. Start Parsec. If it says `-6023`, run `Test-PeerLink.ps1` on both at the same time; it says whether a direct path exists and, if
   not, which side's network is the strict one. With both on DNet Engine this is the fix.

## 8. Friends who already joined

A friend code (invite) copies the carrier settings of the endpoint it is made from: the ports and the imitated site included. So a code made from an endpoint that carries 443 and the new site name gives the friend the same. A friend who joined earlier keeps working on an ordinary network (the old 8443 and 44443 listeners and the old site name are still served: re-tested 2026-12-17 after the change). A friend who has to get through a college needs one new code from the 443 endpoint, once; they do not edit anything by hand.
