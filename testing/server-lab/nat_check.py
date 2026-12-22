"""Does the path keep one public UDP port for one local UDP port, whoever it talks to? (T218)

Peer-to-peer programs (Parsec, WebRTC, games, voice) learn their public address from a STUN server and hand it to the other
side, which then sends to it. That works only if the address the STUN server saw is the same one the other side will reach,
that is, if the NAT (here: the tunnel's exit) keeps ONE public port for one local port whichever destination it talks to
("endpoint-independent mapping", a full-cone-like NAT). If the port changes with the destination ("symmetric"), the address
handed over is useless to the peer and the program says it cannot make a peer-to-peer connection.

This sends the same STUN request from ONE local port to several STUN servers through a plain proxy core that uses the device's
own login, and prints the public address each one saw. Same port everywhere: good. Different ports: symmetric: peer-to-peer
will fail through this path.

    python nat_check.py <credentials.json> <server-ip> [reality|hysteria2|both] [--xudp] [--names]

Needs the vendored core and python 3. Spends a few hundred bytes. Secrets are read from the credentials file and printed nowhere.
"""
import base64
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import time

CORE = pathlib.Path(__file__).resolve().parents[2] / "vendor" / "primary-core" / "primary-core.exe"
STUN = [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478), ("stun.nextcloud.com", 3478), ("stun.sipgate.net", 3478),
        ("stun.voip.blackberry.com", 3478), ("stun.stunprotocol.org", 3478)]
TRIES = 3  # a lost datagram is not an answer; ask each server up to this many times


def outbound(kind, creds, host, xudp):
    own = creds["session"]
    if kind == "reality":
        r = creds["reality"]
        o = {
            "type": "vless", "tag": "out", "server": host, "server_port": r["server_port"], "uuid": own["carrier_id"],
            "flow": r["flow"],
            "tls": {"enabled": True, "server_name": r["target_domain"], "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {"enabled": True, "public_key": r["public_key"], "short_id": r["short_id"]}},
        }
        if xudp:
            o["packet_encoding"] = "xudp"
        return o
    h = creds["hysteria2"]
    return {
        "type": "hysteria2", "tag": "out", "server": host, "server_port": h["server_port"], "password": own["hy2_login"],
        "obfs": {"type": "salamander", "password": h["obfs_password"]},
        "tls": {"enabled": True, "server_name": h["trust"]["server_name"],
                "certificate_public_key_sha256": [base64.b64encode(bytes.fromhex(h["trust"]["spki_sha256"])).decode()]},
    }


def stun_request():
    tid = os.urandom(12)
    return struct.pack("!HHI", 0x0001, 0, 0x2112A442) + tid, tid


def parse_mapped(data, tid):
    if len(data) < 20 or data[8:20] != tid:
        return None
    pos = 20
    while pos + 4 <= len(data):
        t, ln = struct.unpack("!HH", data[pos:pos + 4])
        v = data[pos + 4:pos + 4 + ln]
        if t == 0x0020 and len(v) >= 8:  # XOR-MAPPED-ADDRESS
            port = struct.unpack("!H", v[2:4])[0] ^ 0x2112
            ip = bytes(a ^ b for a, b in zip(v[4:8], struct.pack("!I", 0x2112A442)))
            return ".".join(map(str, ip)), port
        if t == 0x0001 and len(v) >= 8:  # MAPPED-ADDRESS
            return ".".join(map(str, v[4:8])), struct.unpack("!H", v[2:4])[0]
        pos += 4 + ln + (-ln % 4)
    return None


def socks_udp(port):
    ctl = socket.create_connection(("127.0.0.1", port), timeout=5)
    ctl.sendall(b"\x05\x01\x00")
    ctl.recv(2)
    ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    rep = ctl.recv(10)
    relay = (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])
    return ctl, relay


def ask(sock, relay, name, port):
    req, tid = stun_request()
    if "--names" in sys.argv:
        # a NAME as the destination: the core then maps per name and splits the sessions (measured), which is not what a
        # peer-to-peer program does
        host = name.encode()
        head = b"\x00\x00\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", port)
    else:
        # an ADDRESS, as every real program sends it after it has resolved the name itself
        try:
            head = b"\x00\x00\x00\x01" + socket.inet_aton(socket.gethostbyname(name)) + struct.pack("!H", port)
        except OSError:
            return None
    sock.sendto(head + req, relay)
    try:
        data, _ = sock.recvfrom(2048)
    except (socket.timeout, ConnectionResetError):  # Windows reports an unanswered datagram as a reset
        return None
    # strip the SOCKS UDP header: RSV(2) FRAG(1) ATYP(1) ADDR PORT
    atyp = data[3]
    skip = 4 + (4 if atyp == 1 else 16 if atyp == 4 else 1 + data[4]) + 2
    return parse_mapped(data[skip:], tid)


def run(kind, creds, host, xudp, port):
    with tempfile.TemporaryDirectory() as tmp:
        cfg = pathlib.Path(tmp) / "c.json"
        cfg.write_text(json.dumps({
            "log": {"level": "warn"},
            "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
            "outbounds": [outbound(kind, creds, host, xudp)],
            "route": {"final": "out"},
        }))
        proc = subprocess.Popen([str(CORE), "run", "-c", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(2)
            ctl, relay = socks_udp(port)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(5)
            seen = []
            for name, p in STUN:
                got = None
                for _ in range(TRIES):
                    got = ask(sock, relay, name, p)
                    if got:
                        break
                seen.append((name, got))
            ctl.close()
            return seen
        finally:
            proc.kill()
            proc.wait()  # the config (with the login in it) is in the temporary folder: end the core before the folder goes


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    xudp = "--xudp" in sys.argv
    creds = json.load(open(args[0]))
    host = args[1]
    which = args[2] if len(args) > 2 else "both"
    for kind in ("reality", "hysteria2"):
        if which not in (kind, "both"):
            continue
        label = kind + (" with xudp" if xudp and kind == "reality" else "")
        seen = run(kind, creds, host, xudp, 18401)
        ports = {g[1] for _, g in seen if g}
        ips = {g[0] for _, g in seen if g}
        for name, g in seen:
            print(f"  {label:22} {name:22} saw {g[0] + ':' + str(g[1]) if g else 'NO ANSWER'}")
        answered = sum(1 for _, g in seen if g)
        if not ports:
            verdict = "NO UDP ANSWER (UDP does not work through this path)"
        elif answered < 2:
            verdict = "INCONCLUSIVE: only one destination answered, so a second port could not be compared"
        elif len(ports) == 1:
            verdict = "ONE public port for all destinations: peer-to-peer works through this path"
        else:
            verdict = f"{len(ports)} different public ports: SYMMETRIC, peer-to-peer will fail through this path"
        print(f"  => {label}: {verdict} (public address {', '.join(sorted(ips)) or '-'})")


if __name__ == "__main__":
    main()
