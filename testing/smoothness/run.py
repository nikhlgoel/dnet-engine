"""The smoothness lab: what a call, a shared screen and a download feel through each connection method, under loss.

    python run.py --bin <folder with the Linux core(s)> [--core core-stock] [--server-core core-stock]
                  [--conditions good,wifi,bad] [--methods direct,hy2,hy2-session,reality,reality-session]
                  [--client-mtu N] [--server-mtu N] [--seconds 8] [--label text]

Three containers: a client, a server configured the way the product's setup script configures one, and a far end. The
delay and loss are added between the client and the server only, in both directions. Nothing leaves the lab networks.
Needs Docker. Results are printed as a table and saved under .state/.
"""

import argparse
import json
import pathlib
import secrets
import socket
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
STATE = HERE / ".state"
IMAGE = "dnet-smoothness"
WAN, LAN = "dnet-sm-wan", "dnet-sm-lan"
WAN_NET, LAN_NET = "172.31.77", "172.31.78"
CLIENT, SERVER, TARGET = "dnet-sm-client", "dnet-sm-server", "dnet-sm-target"
SERVER_WAN_IP = f"{WAN_NET}.10"
TARGET_IP = f"{LAN_NET}.20"
SESSION_PORT = 25182
# Each direction. netem: delay and jitter, loss (with a little burstiness), and a line rate.
CONDITIONS = {
    "good": ["delay", "20ms", "1ms", "rate", "100mbit"],
    "wifi": ["delay", "20ms", "4ms", "loss", "1%", "rate", "40mbit"],
    "bad": ["delay", "35ms", "8ms", "loss", "3%", "rate", "15mbit"],
}
METHODS = ["direct", "hy2", "hy2-session", "reality", "reality-session"]
PORTS = {name: 1081 + index for index, name in enumerate(METHODS)}


def docker(*args, check=True, timeout=600):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if check and done.returncode != 0:
        sys.exit(f"docker {' '.join(args[:3])} failed:\n{done.stderr.strip()[-2000:]}")
    return done.stdout.strip()


def generate(binary_dir, core, *what):
    return docker("run", "--rm", "-v", f"{binary_dir}:/bin-lab:ro", IMAGE, f"/bin-lab/{core}", "generate", *what)


def keypair(binary_dir, core, kind):
    lines = dict(line.split(": ", 1) for line in generate(binary_dir, core, kind).splitlines() if ": " in line)
    return lines["PrivateKey"].strip(), lines["PublicKey"].strip()


def configs(args):
    """The server's and the client's configurations, mirroring bootstrap.rs and the client generator."""
    gen = lambda *what: generate(args.bin, args.core, *what).strip()
    reality_private, reality_public = keypair(args.bin, args.core, "reality-keypair")
    server_private, server_public = keypair(args.bin, args.core, "wg-keypair")
    device = [keypair(args.bin, args.core, "wg-keypair") for _ in range(2)]
    obfs, shared, own = (secrets.token_hex(16) for _ in range(3))
    shared_uuid, own_uuid = gen("uuid"), gen("uuid")
    short_id = secrets.token_hex(8)
    carriers = ["hy2-in", "reality-in"]
    mtu = lambda value: {} if value is None else {"mtu": value}

    server = {
        "log": {"level": "warn"},
        "inbounds": [
            {"type": "hysteria2", "tag": "hy2-in", "listen": "::", "listen_port": 443,
             "obfs": {"type": "salamander", "password": obfs},
             "users": [{"name": "dnet", "password": shared}, {"name": "dev", "password": own}],
             "tls": {"enabled": True, "server_name": "site.lab",
                     "certificate_path": "/tmp/server.crt", "key_path": "/tmp/server.key"}},
            {"type": "vless", "tag": "reality-in", "listen": "::", "listen_port": 443,
             "users": [{"name": "dnet", "uuid": shared_uuid, "flow": "xtls-rprx-vision"},
                       {"name": "dev", "uuid": own_uuid, "flow": "xtls-rprx-vision"}],
             "tls": {"enabled": True, "server_name": "site.lab",
                     "reality": {"enabled": True, "handshake": {"server": TARGET_IP, "server_port": 443},
                                 "private_key": reality_private, "short_id": [short_id]}}},
        ],
        "endpoints": [{
            "type": "wireguard", "tag": "session-in", "system": False, "address": ["10.9.0.1/32"],
            "private_key": server_private, "listen_port": SESSION_PORT, **mtu(args.server_mtu),
            "peers": [{"public_key": public, "allowed_ips": [f"10.9.0.{2 + i}/32"]}
                      for i, (_, public) in enumerate(device)],
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "dns": {"servers": [{"type": "local", "tag": "local"}]},
        "route": {"default_domain_resolver": "local", "final": "direct", "rules": [
            {"inbound": carriers, "ip_cidr": ["127.0.0.1/32"], "port": [SESSION_PORT], "network": ["udp"],
             "action": "route", "outbound": "direct"},
            {"inbound": carriers, "auth_user": ["dnet"], "action": "reject"},
        ]},
    }

    def hysteria(tag, password):
        return {"type": "hysteria2", "tag": tag, "server": SERVER_WAN_IP, "server_port": 443,
                "obfs": {"type": "salamander", "password": obfs}, "password": password,
                "bbr_profile": "standard", "tls": {"enabled": True, "server_name": "site.lab", "insecure": True}}

    def reality(tag, uuid):
        return {"type": "vless", "tag": tag, "server": SERVER_WAN_IP, "server_port": 443, "uuid": uuid,
                "flow": "xtls-rprx-vision",
                "tls": {"enabled": True, "server_name": "site.lab",
                        "utls": {"enabled": True, "fingerprint": "chrome"},
                        "reality": {"enabled": True, "public_key": reality_public, "short_id": short_id}}}

    def session(tag, detour, index):
        return {"type": "wireguard", "tag": tag, "system": False, "address": [f"10.9.0.{2 + index}/32"],
                "private_key": device[index][0], "detour": detour, **mtu(args.client_mtu),
                "peers": [{"address": "127.0.0.1", "port": SESSION_PORT, "public_key": server_public,
                           "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": 25}]}

    outbound_of = {"direct": "direct", "hy2": "hy2", "hy2-session": "sess-hy2",
                   "reality": "reality", "reality-session": "sess-reality"}
    client = {
        "log": {"level": "warn"},
        "inbounds": [{"type": "socks", "tag": f"in-{name}", "listen": "127.0.0.1", "listen_port": PORTS[name]}
                     for name in METHODS],
        "outbounds": [{"type": "direct", "tag": "direct"}, hysteria("hy2", own), reality("reality", own_uuid),
                      hysteria("hy2-carrier", shared), reality("reality-carrier", shared_uuid)],
        "endpoints": [session("sess-hy2", "hy2-carrier", 0), session("sess-reality", "reality-carrier", 1)],
        "route": {"rules": [{"inbound": [f"in-{name}"], "action": "route", "outbound": outbound_of[name]}
                            for name in METHODS]},
    }
    return server, client


def down():
    for name in (CLIENT, SERVER, TARGET):
        docker("rm", "-f", name, check=False)
    for net in (WAN, LAN):
        docker("network", "rm", net, check=False)


def only_one():
    """Two runs would share the container names and each would take down the other's. The port is free again the
    moment the holding process ends, however it ends."""
    lock = socket.socket()
    try:
        lock.bind(("127.0.0.1", 47653))
    except OSError:
        sys.exit("another run is using the lab")
    return lock


def up(args):
    down()
    STATE.mkdir(exist_ok=True)
    docker("build", "-t", IMAGE, "-f", str(HERE / "Dockerfile"), str(HERE))
    server, client = configs(args)
    (STATE / "server.json").write_text(json.dumps(server, indent=2))
    (STATE / "client.json").write_text(json.dumps(client, indent=2))
    docker("network", "create", "--subnet", f"{WAN_NET}.0/24", WAN)
    docker("network", "create", "--subnet", f"{LAN_NET}.0/24", LAN)
    mounts = ["-v", f"{args.bin}:/bin-lab:ro", "-v", f"{HERE}:/lab:ro", "-v", f"{STATE}:/state:ro"]
    common = ["--cap-add", "NET_ADMIN", "--sysctl", "net.ipv4.ip_forward=1", *mounts]
    docker("run", "-d", "--name", TARGET, "--network", LAN, "--ip", TARGET_IP, "--cap-add", "NET_ADMIN", *mounts,
           IMAGE, "python", "/lab/target.py")
    docker("run", "-d", "--name", SERVER, "--network", WAN, "--ip", SERVER_WAN_IP, *common, IMAGE, "sh", "-c",
           "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=site.lab "
           "-keyout /tmp/server.key -out /tmp/server.crt 2>/dev/null && sleep infinity")
    docker("network", "connect", "--ip", f"{LAN_NET}.10", LAN, SERVER)
    docker("run", "-d", "--name", CLIENT, "--network", WAN, *common, IMAGE, "sleep", "infinity")
    time.sleep(2)
    # The no-tunnel baseline goes the same way: through the server's machine, as a plain router, over the same delay
    # and loss.
    docker("exec", TARGET, "ip", "route", "add", f"{WAN_NET}.0/24", "via", f"{LAN_NET}.10")
    docker("exec", CLIENT, "ip", "route", "add", f"{LAN_NET}.0/24", "via", SERVER_WAN_IP)
    docker("exec", "-d", SERVER, "sh", "-c", f"/bin-lab/{args.server_core} run -c /state/server.json >/tmp/core.log 2>&1")
    docker("exec", "-d", CLIENT, "sh", "-c", f"/bin-lab/{args.core} run -c /state/client.json >/tmp/core.log 2>&1")
    ready()


def ready():
    """Wait until the client's engine accepts connections. A cold start from a mounted folder can take many seconds,
    and a measurement taken before it is listening reads as a total failure of every method."""
    listening = "import socket;[socket.create_connection(('127.0.0.1',p),1).close() for p in " + \
        repr(list(PORTS.values())) + "]"
    deadline = time.monotonic() + 120
    while True:
        for name in (SERVER, CLIENT):
            log = docker("exec", name, "cat", "/tmp/core.log")
            if "FATAL" in log:
                sys.exit(f"{name}: {log[-1500:]}")
        if not subprocess.run(["docker", "exec", CLIENT, "python", "-c", listening], capture_output=True).returncode:
            break
        if time.monotonic() > deadline:
            sys.exit("the engine never started listening")
        time.sleep(1)
    time.sleep(2)


def impair(condition):
    for name in (CLIENT, SERVER):
        device = docker("exec", name, "sh", "-c", f"ip -o -4 addr | awk '/{WAN_NET}\\./{{print $2}}'")
        docker("exec", name, "tc", "qdisc", "replace", "dev", device, "root", "netem", "limit", "1000",
               *CONDITIONS[condition])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", required=True)
    parser.add_argument("--core", default="core-stock")
    parser.add_argument("--server-core", default="core-stock")
    parser.add_argument("--conditions", default="good,wifi,bad")
    parser.add_argument("--methods", default=",".join(METHODS))
    parser.add_argument("--client-mtu", type=int)
    parser.add_argument("--server-mtu", type=int)
    parser.add_argument("--seconds", type=float, default=8)
    parser.add_argument("--label", default="run")
    args = parser.parse_args()
    args.bin = str(pathlib.Path(args.bin).resolve())

    lock = only_one()  # held until the process ends
    up(args)
    results = {}
    try:
        for condition in args.conditions.split(","):
            impair(condition)
            for method in args.methods.split(","):
                raw = docker("exec", CLIENT, "python", "/lab/probe.py", TARGET_IP, str(PORTS[method]),
                             str(args.seconds), timeout=300)
                row = json.loads(raw.splitlines()[-1])
                results[f"{condition}/{method}"] = row
                print(format_row(condition, method, row), flush=True)
    finally:
        down()
    (STATE / f"result-{args.label}.json").write_text(json.dumps(results, indent=2))


def format_row(condition, method, row):
    def stream(key):
        s = row.get(key)
        return "-" if not s else (f"lost {s['loss_pct']:>5}% unusable {s['unusable_pct']:>5}% "
                                  f"p50 {s['p50_ms']} p99 {s['p99_ms']} (settled {s.get('settled_p99_ms')}) gap {s['worst_gap_ms']}")

    return (f"{condition:5} {method:16} voice[{stream('voice')}]\n{'':23}video[{stream('video')}]\n"
            f"{'':23}down1 {row.get('down_1')} down4 {row.get('down_4')} Mbit/s  "
            f"voice-while-downloading[{stream('voice_busy')}] {row.get('error', '')}")


if __name__ == "__main__":
    main()
