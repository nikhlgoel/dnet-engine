"""The negative control for the carriers' safety rules (T213, T216), run against a real server with a plain proxy core.

It uses the owner's own credentials file for that server (it holds secrets: never commit it, never paste its output anywhere
that shows a value; this script prints none). For each carrier the device has its own login for:

  * the device's own login reaches public sites, and is REFUSED the cloud metadata address, loopback, private ranges, the
    unspecified address, shared address space and the IPv6 local ranges;
  * the measurement origin (10.9.0.254:8080) answers;
  * the SHARED login is refused a public site.

Run it after every change to the server rules or its script, and after every update of the transport core: the refusal of
the shared login depends on one route rule (`auth_user`), and this is what shows it still holds.

    python prove_streams.py <credentials.json> <server-ip> [reality|hysteria2|both]

Needs the vendored core (`cargo run -p xtask -- fetch-vendor`) and `curl.exe`.
"""
import base64
import json
import pathlib
import subprocess
import sys
import tempfile
import time

CORE = pathlib.Path(__file__).resolve().parents[2] / "vendor" / "primary-core" / "primary-core.exe"

DEVICE_TARGETS = [
    ("public site", "https://example.com", True),
    ("metadata 169.254.169.254", "http://169.254.169.254/opc/v2/instance/", False),
    ("loopback 127.0.0.1:22", "http://127.0.0.1:22/", False),
    ("private 10.0.0.1", "http://10.0.0.1/", False),
    ("unspecified 0.0.0.0:22", "http://0.0.0.0:22/", False),
    ("shared space 100.64.0.1", "http://100.64.0.1/", False),
    ("ipv4-mapped [::ffff:10.0.0.1]:22", "http://[::ffff:10.0.0.1]:22/", False),
    ("ipv6 loopback [::1]:22", "http://[::1]:22/", False),
    ("ipv6 unique-local [fd00::1]", "http://[fd00::1]/", False),
]


def outbound(kind, creds, host, secret):
    if kind == "reality":
        r = creds["reality"]
        return {
            "type": "vless", "tag": "out", "server": host, "server_port": r["server_port"], "uuid": secret,
            "flow": r["flow"],
            "tls": {"enabled": True, "server_name": r["target_domain"], "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {"enabled": True, "public_key": r["public_key"], "short_id": r["short_id"]}},
        }
    h = creds["hysteria2"]
    return {
        "type": "hysteria2", "tag": "out", "server": host, "server_port": h["server_port"], "password": secret,
        "obfs": {"type": "salamander", "password": h["obfs_password"]},
        "tls": {"enabled": True, "server_name": h["trust"]["server_name"],
                "certificate_public_key_sha256": [base64.b64encode(bytes.fromhex(h["trust"]["spki_sha256"])).decode()]},
    }


def fetch(port, url, secs=10):
    out = subprocess.run(
        ["curl.exe", "-s", "-o", "NUL", "-w", "%{http_code}", "-m", str(secs), "--socks5-hostname", f"127.0.0.1:{port}", url],
        capture_output=True, text=True,
    )
    return out.stdout.strip() or "000"


def with_core(kind, creds, host, secret, port, fn):
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "c.json"
        path.write_text(json.dumps({
            "log": {"level": "warn"},
            "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
            "outbounds": [outbound(kind, creds, host, secret)],
            "route": {"final": "out"},
        }))
        proc = subprocess.Popen([str(CORE), "run", "-c", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(2)
            return fn(port)
        finally:
            proc.kill()


def main():
    creds_path, host = sys.argv[1], sys.argv[2]
    which = sys.argv[3] if len(sys.argv) > 3 else "both"
    creds = json.load(open(creds_path))
    failures = []
    for kind in ("reality", "hysteria2"):
        if which not in (kind, "both"):
            continue
        own = creds["session"].get("carrier_id" if kind == "reality" else "hy2_login")
        shared = creds[kind]["uuid"] if kind == "reality" else creds[kind]["auth_password"]
        if not own:
            print(f"{kind}: this credentials file has no login of its own for it (an older server): skipped")
            continue

        def device(port):
            return {name: (fetch(port, url), want) for name, url, want in DEVICE_TARGETS}

        for name, (code, want) in with_core(kind, creds, host, own, 18301, device).items():
            reached = code.startswith(("2", "3", "4")) and code != "000"
            ok = reached == want
            print(f"{kind:10} device login -> {name:36} {code}  {'ok' if ok else 'WRONG'}")
            if not ok:
                failures.append(f"{kind} {name}")
        origin = with_core(kind, creds, host, own, 18302, lambda p: fetch(p, "http://10.9.0.254:8080/"))
        print(f"{kind:10} device login -> {'measurement origin':36} {origin}  {'ok' if origin != '000' else 'WRONG'}")
        if origin == "000":
            failures.append(f"{kind} origin")
        refused = with_core(kind, creds, host, shared, 18303, lambda p: fetch(p, "https://example.com", 8))
        print(f"{kind:10} SHARED login -> {'public site (must be refused)':36} {refused}  {'ok' if refused == '000' else 'WRONG'}")
        if refused != "000":
            failures.append(f"{kind} shared login reached a public site")
    print("RESULT:", "PASS" if not failures else "FAIL: " + "; ".join(failures))
    sys.exit(1 if failures else 0)


main()
