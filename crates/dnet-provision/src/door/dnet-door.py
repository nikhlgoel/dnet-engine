#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# dnet-door: join codes and who may hand them out (ADR-0018). Written to the server by DNet Engine.
#
#   dnet-door serve   the part that faces the network. Unprivileged: it does the cryptography and asks the keeper.
#   dnet-door keep    the part that may change the server. Root, on a local socket only: it checks who may do what
#                     and changes the list of devices with dnet-devices, the program the setup scripts use.
#   dnet-door init    root, once: remember the owner and give the door the key it needs.
#   dnet-door owner <name>   root: make the device with this name the owner.
import base64
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.environ.get("DNET_DOOR_ROOT", "")
BIN = ROOT + "/opt/dnet/bin"
PRIMARY = ROOT + "/var/lib/dnet/primary"
STATE = ROOT + "/var/lib/dnet/door"
KEY_FILE = ROOT + "/etc/dnet-door/session.key"
SOCKET = ROOT + "/run/dnet-door/keeper.sock"
REG = PRIMARY + "/devices.json"
CONFIG = PRIMARY + "/server.json"
ROLES = STATE + "/members.json"
CODES = STATE + "/codes.json"
TEMPLATE = STATE + "/template.json"  # the server's details as its owner sent them
SEEN = STATE + "/seen.json"  # members' requests already taken, kept across restarts
PORT = int(os.environ.get("DNET_DOOR_PORT", "@@DOOR_PORT@@"))
SESSION_PORT = @@SESSION_PORT@@
MAX_DEVICES = @@MAX_DEVICES@@

CODE_LIFETIME_S = 600
MAX_CODES = 16
MAX_BODY = 16 * 1024
MAX_TEMPLATE = 8 * 1024
CLOCK_SKEW_S = 300
MAX_SEEN_EACH = 256  # of one member's requests remembered at once
PLACES_EACH = 4  # open requests from one stranger's address
PLACES_STRANGERS = 24
PLACES_TUNNEL = 8  # members coming through the tunnel all arrive from 127.0.0.1
NAME_RE = re.compile(r"\A[A-Za-z0-9 ._-]{1,32}\Z")
ID_RE = re.compile(r"\A[0-9a-f]{32}\Z")
SALT = b"dnet-door-v1"
NONCE = bytes(12)


def name_ok(name):
    return isinstance(name, str) and bool(NAME_RE.match(name)) and name == name.strip()


def key_ok(key):
    if not isinstance(key, str) or len(key) != 44:
        return False
    try:
        raw = base64.b64decode(key, validate=True)
    except Exception:
        return False
    return len(raw) == 32 and raw != bytes(32)


def template_ok(template):
    return isinstance(template, str) and 0 < len(template) <= MAX_TEMPLATE


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def read_json(path, empty):
    try:
        with open(path, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        return empty


def write_json(path, value):
    new = path + ".new"
    fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(value, f)
    os.replace(new, path)


class Refused(Exception):
    """An answer the person can be told: a short word the client turns into a sentence."""


# ---------------------------------------------------------------- the keeper (root)


class Keeper:
    def __init__(self):
        self.restart_wanted = False

    def devices(self):
        return read_json(REG, {"devices": []})["devices"]

    def roles(self, devices):
        roles = read_json(ROLES, None)
        if roles is None:
            roles = {"version": 1, "owner": devices[0]["public_key"] if devices else None, "inviters": [], "invited_by": {}}
            write_json(ROLES, roles)
        present = {d["public_key"] for d in devices}
        if present:
            inviters = [k for k in roles["inviters"] if k in present]
            invited_by = {k: v for k, v in roles["invited_by"].items() if k in present}
            if inviters != roles["inviters"] or invited_by != roles["invited_by"]:
                roles["inviters"], roles["invited_by"] = inviters, invited_by
                write_json(ROLES, roles)
        return roles

    def may_invite(self, roles, key):
        return key == roles["owner"] or key in roles["inviters"]

    def live_codes(self):
        now = time.time()
        codes = read_json(CODES, [])
        keys = {d["public_key"] for d in self.devices()}
        roles = self.roles(self.devices())
        live = [c for c in codes if c["expires"] > now and c["by"] in keys and self.may_invite(roles, c["by"])]
        if len(live) != len(codes):
            write_json(CODES, live)
        return live

    def change(self, args, always_restart):
        """Run dnet-devices, have the core check the result, and only then put it in place (as the scripts do)."""
        import fcntl  # only on the server

        lock = os.open(PRIMARY + "/.script.lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            run = subprocess.run([sys.executable, BIN + "/dnet-devices"] + args, capture_output=True, text=True, timeout=30)
            if run.returncode != 0:
                if run.returncode == 6:
                    raise Refused("full")
                sys.stderr.write("dnet-door: the list was not changed: %s\n" % run.stderr.strip())
                raise Refused("server")
            check = subprocess.run([BIN + "/primary-core", "check", "-c", CONFIG + ".new"], capture_output=True, timeout=30)
            if check.returncode != 0:
                subprocess.run([sys.executable, BIN + "/dnet-devices", "discard", REG, CONFIG], timeout=30)
                raise Refused("server")
            with open(CONFIG + ".new", "rb") as new, open(CONFIG, "rb") as old:
                changed = new.read() != old.read()
            for path in (REG + ".new", CONFIG + ".new"):
                shutil.chown(path, "root", "dnet")
                os.chmod(path, 0o640)
            subprocess.run([sys.executable, BIN + "/dnet-devices", "commit", REG, CONFIG], check=True, timeout=30)
            for entry in os.scandir(PRIMARY):
                if entry.is_file(follow_symlinks=False):
                    shutil.chown(entry.path, "root", "dnet")
                    os.chmod(entry.path, 0o640)
            if changed or always_restart:
                self.restart_wanted = True
            return json.loads(run.stdout) if run.stdout.strip() else {}
        finally:
            os.close(lock)

    def restart_if_wanted(self):
        if self.restart_wanted:
            self.restart_wanted = False
            time.sleep(1)  # the answer to the person who asked goes out first
            subprocess.run(["systemctl", "restart", "dnet-primary.service"], timeout=60)

    # ---- what the door may ask

    def command(self, message):
        cmd = message.get("cmd")
        if cmd == "codes":
            return {"codes": [{"id": c["id"], "psk": c["psk"]} for c in self.live_codes()]}
        if cmd == "join":
            return self.join(message["id"], message["public_key"], message["name"])
        if cmd == "manage":
            return self.manage(message["actor"], message["e"], message["request"])
        raise Refused("unknown")

    def join(self, code_id, key, name):
        if not key_ok(key) or not name_ok(name):
            raise Refused("bad_request")
        codes = self.live_codes()
        code = next((c for c in codes if c["id"] == code_id), None)
        if code is None or code.get("used_by") not in (None, key):
            raise Refused("bad_code")
        devices = self.devices()
        known = next((d for d in devices if d["public_key"] == key), None)
        if known is not None and code.get("used_by") != key:
            raise Refused("already_joined")
        if known is None and code.get("used_by"):
            raise Refused("bad_code")  # used, and the device it added has since been removed
        if known is None:
            taken = {d["name"] for d in devices}
            number, wanted = 2, name
            while wanted in taken:
                suffix = " %d" % number
                wanted = name[: 32 - len(suffix)].rstrip() + suffix
                number += 1
            name = wanted
        else:
            name = known["name"]
        result = self.change(["add", REG, CONFIG, key, name], False)
        roles = self.roles(self.devices())
        if known is None:
            roles["invited_by"][key] = code["by"]
            if code["can_invite"] and code["by"] == roles["owner"]:
                roles["inviters"] = sorted(set(roles["inviters"]) | {key})
            write_json(ROLES, roles)
        code["used_by"] = key
        write_json(CODES, codes)
        with open(PRIMARY + "/session.public", "r") as f:
            server_key = f.read().strip()
        reply = {"template": code["template"], "name": result["name"], "address": result["address"],
                 "server_public_key": server_key, "port": SESSION_PORT}
        for field in ("carrier_id", "hy2_login"):
            if field in result:
                reply[field] = result[field]
        return reply

    def view(self, roles, devices, actor, device):
        key = device["public_key"]
        by = roles["invited_by"].get(key)
        inviter = next((d["name"] for d in devices if d["public_key"] == by), None)
        return {"public_key": key, "name": device["name"], "owner": key == roles["owner"],
                "can_invite": self.may_invite(roles, key), "invited_by": inviter, "me": key == actor}

    def take_once(self, actor, e):
        """A request is acted on once. Only members get this far, so nobody else can fill the list."""
        now = time.time()
        seen = {k: v for k, v in read_json(SEEN, {}).items() if now - v[1] <= 2 * CLOCK_SKEW_S}
        if e in seen:
            raise Refused("replayed")
        if sum(1 for v in seen.values() if v[0] == actor) >= MAX_SEEN_EACH:
            raise Refused("busy")
        seen[e] = [actor, now]
        write_json(SEEN, seen)

    def manage(self, actor, e, request):
        devices = self.devices()
        if actor not in {d["public_key"] for d in devices}:
            raise Refused("not_a_member")
        self.take_once(actor, e)
        roles = self.roles(devices)
        owner = actor == roles["owner"]
        op = request.get("op")
        if op == "list":
            seen = [d for d in devices
                    if owner or d["public_key"] == actor or roles["invited_by"].get(d["public_key"]) == actor]
            mine = next(d for d in devices if d["public_key"] == actor)
            return {"me": self.view(roles, devices, actor, mine),
                    "members": [self.view(roles, devices, actor, d) for d in seen]}
        if op == "invite":
            if not self.may_invite(roles, actor):
                raise Refused("not_allowed")
            can_invite = request.get("can_invite") is True
            if can_invite and not owner:
                raise Refused("owner_only")
            code_id, psk, template = request.get("id"), request.get("psk"), request.get("template")
            if not (isinstance(code_id, str) and ID_RE.match(code_id) and key_ok(psk)
                    and template_ok(template)):
                raise Refused("bad_request")
            if len(devices) >= MAX_DEVICES:
                raise Refused("full")
            # One code at a time for each person who makes them: a new one replaces the last.
            codes = [c for c in self.live_codes() if c["by"] != actor]
            if len(codes) >= MAX_CODES:
                raise Refused("busy")
            # Where a new person connects is for the owner to say: what anyone else sends here is not used.
            if owner:
                write_json(TEMPLATE, template)
            else:
                template = read_json(TEMPLATE, None)
                if template is None:
                    raise Refused("server")
            codes.append({"id": code_id, "psk": psk, "template": template, "by": actor,
                          "can_invite": can_invite, "expires": time.time() + CODE_LIFETIME_S})
            write_json(CODES, codes)
            return {"valid_for_s": CODE_LIFETIME_S}
        if op in ("remove", "leave"):
            target = actor if op == "leave" else request.get("key")
            if target == roles["owner"]:
                raise Refused("owner_stays")
            theirs = self.may_invite(roles, actor) and roles["invited_by"].get(target) == actor and target != actor
            if op == "remove" and not (owner or theirs):
                raise Refused("not_allowed")
            if target not in {d["public_key"] for d in devices}:
                return {"removed": False}
            self.change(["remove", REG, CONFIG, target], True)
            roles["inviters"] = [k for k in roles["inviters"] if k != target]
            roles["invited_by"].pop(target, None)
            write_json(ROLES, roles)
            write_json(CODES, [c for c in read_json(CODES, []) if target not in (c["by"], c.get("used_by"))])
            return {"removed": True}
        if op == "allow":
            if not owner:
                raise Refused("owner_only")
            target = request.get("key")
            if target == roles["owner"] or target not in {d["public_key"] for d in devices}:
                raise Refused("unknown_device")
            inviters = set(roles["inviters"])
            if request.get("allowed") is True:
                if not template_ok(request.get("template")):
                    raise Refused("bad_request")
                write_json(TEMPLATE, request["template"])
                inviters.add(target)
            else:
                inviters.discard(target)
                write_json(CODES, [c for c in read_json(CODES, []) if c["by"] != target])
            roles["inviters"] = sorted(inviters)
            write_json(ROLES, roles)
            return {"allowed": target in inviters}
        raise Refused("unknown")


def keep():
    import grp

    os.makedirs(STATE, mode=0o700, exist_ok=True)
    keeper = Keeper()
    if os.path.exists(SOCKET):
        os.remove(SOCKET)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(SOCKET)
    os.chown(SOCKET, 0, grp.getgrnam("dnet-door").gr_gid)
    os.chmod(SOCKET, 0o660)
    server.listen(16)
    while True:  # one request at a time: nothing here has to think about two changes at once
        connection, _ = server.accept()
        try:
            with connection:
                connection.settimeout(10)
                line = connection.makefile("rb").readline(4 * MAX_BODY)
                try:
                    answer = {"ok": keeper.command(json.loads(line))}
                except Refused as refused:
                    answer = {"error": str(refused)}
                except Exception as failure:
                    sys.stderr.write("dnet-door: %s\n" % type(failure).__name__)
                    answer = {"error": "server"}
                connection.sendall((json.dumps(answer) + "\n").encode())
        except OSError:
            pass
        try:
            keeper.restart_if_wanted()
        except Exception as failure:
            sys.stderr.write("dnet-door: restart: %s\n" % type(failure).__name__)


def ask_keeper(message):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(90)
        s.connect(SOCKET)
        s.sendall((json.dumps(message) + "\n").encode())
        answer = json.loads(s.makefile("rb").readline(1 << 20))
    if "error" in answer:
        raise Refused(answer["error"])
    return answer["ok"]


# ---------------------------------------------------------------- the door (unprivileged)


class Crypto:
    """The protocol of ADR-0018. Every key is used for one message, so the nonce is fixed."""

    def __init__(self, private_key_b64):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        self.hashes, self.serialization, self.hkdf = hashes, serialization, HKDF
        self.private_class, self.public_class, self.aead = X25519PrivateKey, X25519PublicKey, ChaCha20Poly1305
        self.static = X25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64))

    def key(self, material, label):
        return self.hkdf(algorithm=self.hashes.SHA256(), length=32, salt=SALT, info=label).derive(material)

    def dh(self, private, public):
        return private.exchange(self.public_class.from_public_bytes(public))  # refuses an all-zero result

    def seal(self, material, label, value):
        return self.aead(self.key(material, label)).encrypt(NONCE, json.dumps(value).encode(), None)

    def open(self, material, label, box):
        return json.loads(self.aead(self.key(material, label)).decrypt(NONCE, box, None))

    def ephemeral(self):
        private = self.private_class.generate()
        public = private.public_key().public_bytes(
            self.serialization.Encoding.Raw, self.serialization.PublicFormat.Raw)
        return private, public

    def join(self, body, codes, keeper):
        e, box = body[:32], body[32:]
        for code in codes:
            psk = base64.b64decode(code["psk"])
            try:
                request = self.open(psk, b"join request" + e, box)
            except Exception:
                continue
            answer = keeper({"cmd": "join", "id": code["id"], "public_key": request.get("public_key"),
                             "name": request.get("name")})
            f, public = self.ephemeral()
            return public + self.seal(self.dh(f, e) + psk, b"join reply" + e + public, answer)
        raise Refused("bad_code")

    def manage(self, body, keeper):
        """The reply, and whether the request came from somebody on the server."""
        e, first, box = body[:32], body[32:80], body[80:]
        es = self.dh(self.static, e)
        client = self.aead(self.key(es, b"manage key" + e)).decrypt(NONCE, first, None)
        both = es + self.dh(self.static, client)
        request = self.open(both, b"manage request" + e + client, box)
        f, public = self.ephemeral()
        now = int(time.time())
        ts = request.get("ts")
        if not isinstance(ts, int) or abs(now - ts) > CLOCK_SKEW_S:
            answer = {"error": "clock", "now": now}
        else:
            try:
                answer = {"ok": keeper({"cmd": "manage", "actor": b64(client), "e": b64(e), "request": request})}
            except Refused as refused:
                answer = {"error": str(refused)}
        member = answer.get("error") not in ("not_a_member", "replayed")
        return public + self.seal(both + self.dh(f, e), b"manage reply" + e + public, answer), member


class Limits:
    """A bucket of attempts for each address. A request that proves who it is from, or knows a code, gets its
    attempt back, so only strangers and wrong codes use the bucket up."""

    def __init__(self):
        self.lock = threading.Lock()
        self.buckets = {}

    def take(self, address, cost=1.0):
        # Requests from this machine are members coming through the tunnel: they share one, larger, bucket.
        size, each_s = (120.0, 2.0) if address == "127.0.0.1" else (20.0, 0.2)
        with self.lock:
            now = time.monotonic()
            if len(self.buckets) > 4096:
                self.buckets.clear()
            tokens, at = self.buckets.get(address, (size, now))
            tokens = min(size, tokens + (now - at) * each_s)
            allowed = tokens >= 1.0
            self.buckets[address] = (tokens - cost if allowed else tokens, now)
            return allowed

    def give_back(self, address):
        with self.lock:
            if address in self.buckets:
                tokens, at = self.buckets[address]
                self.buckets[address] = (tokens + 1.0, at)


class Places:
    """How many requests may be open at once. Strangers cannot take the places of members on the tunnel."""

    def __init__(self):
        self.lock = threading.Lock()
        self.tunnel = 0
        self.strangers = {}

    def take(self, address):
        with self.lock:
            if address == "127.0.0.1":
                if self.tunnel >= PLACES_TUNNEL:
                    return False
                self.tunnel += 1
                return True
            if self.strangers.get(address, 0) >= PLACES_EACH or sum(self.strangers.values()) >= PLACES_STRANGERS:
                return False
            self.strangers[address] = self.strangers.get(address, 0) + 1
            return True

    def give_back(self, address):
        with self.lock:
            if address == "127.0.0.1":
                self.tunnel -= 1
            elif self.strangers.get(address, 0) > 1:
                self.strangers[address] -= 1
            else:
                self.strangers.pop(address, None)


def make_handler(crypto, limits, keeper):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        server_version = "http"
        sys_version = ""
        timeout = 10

        def setup(self):
            super().setup()
            # However slowly it is fed, one request has this long.
            self.deadline = threading.Timer(60, self.cut)
            self.deadline.daemon = True
            self.deadline.start()

        def cut(self):
            try:
                self.connection.shutdown(socket.SHUT_RDWR)  # close() alone would not wake a read
            except OSError:
                pass

        def finish(self):
            self.deadline.cancel()
            super().finish()

        def reply(self, status, body=b""):
            self.send_response(status)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            address = self.client_address[0]
            if not limits.take(address):
                return self.reply(429)
            length = self.headers.get("Content-Length", "")
            if self.path not in ("/dnet/1/join", "/dnet/1/manage") or not length.isdigit():
                return self.reply(404)
            if not 80 <= int(length) <= MAX_BODY:
                return self.reply(400)
            body = self.rfile.read(int(length))
            member = True
            try:
                if self.path == "/dnet/1/join":
                    answer = crypto.join(body, keeper({"cmd": "codes"})["codes"], keeper)
                else:
                    answer, member = crypto.manage(body, keeper)
            except Refused as refused:
                if str(refused) == "bad_code":
                    limits.take(address, 3.0)
                    return self.reply(403)
                return self.reply(409, str(refused).encode("ascii", "replace"))
            except Exception:
                limits.take(address, 3.0)
                return self.reply(403)
            if member:
                limits.give_back(address)
            self.reply(200, answer)

        def log_message(self, fmt, *args):
            pass

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    places = Places()

    def process_request(self, request, client_address):
        if not self.places.take(client_address[0]):
            return self.shutdown_request(request)
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.places.give_back(client_address[0])

    def handle_error(self, request, client_address):
        pass


def serve():
    with open(KEY_FILE, "r") as f:
        crypto = Crypto(f.read().strip())
    Server(("0.0.0.0", PORT), make_handler(crypto, Limits(), ask_keeper)).serve_forever()


# ---------------------------------------------------------------- by hand, as root


def init():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    keeper = Keeper()
    keeper.roles(keeper.devices())
    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    shutil.chown(os.path.dirname(KEY_FILE), "root", "dnet-door")
    os.chmod(os.path.dirname(KEY_FILE), 0o750)  # said outright: the setup's umask closes what it makes to the group
    shutil.copyfile(PRIMARY + "/session.private", KEY_FILE)
    shutil.chown(KEY_FILE, "root", "dnet-door")
    os.chmod(KEY_FILE, 0o640)


def set_owner(name):
    keeper = Keeper()
    devices = keeper.devices()
    found = [d for d in devices if d["name"] == name]
    if not found:
        sys.exit("no device is called that")
    roles = keeper.roles(devices)
    roles["owner"] = found[0]["public_key"]
    write_json(ROLES, roles)


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "serve":
        serve()
    elif command == "keep":
        keep()
    elif command == "init":
        init()
    elif command == "owner" and len(sys.argv) == 3:
        set_owner(sys.argv[2])
    else:
        sys.exit("usage: dnet-door serve|keep|init|owner <name>")
