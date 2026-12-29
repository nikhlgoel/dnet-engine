@@HEAD@@

# ---- join codes (ADR-0018): a small service on port @@DOOR_PORT@@, in two parts. One faces the network and has no
# authority; one is root, listens only on this machine, checks who may do what, and changes the list of devices.

# The port must be free, or already ours.
if command -v ss >/dev/null 2>&1 && ss -Hltn "sport = :@@DOOR_PORT@@" 2>/dev/null | grep -q . \
  && ! systemctl is-active --quiet dnet-door.service; then
  echo "something else on this server already uses port @@DOOR_PORT@@, so join codes were not turned on (invites still work)" >&2
  exit 3
fi

CRYPTO='from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey'
if ! python3 -c "$CRYPTO" 2>/dev/null; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3-cryptography >/dev/null 2>&1 \
      || { apt-get update >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y python3-cryptography >/dev/null; }
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y python3-cryptography >/dev/null
  fi
  python3 -c "$CRYPTO" 2>/dev/null || { echo "python3-cryptography could not be installed" >&2; exit 2; }
fi

id dnet-door >/dev/null 2>&1 \
  || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin dnet-door >/dev/null 2>&1 \
  || useradd -r -U -M -s /sbin/nologin dnet-door >/dev/null 2>&1 || true
id dnet-door >/dev/null 2>&1 || { echo "could not create the account the door runs as" >&2; exit 2; }

# A server set up before there was a list of devices gets one from its configuration.
if [ ! -s "$REG" ]; then
  python3 "$BIN/dnet-devices" sync "$REG" "$CONFIG"
  chown root:dnet "$REG"
  chmod 640 "$REG"
fi

cat > "$BIN/dnet-door" <<'DNET_DOOR_EOF'
@@DOOR_PROGRAM@@
DNET_DOOR_EOF
chmod 755 "$BIN/dnet-door"

# A member who is connected reaches the door through the tunnel: the address @@THROUGH_TUNNEL@@ is mapped to it.
# Added beside the rule that does the same for the measurement origin, checked by the core before it is used.
PATCHED=$(CONFIG="$CONFIG" python3 - <<'PATCH_EOF'
import json, os
path = os.environ["CONFIG"]
with open(path, "r", newline="") as f:
    text = f.read()
if '"@@THROUGH_TUNNEL@@/32"' in text:
    raise SystemExit(0)
lines = text.split("\n")
at = [i for i, line in enumerate(lines) if '"ip_cidr": [ "@@SESSION_ORIGIN@@/32" ]' in line]
if len(at) != 1:
    raise SystemExit(0)
rule = (lines[at[0]]
        .replace('"@@SESSION_ORIGIN@@/32"', '"@@THROUGH_TUNNEL@@/32"')
        .replace('"port": [ @@ORIGIN_PORT@@ ]', '"port": [ @@DOOR_PORT@@ ]')
        .replace('"override_port": @@ORIGIN_PORT@@', '"override_port": @@DOOR_PORT@@'))
lines.insert(at[0], rule)
out = "\n".join(lines)
json.loads(out)
with open(path + ".door", "w", newline="") as f:
    f.write(out)
print("yes")
PATCH_EOF
)
if [ "$PATCHED" = yes ]; then
  if "$BIN/primary-core" check -c "$CONFIG.door" >/dev/null 2>&1; then
    chown root:dnet "$CONFIG.door"
    chmod 640 "$CONFIG.door"
    mv "$CONFIG.door" "$CONFIG"
    systemctl restart dnet-primary.service
  else
    rm -f "$CONFIG.door"
    echo "note: members will reach the door only while not connected to this server" >&2
  fi
fi

cat > "$BIN/dnet-door-net" <<'NET_EOF'
#!/bin/sh
# DNet Engine: what the door needs from the firewall.
set -u
command -v iptables >/dev/null 2>&1 || exit 0
if iptables -w -S >/dev/null 2>&1; then iptables() { command iptables -w "$@"; }; fi
iptables -C INPUT -p tcp --dport @@DOOR_PORT@@ -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport @@DOOR_PORT@@ -j ACCEPT
# Few connections at a time from one address.
iptables -C INPUT ! -i lo -p tcp --dport @@DOOR_PORT@@ -m connlimit --connlimit-above 12 --connlimit-mask 32 -j DROP 2>/dev/null \
  || iptables -I INPUT 1 ! -i lo -p tcp --dport @@DOOR_PORT@@ -m connlimit --connlimit-above 12 --connlimit-mask 32 -j DROP \
  || echo "dnet-door-net: skipped (not supported here): connection limit" >&2
# Members connected to this server come through the transport core, which may otherwise reach nothing on this machine.
iptables -C OUTPUT -p tcp -d 127.0.0.1 --dport @@DOOR_PORT@@ -m owner --uid-owner dnet -j ACCEPT 2>/dev/null \
  || iptables -I OUTPUT 1 -p tcp -d 127.0.0.1 --dport @@DOOR_PORT@@ -m owner --uid-owner dnet -j ACCEPT
NET_EOF
chmod 755 "$BIN/dnet-door-net"

cat > /etc/systemd/system/dnet-door-keeper.service <<'UNIT_EOF'
[Unit]
Description=DNet Engine endpoint: join codes, the part that may change the list of devices (local only)
After=network-online.target dnet-net.service
StartLimitIntervalSec=0
[Service]
Group=dnet-door
RuntimeDirectory=dnet-door
RuntimeDirectoryMode=0750
ExecStartPre=+/opt/dnet/bin/dnet-door-net
ExecStart=/usr/bin/python3 /opt/dnet/bin/dnet-door keep
Restart=always
RestartSec=2
# Root, because the list of devices and the core's configuration are root's. It listens on no network.
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/dnet
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT_EOF
cat > /etc/systemd/system/dnet-door.service <<'UNIT_EOF'
[Unit]
Description=DNet Engine endpoint: join codes, the part that faces the network
After=dnet-door-keeper.service
Requires=dnet-door-keeper.service
StartLimitIntervalSec=0
[Service]
User=dnet-door
Group=dnet-door
ExecStart=/usr/bin/python3 /opt/dnet/bin/dnet-door serve
Restart=always
RestartSec=2
# It parses what strangers send, so it has the one capability that binds its port and may write nothing at all.
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
InaccessiblePaths=/var/lib/dnet
RestrictAddressFamilies=AF_INET AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryMax=192M
TasksMax=64
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT_EOF

python3 "$BIN/dnet-door" init
systemctl daemon-reload
systemctl enable dnet-door-keeper.service dnet-door.service >/dev/null 2>&1
systemctl restart dnet-door-keeper.service dnet-door.service
sleep 1
for unit in dnet-door-keeper dnet-door; do
  systemctl is-active --quiet "$unit.service" || { echo "dnet: $unit.service is not running; see: journalctl -u $unit.service" >&2; exit 6; }
done
echo "Join codes are on. Your provider's firewall must also allow TCP port @@DOOR_PORT@@ in." >&2
echo 'DNET-DOOR-REPORT {"version":1,"port":@@DOOR_PORT@@}'
