#!/bin/sh
# The connection core as an Android library (T260, ADR-0016), from the pinned commit, with the desktop's QUIC
# patch (T253) and one of the phone's own: its log lines above the configured level are never built.
#
#   sh crates/xtask/scripts/build-android-core.sh <work directory>
#
# Needs git, Go, Python, the Android NDK (ANDROID_NDK_HOME) and the SDK (ANDROID_HOME). It writes
# <work>/out/libbox.aar, and copies it to apps/dnet-android/app/libs/.
set -eu

REPO=$(cd "$(dirname "$0")/../../.." && pwd)
WORK=${1:?say where to build: a directory outside the repository}
mkdir -p "$WORK/out"
WORK=$(cd "$WORK" && pwd)
: "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK}"
: "${ANDROID_NDK_HOME:=$ANDROID_HOME/ndk/28.2.13676358}"
export ANDROID_NDK_HOME

# Paths as Go and Python want them on Windows; unchanged elsewhere.
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
posix() { if command -v cygpath >/dev/null 2>&1; then cygpath -u "$1"; else printf '%s' "$1"; fi; }

COMMIT=c005f35300ce76427dc285481ec5695f5b179cd2
QUIC=v0.7.2-0.20261020082049-7e0a5869a5f4
GOMOBILE=v0.1.12

if [ ! -d "$WORK/core-src" ]; then
  git clone --filter=blob:none https://github.com/SagerNet/sing-box.git "$WORK/core-src"
  git -C "$WORK/core-src" checkout -q "$COMMIT"
fi
cd "$WORK/core-src"
[ "$(git rev-parse HEAD)" = "$COMMIT" ] || { echo "the core source is not at the pinned commit" >&2; exit 1; }
git checkout -q -- go.mod go.sum log/observable.go experimental/libbox/log.go
rm -f experimental/libbox/dnet_ruleset.go

export PATH="$(posix "$(go env GOPATH)")/bin:$PATH"
go install "github.com/sagernet/gomobile/cmd/gomobile@$GOMOBILE"
go install "github.com/sagernet/gomobile/cmd/gobind@$GOMOBILE"

# Replace one exact piece of text; anything but exactly one match stops the build.
patch_one() { # file find replace
  python -I -c 'import sys,io; p,f,r=sys.argv[1:4]; s=io.open(p,encoding="utf-8",newline="").read(); e="\r\n" if "\r\n" in s else "\n"; f,r=f.replace("\n",e),r.replace("\n",e); n=s.count(f); n==1 or sys.exit("patch does not fit %s: %d matches" % (p,n)); io.open(p,"w",encoding="utf-8",newline="").write(s.replace(f,r))' "$(native "$1")" "$2" "$3"
}

go mod download "github.com/sagernet/sing-quic@$QUIC"
rm -rf "$WORK/patched-sing-quic"
cp -r "$(posix "$(go env GOMODCACHE)")/github.com/sagernet/sing-quic@$QUIC" "$WORK/patched-sing-quic"
chmod -R u+w "$WORK/patched-sing-quic"
patch_one "$WORK/patched-sing-quic/hysteria2/packet.go" 'udpMTU:       1200 - 3,' 'udpMTU:       protocol.MaxUDPSize,'
patch_one "$WORK/patched-sing-quic/congestion_meta2/bbr_sender.go" 'if minRttExpired && !b.exitingQuiescence && b.mode != bbrModeProbeRtt {' 'if minRttExpired && !b.exitingQuiescence && !b.lastSampleIsAppLimited && b.mode != bbrModeProbeRtt {'
go mod edit -replace "github.com/sagernet/sing-quic=$(native "$WORK/patched-sing-quic")"

# Building a compiled list keeps every node of its tree until the end: over 500 MB for half a million names, enough
# for the phone to close the app. Keep one level at a time; the output is byte for byte the same.
SING=$(go list -m -f '{{.Version}}' github.com/sagernet/sing)
go mod download "github.com/sagernet/sing@$SING"
rm -rf "$WORK/patched-sing"
cp -r "$(posix "$(go env GOMODCACHE)")/github.com/sagernet/sing@$SING" "$WORK/patched-sing"
chmod -R u+w "$WORK/patched-sing"
patch_one "$WORK/patched-sing/common/domain/set.go" '	queue := []qElt{{0, len(keys), 0}}
	for i := 0; i < len(queue); i++ {
		elt := queue[i]
		if' '	level, next := []qElt{{0, len(keys), 0}}, []qElt(nil)
	for i, at := 0, 0; at < len(level); i, at = i+1, at+1 {
		elt := level[at]
		if'
patch_one "$WORK/patched-sing/common/domain/set.go" '			queue = append(queue, qElt{frm, j, elt.col + 1})' '			next = append(next, qElt{frm, j, elt.col + 1})'
patch_one "$WORK/patched-sing/common/domain/set.go" '		setBit(&ss.labelBitmap, lIdx, 1)
		lIdx++
	}' '		setBit(&ss.labelBitmap, lIdx, 1)
		lIdx++
		if at == len(level)-1 {
			level, next, at = next, level[:0], -1
		}
	}'
go mod edit -replace "github.com/sagernet/sing=$(native "$WORK/patched-sing")"

# The app is a "platform writer", which upstream feeds every line down to trace whatever level is configured:
# each one built and sent for every packet, site names included. Give it what the configuration asks for.
patch_one log/observable.go 'platformWriters := l.loadPlatformWriters()
	if level > l.level && len(platformWriters) == 0 && !l.needObservable {' 'if level > l.level && !l.needObservable {'
patch_one log/observable.go 'if len(platformWriters) > 0 {' 'if len(platformWriters) > 0 && level <= f.level {'

# Upstream writes the whole configuration, keys included, to a plain file beside the app's data on every start.
# The app keeps its secrets encrypted: write nothing.
patch_one experimental/libbox/log.go 'snapshotPath := configSnapshotPath()
	os.WriteFile(snapshotPath, []byte(configContent), 0o666)
	chownReport(snapshotPath)' '_ = configContent // The configuration holds keys: it is not written anywhere.'

# One function of the phone's own: compiling its block list with the core's own writer.
cp "$REPO/crates/xtask/scripts/android-core-ruleset.go" experimental/libbox/dnet_ruleset.go

# madvdontneed: memory the core is done with leaves the app's account at once, not only when the phone runs short.
gomobile bind -o "$(native "$WORK/out/libbox.aar")" -target android/arm64,android/amd64 -androidapi 29 \
  -javapkg=io.nekohasekai -libname=box -trimpath -buildvcs=false \
  -ldflags "-X github.com/sagernet/sing-box/constant.Version=1.14.4 -X runtime.godebugDefault=multipathtcp=0,tlssha1=1,madvdontneed=1 -checklinkname=0 -s -w -buildid=" \
  -tags with_gvisor,with_quic,with_wireguard,with_utls,with_low_memory,badlinkname,tfogo_checklinkname0 \
  ./experimental/libbox

git checkout -q -- go.mod go.sum log/observable.go experimental/libbox/log.go
rm -f experimental/libbox/dnet_ruleset.go
mkdir -p "$REPO/apps/dnet-android/app/libs"
cp "$WORK/out/libbox.aar" "$REPO/apps/dnet-android/app/libs/libbox.aar"
echo "built $REPO/apps/dnet-android/app/libs/libbox.aar"
