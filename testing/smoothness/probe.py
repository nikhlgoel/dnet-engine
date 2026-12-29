"""What a call, a shared screen and a download feel through one proxy port. Runs in the lab's client container.

Usage: probe.py <target-ip> <socks-port> [seconds]. Prints one line of JSON.

The voice and video streams are paced UDP echoes, so "loss" and "delay" count the round trip. A real call also hides a
little loss; what it cannot hide is a long gap, which is why the longest one is reported.
"""

import json
import socket
import struct
import sys
import threading
import time

ECHO_PORT = 7
SOURCE_PORT = 8000
PROXY = "127.0.0.1"
# (name, payload bytes, packets a second)
VOICE = ("voice", 160, 50)
VIDEO = ("video", 1200, 220)


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        more = sock.recv(n - len(data))
        if not more:
            raise OSError("closed")
        data += more
    return data


def socks(port, command, host, host_port):
    """Open a SOCKS5 session; returns the control connection and the address it answered with."""
    conn = socket.create_connection((PROXY, port), timeout=10)
    conn.sendall(b"\x05\x01\x00")
    recv_exact(conn, 2)
    conn.sendall(b"\x05" + bytes([command]) + b"\x00\x01" + socket.inet_aton(host) + struct.pack(">H", host_port))
    head = recv_exact(conn, 4)
    if head[1] != 0:
        raise OSError(f"socks refused: {head[1]}")
    size = {1: 4, 4: 16}.get(head[3]) or recv_exact(conn, 1)[0]
    address = recv_exact(conn, size)
    bound = struct.unpack(">H", recv_exact(conn, 2))[0]
    return conn, (socket.inet_ntoa(address) if head[3] == 1 else PROXY, bound)


def stream(target, port, size, rate, seconds):
    """Send `rate` packets of `size` bytes a second and time their echoes."""
    control, relay = socks(port, 3, "0.0.0.0", 0)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    udp.settimeout(0.2)
    relay = (PROXY, relay[1])
    header = b"\x00\x00\x00\x01" + socket.inet_aton(target) + struct.pack(">H", ECHO_PORT)
    delays, arrivals, stop = {}, [], threading.Event()

    def receive():
        while not stop.is_set():
            try:
                data = udp.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            now = time.perf_counter()
            body = data[10:]
            if len(body) >= 12:
                seq, sent = struct.unpack(">Id", body[:12])
                delays[seq] = (now - sent) * 1000
                arrivals.append(now)

    reader = threading.Thread(target=receive, daemon=True)
    reader.start()
    total, start = int(rate * seconds), time.perf_counter()
    for seq in range(total):
        wait = start + seq / rate - time.perf_counter()
        if wait > 0:
            time.sleep(wait)
        body = struct.pack(">Id", seq, time.perf_counter()).ljust(size, b"v")
        udp.sendto(header + body, relay)
    time.sleep(1.5)
    stop.set()
    reader.join()
    udp.close()
    control.close()

    ordered = sorted(delays.values())

    def percentile(p):
        return round(ordered[min(len(ordered) - 1, int(p * len(ordered)))], 1) if ordered else None

    gaps = [b - a for a, b in zip(arrivals, arrivals[1:])]
    median = percentile(0.5)
    late = sum(1 for d in ordered if median is not None and d > median + 100)
    # The same without the first two seconds: what goes on happening, apart from what only happens as a stream starts.
    settled = sorted(delay for seq, delay in delays.items() if seq >= 2 * rate)
    return {
        "settled_p99_ms": round(settled[int(0.99 * len(settled))], 1) if settled else None,
        "settled_loss_pct": round(100 * (1 - len(settled) / max(1, total - 2 * rate)), 2),
        "loss_pct": round(100 * (1 - len(delays) / total), 2),
        "p50_ms": median,
        "p99_ms": percentile(0.99),
        # Lost, or too late for a jitter buffer to use: what is actually heard as a crack or seen as a stutter.
        "unusable_pct": round(100 * (total - len(delays) + late) / total, 2),
        "worst_gap_ms": round(max(gaps) * 1000) if gaps else None,
    }


def download(target, port, seconds, streams):
    """Mbit/s of `streams` downloads at once."""
    counts = [0] * streams
    deadline = time.perf_counter() + seconds

    def one(index):
        try:
            conn, _ = socks(port, 1, target, SOURCE_PORT)
            conn.settimeout(2)
            while time.perf_counter() < deadline:
                try:
                    data = conn.recv(65536)
                except socket.timeout:
                    continue
                if not data:
                    break
                counts[index] += len(data)
            conn.close()
        except OSError:
            pass

    threads = [threading.Thread(target=one, args=(i,), daemon=True) for i in range(streams)]
    began = time.perf_counter()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(seconds + 15)
    return round(sum(counts) * 8 / (time.perf_counter() - began) / 1e6, 2)


def main():
    target, port = sys.argv[1], int(sys.argv[2])
    seconds = float(sys.argv[3]) if len(sys.argv) > 3 else 12
    out = {}
    # A warm-up, so a method's handshake is not counted as loss.
    try:
        stream(target, port, 160, 20, 1)
        out["voice"] = stream(target, port, VOICE[1], VOICE[2], seconds)
        out["video"] = stream(target, port, VIDEO[1], VIDEO[2], seconds)
        out["down_1"] = download(target, port, seconds, 1)
        out["down_4"] = download(target, port, seconds, 4)
        busy = {}
        loader = threading.Thread(target=lambda: busy.update(mbps=download(target, port, seconds + 2, 2)), daemon=True)
        loader.start()
        time.sleep(1)
        out["voice_busy"] = stream(target, port, VOICE[1], VOICE[2], seconds)
        loader.join()
    except OSError as error:
        out["error"] = str(error)
    print(json.dumps(out))


if __name__ == "__main__":
    main()
