"""The far end of the smoothness lab: a UDP echo, a TCP byte source, and a TLS server for REALITY to imitate.

Lab only. Runs in its own container; nothing here leaves the lab's Docker networks.
"""

import socket
import ssl
import subprocess
import threading

ECHO_PORT = 7
SOURCE_PORT = 8000
TLS_PORT = 443
CHUNK = b"\0" * 65536


def echo():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    sock.bind(("0.0.0.0", ECHO_PORT))
    while True:
        data, peer = sock.recvfrom(65535)
        sock.sendto(data, peer)


def send_until_closed(conn):
    """Bytes for as long as the reader keeps the connection: a download that never ends first."""
    try:
        while True:
            conn.sendall(CHUNK)
    except OSError:
        pass
    finally:
        conn.close()


def serve_tcp(port, handler):
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(64)
    while True:
        conn, _ = server.accept()
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


def tls_site():
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-days", "2", "-subj", "/CN=site.lab", "-keyout", "/tmp/site.key", "-out", "/tmp/site.crt"],
        check=True, capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain("/tmp/site.crt", "/tmp/site.key")
    context.set_alpn_protocols(["h2", "http/1.1"])

    def handle(conn):
        try:
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1024)
        except OSError:
            pass

    serve_tcp(TLS_PORT, handle)


if __name__ == "__main__":
    threading.Thread(target=echo, daemon=True).start()
    threading.Thread(target=tls_site, daemon=True).start()
    serve_tcp(SOURCE_PORT, send_until_closed)
