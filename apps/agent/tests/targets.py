"""Controlled, local test targets (no third-party infrastructure is ever contacted).

* ``LocalDns``: authoritative-only UDP DNS server on 127.0.0.1 answering from a dict.
* ``WebTarget``: HTTP + HTTPS servers bound to a dedicated local address (default
  10.99.0.10, a loopback alias created for the tests) with configurable behaviour.
* ``listen``: plain TCP listeners (for the Nmap connect scan).
"""

from __future__ import annotations

import datetime as dt
import http.server
import ipaddress
import os
import socket
import ssl
import subprocess
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass, field

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

TARGET_IP = os.environ.get("CA_TEST_TARGET_IP", "10.99.0.10")


def ensure_target_ip() -> str | None:
    """Return None if TARGET_IP is usable, else the reason it is not."""
    s = socket.socket()
    try:
        s.bind((TARGET_IP, 0))
        return None
    except OSError:
        pass
    finally:
        s.close()
    try:
        subprocess.run(
            ["ip", "addr", "add", f"{TARGET_IP}/32", "dev", "lo"],
            check=True,
            capture_output=True,
            timeout=10,
        )
        return None
    except (OSError, subprocess.SubprocessError) as exc:
        return f"cannot use test address {TARGET_IP}: {exc}"


class LocalDns:
    """records: {name: {"A": [...], "TXT": [...], ...}} — names without trailing dot."""

    def __init__(self, records: dict[str, dict[str, list[str]]]) -> None:
        self.records = records
        self.queries: list[tuple[str, str]] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> LocalDns:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self.sock.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            try:
                query = dns.message.from_wire(data)
            except Exception:  # noqa: S112
                continue
            resp = dns.message.make_response(query)
            q = query.question[0]
            name = q.name.to_text().rstrip(".").lower()
            rdtype = dns.rdatatype.to_text(q.rdtype)
            self.queries.append((name, rdtype))
            entry = self.records.get(name)
            if entry is None:
                resp.set_rcode(dns.rcode.NXDOMAIN)
            else:
                values = entry.get(rdtype, [])
                if values:
                    resp.answer.append(dns.rrset.from_text_list(q.name, 60, "IN", rdtype, values))
            self.sock.sendto(resp.to_wire(), addr)


def self_signed(
    hostnames: list[str], *, days: int = 90, rsa_bits: int | None = None, expired: bool = False
) -> tuple[str, str]:
    key = (
        rsa.generate_private_key(65537, rsa_bits)
        if rsa_bits
        else ec.generate_private_key(ec.SECP256R1())
    )
    now = dt.datetime.now(dt.UTC)
    start = now - dt.timedelta(days=400 if expired else 1)
    end = now - dt.timedelta(days=5) if expired else now + dt.timedelta(days=days)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostnames[0])])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hostnames]), False)
        .sign(key, hashes.SHA256())
    )
    d = tempfile.mkdtemp(prefix="ca-target-")
    cert_path, key_path = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as fh:
        fh.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


Route = Callable[[http.server.BaseHTTPRequestHandler], tuple[int, dict[str, str]]]


@dataclass
class WebTarget:
    ip: str = TARGET_IP
    http_routes: dict[str, Route] = field(default_factory=dict)
    https_routes: dict[str, Route] = field(default_factory=dict)
    cert: tuple[str, str] | None = None
    requests: list[tuple[str, str, str]] = field(default_factory=list)  # scheme, host, path
    http_port: int = 0
    https_port: int = 0

    def _handler(self, scheme: str, routes: dict[str, Route]) -> type:
        target = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                target.requests.append((scheme, self.headers.get("Host", ""), self.path))
                route = routes.get(self.path)
                status, headers = route(self) if route else (404, {})
                self.send_response(status)
                for k, v in headers.items():
                    for value in v.split("\n"):
                        self.send_header(k, value)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        return Handler

    def start(self) -> WebTarget:
        h = http.server.ThreadingHTTPServer(
            (self.ip, self.http_port), self._handler("http", self.http_routes)
        )
        self.http_port = h.server_address[1]
        threading.Thread(target=h.serve_forever, daemon=True).start()
        self._servers = [h]
        if self.cert:
            s = http.server.ThreadingHTTPServer(
                (self.ip, self.https_port), self._handler("https", self.https_routes)
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*self.cert)
            s.socket = ctx.wrap_socket(s.socket, server_side=True)
            self.https_port = s.server_address[1]
            threading.Thread(target=s.serve_forever, daemon=True).start()
            self._servers.append(s)
        return self

    def stop(self) -> None:
        for s in self._servers:
            s.shutdown()
            s.server_close()


def listen(ip: str, port: int) -> socket.socket:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port))
    s.listen(16)

    def accept() -> None:
        while True:
            try:
                c, _ = s.accept()
                c.close()
            except OSError:
                return

    threading.Thread(target=accept, daemon=True).start()
    return s


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
