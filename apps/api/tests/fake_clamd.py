"""A minimal clamd stand-in for tests and local end-to-end runs.

It implements the subset of the clamd TCP protocol the API uses (``zVERSION`` and
``zINSTREAM``) and flags the standard EICAR anti-malware test string. It is **not** an
antivirus: it exists so the quarantine/scan pipeline can be exercised deterministically.
CI also runs the real ClamAV engine (set ``CA_TEST_CLAMD_HOST``/``CA_TEST_CLAMD_PORT``).

Run standalone: ``python tests/fake_clamd.py --port 13311``.
"""

from __future__ import annotations

import argparse
import socketserver
import struct
import threading

ENGINE = "FakeClamd 0.0/0/test-signatures"
# The EICAR test string is split so this file is not itself flagged by scanners.
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class _Handler(socketserver.BaseRequestHandler):
    def _read_command(self) -> bytes:
        buf = b""
        while not buf.endswith(b"\0"):
            chunk = self.request.recv(1)
            if not chunk:
                break
            buf += chunk
        return buf.rstrip(b"\0")

    def handle(self) -> None:
        mode = self.server.mode  # type: ignore[attr-defined]
        command = self._read_command()
        if mode == "drop":
            return
        if command == b"zVERSION":
            self.request.sendall(ENGINE.encode() + b"\0")
            return
        if command != b"zINSTREAM":
            self.request.sendall(b"UNKNOWN COMMAND\0")
            return
        data = b""
        while True:
            header = self._recv_exact(4)
            (size,) = struct.unpack("!I", header)
            if size == 0:
                break
            data += self._recv_exact(size)
        if mode == "garbage":
            self.request.sendall(b"WHATEVER\0")
        elif EICAR in data:
            self.request.sendall(b"stream: Eicar-Test-Signature FOUND\0")
        else:
            self.request.sendall(b"stream: OK\0")

    def _recv_exact(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            chunk = self.request.recv(n - len(out))
            if not chunk:
                raise ConnectionError("client closed")
            out += chunk
        return out


class FakeClamd(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port: int = 0, mode: str = "normal") -> None:
        super().__init__(("127.0.0.1", port), _Handler)
        self.mode = mode

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    def start(self) -> FakeClamd:
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=13311)
    args = parser.parse_args()
    server = FakeClamd(args.port)
    print(f"fake clamd listening on 127.0.0.1:{server.port}", flush=True)
    server.serve_forever()
