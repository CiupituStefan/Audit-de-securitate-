"""A mailbox for the browser tests: takes every message and appends it to a file, one JSON
object a line. No relay, no TLS, this machine only.

    python -m tests.fake_smtp <port> <file>
"""

from __future__ import annotations

import asyncio
import json
import sys
from email import message_from_bytes, policy


async def serve(port: int, path: str) -> None:
    open(path, "w", encoding="utf-8").close()

    async def client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        async def say(line: str) -> None:
            writer.write(line.encode() + b"\r\n")
            await writer.drain()

        await say("220 mailbox.test")
        while line := await reader.readline():
            verb = line.split()[0].upper() if line.strip() else b""
            if verb == b"DATA":
                await say("354 go on")
                raw = bytearray()
                while (part := await reader.readline()) not in (b".\r\n", b""):
                    raw += part[1:] if part.startswith(b"..") else part
                msg = message_from_bytes(bytes(raw), policy=policy.default)
                body = msg.get_body()
                kept = {"to": msg["To"], "subject": msg["Subject"]}
                kept["body"] = body.get_content() if body else ""
                with open(path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(kept) + "\n")
                await say("250 kept")
            elif verb == b"QUIT":
                await say("221 bye")
                break
            else:
                await say("250 ok")
        writer.close()

    server = await asyncio.start_server(client, "127.0.0.1", port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(serve(int(sys.argv[1]), sys.argv[2]))
