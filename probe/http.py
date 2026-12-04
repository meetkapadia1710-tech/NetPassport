import asyncio
import json

from probe.asn import AsnLookup, client_prefix
from probe.network_group import crowd_key

BODY_LIMIT = 1_048_576


async def respond(
    writer: asyncio.StreamWriter, status: str, payload: dict[str, object]
) -> None:
    body = json.dumps(payload).encode("utf-8")
    headers = (
        f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
        "Cache-Control: no-store\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    )
    writer.write(headers.encode("ascii") + body)
    await writer.drain()


async def serve_http(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    metadata: dict[str, object],
    asn_lookup: AsnLookup,
    network_salt: bytes,
) -> None:
    try:
        async with asyncio.timeout(10):
            headers = await reader.readuntil(b"\r\n\r\n")
            method, path, version = headers.split(b"\r\n", 1)[0].split()
            if version not in {b"HTTP/1.0", b"HTTP/1.1"}:
                raise ValueError("Unsupported HTTP version")
            if (method, path) == (b"GET", b"/healthz"):
                await respond(writer, "200 OK", {"status": "ok"})
                return
            if (method, path) == (b"GET", b"/v1/probe/config"):
                await respond(writer, "200 OK", metadata)
                return
            if (method, path) == (b"GET", b"/v1/probe/asn"):
                peer = writer.get_extra_info("peername")
                prefix = client_prefix(peer[0]) if isinstance(peer, tuple) else None
                result = await asn_lookup.lookup(prefix)
                await respond(
                    writer,
                    "200 OK",
                    {
                        "asn": result.asn if result else "unknown",
                        "asn_name": result.asn_name if result else None,
                        "country": result.country if result else None,
                    },
                )
                return
            if (method, path) == (b"GET", b"/v1/probe/network-key"):
                peer = writer.get_extra_info("peername")
                prefix = (
                    client_prefix(peer[0], public_only=False)
                    if isinstance(peer, tuple)
                    else None
                )
                public = (
                    client_prefix(str(prefix.network_address))
                    if prefix is not None
                    else None
                )
                result = await asn_lookup.lookup(public)
                key = (
                    crowd_key(network_salt, prefix, result.asn if result else None)
                    if prefix
                    else None
                )
                await respond(writer, "200 OK", {"network_key": key})
                return
            if (method, path) == (b"GET", b"/v1/probe/captive"):
                writer.write(
                    b"HTTP/1.1 204 No Content\r\nX-NetPassport-Probe: captive-v1\r\n"
                    b"Cache-Control: no-store\r\nConnection: close\r\n\r\n"
                )
                await writer.drain()
                return
            if (method, path) != (b"POST", b"/v1/probe/echo"):
                await respond(writer, "404 Not Found", {"error": "unknown endpoint"})
                return

            lengths = []
            for line in headers.split(b"\r\n")[1:-2]:
                name, value = line.split(b":", 1)
                if name.lower() == b"transfer-encoding":
                    raise ValueError("Transfer-Encoding is unsupported")
                if name.lower() == b"content-length":
                    lengths.append(value.strip())
            if len(lengths) != 1 or not lengths[0].isdigit():
                raise ValueError("Expected one Content-Length")
            length = int(lengths[0])
            if length > BODY_LIMIT:
                await respond(
                    writer, "413 Payload Too Large", {"error": "body too large"}
                )
                return
            body = await reader.readexactly(length)
            await respond(writer, "200 OK", {"size": len(body)})
    except (ValueError, asyncio.LimitOverrunError, asyncio.IncompleteReadError):
        await respond(writer, "400 Bad Request", {"error": "invalid request"})
    except TimeoutError:
        await respond(writer, "408 Request Timeout", {"error": "request timed out"})
