# NetPassport probe

Run `./scripts/dev.ps1 -Action Up` to build and start the clean probe with
Postgres and Redis. Compose publishes the probe on localhost. Get the port
list, expected certificate fingerprint, and DNS records from
`http://127.0.0.1:18000/v1/probe/config`.

TCP and UDP echo return the bytes they receive. Send an HTTP POST to
`/v1/probe/echo` with a `Content-Length` header and a body of up to 1 MiB.
The response contains the byte count as `{"size": 1400}`. The HTTP endpoints
are also available over TLS. UDP port 53 answers DNS questions for the
published records and echoes other datagrams. Unknown names return NXDOMAIN.
Apart from DNS questions, the probe ignores datagrams whose source port is below
1024 or is one of its own UDP ports. Clients send from higher ports, and a forged
source port could otherwise make two services echo each other without end.
The captive-portal check uses `GET /v1/probe/captive`, which returns an empty
HTTP 204 with the expected probe marker in `X-NetPassport-Probe`.
`GET /v1/probe/asn` returns the observed network's ASN number, name, and
registry country. It uses the resolver from `/etc/resolv.conf` or a numeric
address supplied in `PROBE_ASN_RESOLVER`. See [privacy details](PRIVACY.md).
UDP 443 also responds to the client's QUIC Version Negotiation request.
UDP 3478 also responds to a STUN Binding request. The remaining datagrams
on those ports still use the echo service.
[QUIC Version Negotiation](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.1)
[STUN Binding](https://www.rfc-editor.org/rfc/rfc8489.html#section-6.3)

## Configuration

Start a local instance with `python -m probe` from the repo root. It defaults
to a loopback bind and uses the configured logical ports plus the offset.
Set `PROBE_PORT_OFFSET=10000` to use unprivileged ports. The Compose service
uses that offset and binds to all container interfaces.

| Variable | Default |
| --- | --- |
| `PROBE_HOST` | `127.0.0.1` |
| `PROBE_PORT_OFFSET` | `0` |
| `PROBE_TCP_PORTS` | `22,25,80,443,465,587,993,8080` |
| `PROBE_UDP_PORTS` | `53,443,3478,5000` |
| `PROBE_DNS_PORT` | `53` |
| `PROBE_DNS_ZONE` | `netpassport.test` |
| `PROBE_HTTP_PORT` | `8000` |
| `PROBE_TLS_PORT` | `8443` |
| `PROBE_CHAOS` | `{}` |

Use logical port numbers in the `PROBE_CHAOS` JSON, before applying the
offset. For example, `{"tcp:22":{"mode":"refuse"},"udp:443":{"drop_pct":100}}`
resets TCP connections to SSH's probe port and drops all UDP datagrams to
QUIC's probe port.

- `refuse` resets accepted TCP connections on an echo, HTTP, or TLS listener.
- `blackhole` accepts TCP connections and stays silent, or drops every
  datagram for a UDP or DNS target.
- `delay_ms` delays processing on the selected target.
- `drop_pct` sets the probability of dropping each datagram on a UDP or DNS target.
- `wrong_cert` serves the alternate certificate for the `tls` target.
- `dns_tamper` changes the wire answer for known records on the `dns` target.

The configuration endpoint continues to publish the expected certificate
fingerprint and DNS answers when their chaos modes are active. Both
self-signed certificates and their keys are public probe fixtures for
fingerprint comparison.

Phase 1 integration tests start an isolated Compose `probe-chaos` service
with the test profile and remove it after the tests. The normal probe
continues listening on its own ports.
