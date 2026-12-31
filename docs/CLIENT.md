# NetPassport client

Use Python 3.12 and install the client with `python -m pip install -e ./client`.
With that Python environment active, start the local probe with
`./scripts/dev.ps1 -Action Up`, then run:

```powershell
netpassport scan
```

By default, `--probe` reads `NETPASSPORT_PROBE_URL` and defaults to
`http://127.0.0.1:18000`. Pass a hostname, IP, or loopback `http://` URL via
`--probe` or `NETPASSPORT_PROBE_URL` to scan over a network. Plain `http://`
probe or API URLs are allowed only for `localhost` / `127.0.0.1` development.
When given a hostname or IP without a port, the probe port defaults to 18000
on loopback and 8000 otherwise. Use `--config-port` if your probe is listening
on a different HTTP port.

For a public two-host deployment, configure the two public hostnames separately:

- Probe VPS (`probe.example.net`): set `NETPASSPORT_PROBE_URL=probe.example.net` (or `--probe probe.example.net`).
- App host (`app.example.net`): set `NETPASSPORT_API_URL=https://app.example.net` (or `--api https://app.example.net`).

A remote probe needs both settings. The client stops before scanning if no API
is set for it, or if the API describes a probe on a different HTTP port, because
another probe's ports would make a healthy network look blocked.

The client fetches probe ports and the expected TLS certificate fingerprint
from the API's `/v1/probe/config` endpoint over verified HTTPS (never trusting
a fingerprint read over plain HTTP). If that fetch fails or TLS verification
fails, the `tls_interception` check returns `skip: cannot verify`.

The scan measures UDP quality first, on its own, so the other checks cannot add
latency or jitter to it. The remaining checks run concurrently. The 60-second
budget covers the whole scan, including probe discovery. Report values contain measurements and statuses. The CLI
does not upload the scan. It does not retain gateway addresses, SSIDs, or
MAC addresses in the scan report.

| Module | Measurement |
| --- | --- |
| M1 UDP quality | 50 paced echo packets. Latency is median round-trip time. Jitter is the mean absolute difference between successive received round-trip samples. Packet loss is the percentage of unanswered packets. |
| M1 throughput | A 128 KiB upload to the probe's request-size endpoint. The estimate includes the HTTP exchange. |
| M2 gateway | One ICMP echo to the IPv4 gateway with the lowest metric in the active Windows routing table. |
| M2 captive portal | Expects an empty HTTP 204 response with `X-NetPassport-Probe: captive-v1`. An unexpected response can indicate a portal. Requests go to the configured probe without following redirects. |
| M2 Wi-Fi | Reads the band, channel, and signal when Windows reports a connected WLAN interface. Ethernet, disconnected Wi-Fi, and unavailable location permission yield a skipped check. |
| M3 IPv4 and IPv6 | Tests TCP connectivity to the configured probe's HTTP port for each address family. An unavailable address family yields a skipped check. |
| M3 path MTU | Uses Windows DF ping over IPv4. When replies and fragmentation messages bracket the limit, the likely MTU is the largest successful ping payload plus 28 bytes for IPv4 and ICMP headers. A ping that times out is tried up to three times. Repeated timeouts or the Windows payload cap leave a confirmed lower bound. |
| M3 traceroute | Uses Windows `tracert -d` to the configured probe. The report keeps hop numbers and round-trip times. Unanswered attempts have a null time, and readings such as `<1 ms` are represented by their midpoint. |
| M3 ASN | Gets ASN number, name, and registry country from the configured probe. Uses `unknown` when the lookup is unavailable. See [privacy details](PRIVACY.md). |
| M4 TCP and UDP | Times TCP handshakes and validates echoed bytes on the advertised listeners. A TCP handshake of 300 ms or longer sets a possible retransmit hint based on elapsed time. |
| M5 QUIC and STUN | Checks QUIC Version Negotiation on UDP 443 and a STUN Binding response on UDP 3478. The STUN report includes the mapped address family only. |
| M5 TLS | Compares the probe TLS certificate against the SHA-256 fingerprint fetched from the API (`/v1/probe/config`) over verified HTTPS (or returns `skip: cannot verify` if unavailable). |
| M5 DNS | Compares the probe's A and AAAA answers to the advertised fixtures and checks an unregistered name for NXDOMAIN. |

UDP quality warns at 150 ms median latency, 30 ms jitter, or 2% loss. It
fails at 600 ms median latency, 75 ms jitter, or 10% loss. The report also
shows the status of each metric. The captive portal response uses a header
for its marker because HTTP 204 has an empty response body.
[RFC 9110 §15.3.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.5)

To compare DNS answers with the system resolver (`dns_system`), configure a DNS
zone `<zone>` you control in `PROBE_DNS_ZONE` on the probe and publish these
exact fixture records in your authoritative DNS (with no wildcard `A` record):

- `probe.<zone>` `A` `192.0.2.42`
- `probe.<zone>` `AAAA` `2001:db8::42`
- `echo.<zone>` `A` `198.51.100.42`

Then run `netpassport scan --probe <your-probe> --api <your-api> --dns-zone <zone>`. The client
resolves each of those three records through the OS system resolver and checks
exact equality against the probe's advertised records, then queries a random
unregistered `missing-<12hex>.<zone>` `A` record to verify `NXDOMAIN` (detecting
DNS filtering, modified answers, or wildcard hijacking). Without `--dns-zone`,
`dns_system` skips with `"Resolver filtering was not checked because no DNS test
zone is configured."`.

## Upload and history

```powershell
netpassport scan --probe localhost --upload --label "Home network"
netpassport history
```

The client shows the exact JSON and destination of each upload before asking
for consent. Use `--yes` for unattended uploads with the same preview.
`--api` or `NETPASSPORT_API_URL` selects the backend and defaults to
`http://127.0.0.1:8000`. Successful uploads print a link to the backend report.

To permanently delete a report you uploaded, pass its scan ID from
`netpassport history`:

```powershell
netpassport delete <scan-id>
```

Only the installation that uploaded a report can delete it, because the request
carries a secret derived from the local history file. The backend must be at
least as new as the client. Older backends reject uploads from newer clients.
[Retention and deletion](PRIVACY.md#retention-and-deletion)

When a consented upload encounters a temporary failure, the client retains
it in a local SQLite queue. The next scan with `--upload` for the same backend
shows those queued payloads before asking for consent again. Declining leaves
the earlier entries queued. Use `netpassport history` to see the score,
upload state, and report link for recent scans. `NETPASSPORT_STATE_DIR`
overrides the local history directory.

New uploads use a shared network key by default. Installations reaching
the same probe deployment from the same ASN and masked prefix join the
same crowd group. Use `--private-network-key` to keep scans grouped within
your installation. Previously uploaded scans and previously consented queue
entries keep the keys they already have. [Network key privacy](PRIVACY.md)

With Compose running, open the dashboard at `http://127.0.0.1:5173`.
For a visual report, use `/reports/<slug>` on that address with the slug
from the CLI's report link. Network search and the app lookup use shared scans.
