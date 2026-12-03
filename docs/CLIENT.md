# NetPassport client

Use Python 3.12 and install the client with `python -m pip install -e ./client`.
With that Python environment active, start the local probe with
`./scripts/dev.ps1 -Action Up`, then run:

```powershell
netpassport scan --probe localhost
```

Pass the hostname or IP of your own probe to scan over a network. The
configuration port defaults to 18000 on loopback and 8000 otherwise. Use
`--config-port` if your probe is listening on a different HTTP port.

The scan runs checks concurrently within a 60-second budget, including
probe discovery. Report values contain measurements and statuses. The CLI
does not upload the scan. It does not retain gateway addresses, SSIDs, or
MAC addresses in the scan report.

| Module | Measurement |
| --- | --- |
| M1 UDP quality | 50 paced echo packets. Latency is median round-trip time. Jitter is the mean absolute difference between successive received round-trip samples. Packet loss is the percentage of unanswered packets. |
| M1 throughput | A 128 KiB upload to the probe's request-size endpoint. The estimate includes the HTTP exchange. |
| M2 gateway | One ICMP echo to the IPv4 gateway with the lowest metric in the active Windows routing table. |
| M2 captive portal | Expects an empty HTTP 204 response with `X-NetPassport-Probe: captive-v1`. An unexpected response can indicate a portal. Requests go to the configured probe without following redirects. |
| M2 Wi-Fi | Reads the band, channel, and signal when Windows reports a connected WLAN interface. Ethernet, disconnected Wi-Fi, and unavailable location permission yield a skipped check. |

UDP quality warns at 150 ms median latency, 30 ms jitter, or 2% loss. It
fails at 600 ms median latency, 75 ms jitter, or 10% loss. The report also
shows the status of each metric. The captive portal response uses a header
for its marker because HTTP 204 has an empty response body.
[RFC 9110 §15.3.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.5)
