# Deploy an owned NetPassport probe

Use a Linux VPS with Docker. The probe needs its own reachable IP address
with the diagnostic ports free. Run it only for clients you control or
authorize. Restrict the cloud firewall to the source ranges of your trial
networks, especially the UDP listeners. Enable ICMP echo and time-exceeded
traffic for Windows path MTU and traceroute measurements where supported.

| Traffic | Inbound destination ports |
| --- | --- |
| TCP echo | 22, 25, 80, 443, 465, 587, 993, 8080 |
| UDP echo, DNS, QUIC and STUN | 53, 443, 3478, 5000 |
| HTTP configuration and echo | 8000 |
| TLS fingerprint check | 8443 |

Check for port conflicts before starting, particularly management SSH on
TCP 22. Keep a separate management address or port and confirm you can reach
it before binding the probe. Some providers block TCP 25 or other SMTP ports.
A provider-side block can look like a restriction on the scanned network.
[DigitalOcean's documented SMTP restrictions](https://docs.digitalocean.com/products/droplets/details/limits/)

From your checkout on the VPS, set `PROBE_BIND` to the dedicated local address
that receives your test traffic. If the provider maps a public address to a
private interface, use the corresponding local interface address. Publish
the same port numbers the probe advertises. The Compose development offset
uses different destination ports and is suitable for local integration tests.

```bash
export PROBE_BIND=10.0.0.20  # replace with the VPS interface address
docker build -t netpassport-probe:local ./probe
docker volume create netpassport-probe-salt
docker run -d --name netpassport-probe --restart unless-stopped \
  --sysctl net.ipv4.ip_unprivileged_port_start=0 \
  -e PROBE_HOST=0.0.0.0 \
  -e PROBE_NETWORK_SALT_FILE=/var/lib/netpassport/network-salt \
  -v netpassport-probe-salt:/var/lib/netpassport \
  -p "$PROBE_BIND:22:22" -p "$PROBE_BIND:25:25" \
  -p "$PROBE_BIND:80:80" -p "$PROBE_BIND:443:443" \
  -p "$PROBE_BIND:465:465" -p "$PROBE_BIND:587:587" \
  -p "$PROBE_BIND:993:993" -p "$PROBE_BIND:8080:8080" \
  -p "$PROBE_BIND:53:53/udp" -p "$PROBE_BIND:443:443/udp" \
  -p "$PROBE_BIND:3478:3478/udp" -p "$PROBE_BIND:5000:5000/udp" \
  -p "$PROBE_BIND:8000:8000" -p "$PROBE_BIND:8443:8443" \
  netpassport-probe:local
```

From an allowed client, request `http://<probe-host>:8000/healthz` and
`/v1/probe/config`, then run `netpassport scan --probe <probe-host> --config-port 8000`.
Preserve the salt volume across rebuilds. For multiple probes in a single
deployment, supply the same secret 64-character hexadecimal
`NETPASSPORT_NETWORK_SALT`. Keep the probe TLS fixture separate from any
certificate used to secure dashboard or API traffic.

## Backend and dashboard

The bundled Compose stack binds the API, dashboard and data services to
localhost. For a remote deployment, set `NETPASSPORT_POSTGRES_PASSWORD` and
`NETPASSPORT_RATE_SECRET` to different randomly generated hex strings before
initializing the volumes. Use the [local startup commands](../README.md#start-the-local-demo)
to build and verify the stack. The synthetic seed is optional for deployment.

For a hosted public dashboard, serve the built `web/dist` files through your
HTTPS reverse proxy with SPA fallback and proxy `/v1/` to the API. Keep
Postgres and Redis private. If the browser uses a separate API origin,
configure `NETPASSPORT_CORS_ORIGINS` as a comma-separated list of exact
dashboard origins, including any non-default ports. The bundled dashboard
uses same-origin `/v1/` requests. Use the public HTTPS API origin for the
client's `--api` option when uploading remotely. Keep the API rate limiter in
mind when proxying traffic. It uses the direct peer observed by the API, so
traffic through one proxy can share a rate-limit bucket.

`GET /livez` checks the API process. `GET /healthz` checks its Postgres and
Redis connections. The probe provides `/healthz` and its own configuration
endpoint. The worker health check requires a recent successful queue-loop
heartbeat. `docker compose ps` displays container health.

API request logs are JSON and contain the generated request ID, route template,
method, status, and duration. Use the `X-Request-ID` response header to find
the relevant log entry. Uploads are limited to 64 KiB and have a 10-second
body-read deadline. Probe HTTP echo accepts up to 1 MiB.
