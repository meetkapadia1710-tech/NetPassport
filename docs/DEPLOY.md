# Deploy NetPassport on two hosts

NetPassport separates the **probe VPS** (`probe.example.net`) from the **app host**
(`app.example.net`):

- **Probe VPS (`probe.example.net`)** runs only the `probe` service using
  `docker-compose.yml` with the `compose.production.yml` override. Because the
  probe binds TCP `22`, `80`, and `443` directly (plus `8443` for its pinned
  self-signed TLS diagnostic fixture), it cannot share port `443` with a public
  web reverse proxy.
- **App host (`app.example.net`)** runs `postgres`, `redis`, `migrate`, `api`,
  `worker`, `web`, and `caddy` using `docker-compose.app.yml`. Postgres, Redis,
  the API, and the web preview container stay private on the Docker network. Only
  Caddy publishes TCP `80` and `443`, provisions a valid TLS certificate
  automatically, routes `/v1/*`, `/healthz`, and `/livez` to the API, and serves
  the dashboard SPA on `https://app.example.net`.

Use Docker Engine with Compose 2.24.4 or later on both Linux hosts.

## 1. Probe VPS (`probe.example.net`)

Use a dedicated reachable IPv4 address. Allow diagnostic traffic only from
authorized trial networks (and TCP `8000` from the app host if the API queries
`/v1/probe/config`). Use the VPS interface address for the Compose bind, even
when the provider maps a public address to a private interface.

### Free the probe ports and move SSH safely

1. Open the provider's recovery console, keep your current SSH session open,
   and back up the active OpenSSH configuration. Use `sudo ss -lntup` to check
   all the TCP and UDP probe ports in the table below, plus TCP `2222`. TCP and
   UDP `443` are separate listeners.
2. Allow TCP `2222` from your management source in **both** the cloud and host
   firewall. Keep the old SSH rule for TCP `22` during the migration. If SELinux
   enforces SSH port labels, authorize `2222` for `sshd` in the host policy.
3. Start a temporary second listener while the original `sshd` still runs.
   Inspect explicit `ListenAddress` ports first. They can override `-p`. Use a
   copied test configuration with any such addresses adjusted to `2222`, while
   preserving the original host keys and authentication settings. On a systemd
   host with the standard config path and no conflicting explicit addresses:

   ```bash
   sudo /usr/sbin/sshd -t -p 2222
   sudo systemd-run --unit=netpassport-ssh-preflight /usr/sbin/sshd -D -e -p 2222 -o PidFile=/run/netpassport-ssh-preflight.pid
   ```

4. From a second terminal, run `ssh -p 2222 admin@probe.example.net`. Verify the
   host key, complete login, and confirm you have the intended administrative
   access. **Do this before restarting or reloading the primary `sshd`.** Stop
   here if login fails. Use the original session or provider console to
   troubleshoot.
5. Set the primary `sshd` configuration to `Port 2222` and update any explicit
   `ListenAddress` ports or included files. Run `sudo /usr/sbin/sshd -t` and
   check the effective port with `sudo /usr/sbin/sshd -T`. If `ssh.socket` owns
   the listener, update its effective `ListenStream` configuration and use the
   distro's socket restart procedure. Otherwise reload the primary `ssh` or
   `sshd` service. Immediately before switching the primary listener, stop the
   temporary unit with `sudo systemctl stop netpassport-ssh-preflight` so it
   releases `2222`. Keep the original session and recovery console available.
6. Authenticate again on `2222`, then use `ss` to confirm TCP `22` is unbound.
   Replace the old TCP `22` management firewall rule with the restricted probe
   rule only after the primary listener works. If the switch fails, use the
   console to restore the old configuration and TCP `22` listener.

[OpenSSH sshd options and configuration validation](https://man.openbsd.org/sshd)

### Probe VPS firewall

| Port | Protocol | Purpose and allowed sources |
| --- | --- | --- |
| 2222 | TCP | SSH administration, management sources only |
| 22, 25, 80, 443, 465, 587, 993, 8080 | TCP | Probe echo, authorized trial networks only |
| 53, 443, 3478, 5000 | UDP | Probe echo, DNS, QUIC, and STUN, authorized trial networks only |
| 8000 | TCP | Probe HTTP configuration and echo, authorized trial networks and app host |
| 8443 | TCP | Probe TLS fingerprint, authorized trial networks only |
| Echo and time exceeded | ICMP | Path MTU and traceroute where supported |

### Start the probe

Run from the checkout on the probe VPS. Keep `.env` private, back up the shared
deployment salt, and reuse the same `NETPASSPORT_NETWORK_SALT` across every
probe in a deployment so crowd groups stay consistent.

```bash
umask 077
test ! -e .env || { printf '%s\n' 'Existing .env. Preserve its secrets.' >&2; exit 1; }
{
  printf 'NETPASSPORT_PROBE_BIND=%s\n' '10.0.0.20' # replace with probe VPS IPv4 interface
  printf 'NETPASSPORT_NETWORK_SALT=%s\n' "$(openssl rand -hex 32)"
} > .env
docker compose -p netpassport-probe -f docker-compose.yml -f compose.production.yml config --quiet
docker compose -p netpassport-probe -f docker-compose.yml -f compose.production.yml up -d --build --wait
docker compose -p netpassport-probe -f docker-compose.yml -f compose.production.yml ps
```

`compose.production.yml` builds the `production` probe image target (without the
`probe/certs/` test fixtures), sets `NETPASSPORT_ENV=production`, and assigns
the non-probe services to the `app` profile so only `probe` starts on the
probe VPS. On first start, the probe generates a fresh private key and
self-signed certificate inside the `probe-salt` Docker volume
(`/var/lib/netpassport/probe-tls.key` and `/var/lib/netpassport/probe-tls.pem`),
publishes that certificate's SHA-256 fingerprint at `/v1/probe/config`, and
refuses to start if a committed fixture certificate is detected.

### Save the probe certificate fingerprint

On the probe VPS, print the SHA-256 fingerprint of the certificate it generated:

```bash
docker compose -p netpassport-probe -f docker-compose.yml -f compose.production.yml exec -T probe openssl x509 -in /var/lib/netpassport/probe-tls.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':'
```

Copy the result over an authenticated channel, such as your SSH session. The app
host needs it in the next section, and the Windows operator needs it to verify
the deployment.

## 2. App host (`app.example.net`)

Point DNS (`A`/`AAAA`) for `app.example.net` to the app host before starting
Caddy so automatic Let's Encrypt TLS issuance succeeds.

### App host firewall

| Port | Protocol | Purpose and allowed sources |
| --- | --- | --- |
| 22 (or 2222) | TCP | SSH administration, management sources only |
| 80 | TCP | ACME HTTP-01 challenge and HTTP-to-HTTPS redirect, public |
| 443 | TCP | Public HTTPS dashboard and API (`https://app.example.net`) |
| 5432, 6379, 8000, 5173 | TCP | Private backend services. Do not publish or open publicly |

### Start the app stack

Run from the checkout on the app host. Generate independent secrets once and use
a fresh Compose project for the initial database start (existing Postgres
volumes keep their initialized password).

```bash
umask 077
test ! -e .env || { printf '%s\n' 'Existing .env. Preserve its secrets.' >&2; exit 1; }
{
  printf 'NETPASSPORT_APP_HOST=%s\n' 'app.example.net'
  printf 'NETPASSPORT_PROBE_URL=%s\n' 'http://probe.example.net:8000'
  printf 'NETPASSPORT_PROBE_FINGERPRINT=%s\n' '<64 hex characters>' # from the probe VPS
  for key in POSTGRES_PASSWORD REDIS_PASSWORD RATE_SECRET; do
    secret=$(openssl rand -hex 32) || exit 1
    printf 'NETPASSPORT_%s=%s\n' "$key" "$secret"
  done
} > .env
docker compose -p netpassport-app -f docker-compose.app.yml config --quiet
docker compose -p netpassport-app -f docker-compose.app.yml up -d --build --wait
docker compose -p netpassport-app -f docker-compose.app.yml ps
```

The API reads the probe's configuration over plain HTTP, so it compares the
certificate in that configuration with `NETPASSPORT_PROBE_FINGERPRINT`. If they
differ, the API logs `probe_fingerprint_mismatch` and answers
`/v1/probe/config` with 503, and clients report that they could not verify the
certificate. The app stack will not start without a pin. Update it and rerun
`up -d` whenever the probe gets a new certificate, for example after its
`probe-salt` volume is removed. From any computer, confirm the pin is accepted:

```powershell
Invoke-RestMethod -Uri 'https://app.example.net/v1/probe/config'
```

Avoid printing the resolved Compose configuration because it contains secrets.
The migration job exits after applying migrations. Because `https://app.example.net`
serves both the dashboard and `/v1/*` on one origin via Caddy (`deploy/Caddyfile`),
`NETPASSPORT_CORS_ORIGINS` can remain empty unless another web origin queries the
API. Because the API runs with `--no-proxy-headers`, the rate limiter sees
Caddy as its direct peer and shares one bucket across clients; raise
`NETPASSPORT_RATE_LIMIT` in `.env` if your trial crowd exceeds 120 uploads per
minute.

## 3. Verify externally

From Windows on **another network**, use PowerShell and Python 3.12 with the
fingerprint you saved from the probe VPS. Repeat from each trial network whose
firewall rules you want to verify:

```powershell
./scripts/verify-deploy.ps1 -ProbeHost probe.example.net -Fingerprint '<64 hex characters>' -ApiUrl https://app.example.net
```

The verifier checks:

- Probe HTTP configuration on `8000` (and advertised HTTP port), every TCP and
  UDP echo port, UDP DNS answers, and the probe TLS SHA-256 fingerprint pin.
- API HTTPS availability (`GET https://app.example.net/healthz`) with full
  certificate verification.
- End-to-end scan intake over HTTPS (`POST https://app.example.net/v1/scans`
  followed by `GET https://app.example.net/v1/reports/<slug>`).

The `probe/certs/` files in the repository are for local development and tests
only and are excluded from the production probe image. Production probes
generate their own key and self-signed certificate for pin verification, while
Caddy provisions an independent trusted TLS certificate for `app.example.net`.

The client fetches the probe port configuration and expected TLS SHA-256
fingerprint from `https://app.example.net/v1/probe/config` over verified HTTPS
(never from a probe's plain-HTTP endpoint). Plain `http://` probe or API URLs
are allowed only for `localhost` / `127.0.0.1` local development. If fetching or
verifying `/v1/probe/config` from the API fails, `tls_interception` returns
`skip: cannot verify` instead of `ok`.

For an end-to-end CLI scan and upload against the two public hostnames, set the
environment variables or pass `--probe` and `--api`:

```powershell
$env:NETPASSPORT_PROBE_URL = 'probe.example.net'
$env:NETPASSPORT_API_URL = 'https://app.example.net'
netpassport scan --upload --label "Home network"
```

Or pass flags directly:

```powershell
netpassport scan --probe probe.example.net --upload --api https://app.example.net --label "Home network"
```

### Detect a provider-side inbound TCP 25 block

Some providers block inbound TCP 25 independently of your cloud firewall.
Check the provider's policy for your product and IP type. Other SMTP ports
may also be restricted. [DigitalOcean SMTP restrictions](https://docs.digitalocean.com/support/why-is-smtp-blocked/)

1. Confirm Compose published TCP 25 on the expected interface and verify the
   probe responds on that port from the VPS or an authorized private peer.
2. Verify both firewall layers allow TCP 25 from your external test source.
   On Windows, run `Test-NetConnection probe.example.net -Port 25` and compare
   it with another working probe echo port, such as 587 if the provider permits
   it. Repeat from a second external network to rule out the first client's
   outbound SMTP block.
3. While repeating the external test, check for inbound TCP 25 SYNs in VPS
   packet capture or provider flow logs. If other probe traffic arrives but
   these SYNs never reach the VPS, ask the provider to confirm the upstream
   policy. If SYNs reach the VPS, investigate host filtering, port forwarding,
   and the listener before attributing the result to the provider.
