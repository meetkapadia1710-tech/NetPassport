# NetPassport deploy-day checklist

Follow these steps in order using your own two public hostnames:
- Probe VPS: `probe.example.net`
- App host (HTTPS dashboard + API): `app.example.net`

Replace `probe.example.net`, `app.example.net`, `10.0.0.20`, and `<user>` with
your actual hostnames, VPS interface IPv4 address, and SSH user.

## 1. DNS setup

Create DNS records before starting Caddy so automatic Let's Encrypt issuance
succeeds on the app host:

- `A` (and optional `AAAA`) for `probe.example.net` -> probe VPS public IP
- `A` (and optional `AAAA`) for `app.example.net` -> app host public IP

Verify propagation from Windows PowerShell:

```powershell
Resolve-DnsName probe.example.net
Resolve-DnsName app.example.net
```

## DNS test zone setup

Optional (required only if you want `dns_system` to test your local OS resolver
for DNS filtering or NXDOMAIN hijacking instead of skipping with `"Resolver
filtering was not checked because no DNS test zone is configured"`).

Choose a dedicated zone you own (for example, `dnstest.example.net`, or a
domain `<domain>` where `probe.<domain>` does not collide with your probe VPS
hostname) and set `PROBE_DNS_ZONE=<zone>` on the probe. Publish these exact
fixture records in that zone:

| Record name | Type | Value | What `dns_system` checks |
| --- | --- | --- | --- |
| `probe.<zone>` | `A` | `192.0.2.42` | Compares the OS resolver's IPv4 answer to the probe's advertised fixture |
| `probe.<zone>` | `AAAA` | `2001:db8::42` | Compares the OS resolver's IPv6 answer to the probe's advertised fixture |
| `echo.<zone>` | `A` | `198.51.100.42` | Verifies a second host in the zone is not filtered or rewritten |
| `missing-<12hex>.<zone>` | (none) | `NXDOMAIN` (no wildcard `A`) | Queries a random unregistered name and fails (`wildcarded_nxdomain`) if a resolver returns an IP |

(For example, if you configure `PROBE_DNS_ZONE=dnstest.example.net`, publish
`probe.dnstest.example.net` `A` `192.0.2.42`, `probe.dnstest.example.net` `AAAA`
`2001:db8::42`, and `echo.dnstest.example.net` `A` `198.51.100.42`, or delegate
`dnstest.example.net` via `NS` to `probe.example.net`. If you configure
`PROBE_DNS_ZONE=<domain>` directly, the checked records are `probe.<domain>`
and `echo.<domain>`.)

Verify the records from PowerShell before scanning with `--dns-zone <zone>`:

```powershell
Resolve-DnsName "probe.<zone>" -Type A
Resolve-DnsName "probe.<zone>" -Type AAAA
Resolve-DnsName "echo.<zone>" -Type A
netpassport scan --dns-zone <zone>
```

## 2. Probe VPS (`probe.example.net`)

### 2a. Move SSH from TCP 22 to TCP 2222 safely

1. Open the cloud provider's recovery console and keep your existing SSH session
   open.
2. Back up `/etc/ssh/sshd_config` and inspect bound ports:

   ```bash
   sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
   sudo ss -lntup
   ```

3. Allow TCP `2222` from your management IP in **both** the cloud firewall and
   host firewall (`ufw`/`nftables`), keeping TCP `22` open until `2222` is
   verified. On SELinux hosts, authorize port `2222` for `sshd`.
4. Start a temporary test `sshd` listener on `2222`:

   ```bash
   sudo /usr/sbin/sshd -t -p 2222
   sudo systemd-run --unit=netpassport-ssh-preflight /usr/sbin/sshd -D -e -p 2222 -o PidFile=/run/netpassport-ssh-preflight.pid
   ```

5. From a **second** terminal, verify login on `2222`:

   ```bash
   ssh -p 2222 <user>@probe.example.net
   ```

6. Only after login on `2222` succeeds, set `Port 2222` in `/etc/ssh/sshd_config`,
   validate, stop the temporary listener, and reload primary `sshd`:

   ```bash
   sudo /usr/sbin/sshd -t
   sudo /usr/sbin/sshd -T | grep -i '^port '
   sudo systemctl stop netpassport-ssh-preflight
   sudo systemctl reload ssh || sudo systemctl reload sshd
   ```

7. Confirm `2222` works in a new SSH session and TCP `22` is unbound (`sudo ss -lntup | grep ':22 '`).

### 2b. Probe VPS firewall table

| Port | Protocol | Purpose and allowed sources |
| --- | --- | --- |
| 2222 | TCP | SSH administration, management sources only |
| 22, 25, 80, 443, 465, 587, 993, 8080 | TCP | Probe echo, authorized trial networks only |
| 53, 443, 3478, 5000 | UDP | Probe echo, DNS, QUIC, and STUN, authorized trial networks only |
| 8000 | TCP | Probe HTTP config and echo, authorized trial networks and app host |
| 8443 | TCP | Probe TLS fingerprint fixture, authorized trial networks only |
| Echo and time exceeded | ICMP | Path MTU and traceroute |

Replace the temporary TCP `22` management rule with the trial-network probe
rule now.

### 2c. Start the probe-only Compose stack

On the probe VPS inside the repo checkout:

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

On first start, the production probe image omits `probe/certs/` test fixtures,
generates a fresh key and self-signed certificate inside the `probe-salt`
volume (`/var/lib/netpassport/probe-tls.key` and
`/var/lib/netpassport/probe-tls.pem`), and refuses to start if any committed
fixture certificate is present.

Print the live production probe's TLS SHA-256 fingerprint on the probe VPS. You
need it for the app host's `.env` and for external verification:

```bash
docker compose -p netpassport-probe -f docker-compose.yml -f compose.production.yml exec -T probe openssl x509 -in /var/lib/netpassport/probe-tls.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':'
```

If you copy `probe-tls.pem` to Windows instead, compute its SHA-256 fingerprint
in PowerShell:

```powershell
$pem = Get-Content -Raw '.\probe-tls.pem'
$b64 = $pem -replace '-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s', ''
$sha = [Security.Cryptography.SHA256]::Create()
($sha.ComputeHash([Convert]::FromBase64String($b64)) | ForEach-Object { $_.ToString('x2') }) -join ''
```

## 3. App host (`app.example.net`)

### 3a. App host firewall table

| Port | Protocol | Purpose and allowed sources |
| --- | --- | --- |
| 22 (or 2222) | TCP | SSH administration, management sources only |
| 80 | TCP | ACME HTTP-01 TLS challenge and HTTP-to-HTTPS redirect, public |
| 443 | TCP | Public HTTPS dashboard and API (`https://app.example.net`), public |
| 5432, 6379, 8000, 5173 | TCP | Private backend services, keep closed publicly |

### 3b. Start the app host Compose stack

On the app host inside the repo checkout:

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

Confirm HTTPS health from a terminal:

```powershell
Invoke-RestMethod -Uri 'https://app.example.net/healthz'
```

Confirm the API accepts the probe's certificate. A 503 here means the
fingerprint in `.env` does not match the probe:

```powershell
Invoke-RestMethod -Uri 'https://app.example.net/v1/probe/config'
```

## 4. Verify externally from another network

From Windows on a **separate network** (not on the VPS), run:

```powershell
./scripts/verify-deploy.ps1 -ProbeHost probe.example.net -Fingerprint '<64 hex characters>' -ApiUrl https://app.example.net
```

Confirm every row prints `PASS`:
- `HTTP config` (`8000`), all 8 `TCP echo` ports, all 4 `UDP echo` ports, `UDP DNS` (`53`), `TLS SHA-256` (`8443`)
- `API health` (`443`) and `API upload` (`443`)

If TCP `25` fails while TCP `587` passes, test from a second external network and
check VPS packet capture for inbound TCP `25` SYNs to distinguish a provider
SMTP block from a host firewall rule.

## 5. Run the 3 real-network demo scans

On your Windows 11 laptop (with Windows location permission enabled if you want
Wi-Fi band/signal populated):

```powershell
$env:NETPASSPORT_PROBE_URL = 'probe.example.net'
$env:NETPASSPORT_API_URL = 'https://app.example.net'
```

1. **Network 1 (e.g., Home network):**

   ```powershell
   netpassport scan --upload --label "Home network"
   ```

   Review the consent preview and approve with `y`. The printed link ends in
   `/v1/reports/<slug>` and opens the raw JSON. For the visual report, remove
   `/v1` from it: `https://app.example.net/reports/<slug>`. Capture a screenshot
   and log the results in `docs/RESULTS_TEMPLATE.md`.

2. **Network 2 (e.g., Campus / Office network):**

   ```powershell
   netpassport scan --upload --label "Campus network"
   ```

   Approve upload, verify the shared report, capture a screenshot, and log it.

3. **Network 3 (e.g., Phone hotspot):**

   ```powershell
   netpassport scan --upload --label "Phone hotspot"
   ```

   Approve upload, verify the shared report, capture a screenshot, and log it.
