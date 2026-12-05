# Deploy NetPassport on a Linux VPS

Use Docker Engine with Compose 2.24.4 or later and a dedicated reachable IPv4
address. Allow diagnostic traffic only from authorized trial networks. Use the
VPS interface address for the Compose bind, even when the provider maps a
public address to a private interface.

## Free the probe ports and move SSH safely

1. Open the provider's recovery console, keep your current SSH session open,
   and back up the active OpenSSH configuration. Use `sudo ss -lntup` to check
   all the TCP and UDP probe ports in the table below, plus TCP 2222, 18001,
   and 5173. TCP and UDP 443 are separate listeners.
2. Allow TCP 2222 from your management source in **both** the cloud and host
   firewall. Keep the old SSH rule for TCP 22 during the migration. If SELinux
   enforces SSH port labels, authorize 2222 for sshd in the host policy.
3. Start a temporary second listener while the original sshd still runs.
   Inspect explicit `ListenAddress` ports first. They can override `-p`. Use a
   copied test configuration with any such addresses adjusted to 2222, while
   preserving the original host keys and authentication settings. On a systemd
   host with the standard config path and no conflicting explicit addresses:

   ```bash
   sudo /usr/sbin/sshd -t -p 2222
   sudo systemd-run --unit=netpassport-ssh-preflight /usr/sbin/sshd -D -e -p 2222 -o PidFile=/run/netpassport-ssh-preflight.pid
   ```

4. From a second terminal, run `ssh -p 2222 admin@your-vps`. Verify the host key,
   complete login, and confirm you have the intended administrative access.
   **Do this before restarting or reloading the primary sshd.** Stop here if
   login fails. Use the original session or provider console to troubleshoot.
5. Set the primary sshd configuration to `Port 2222` and update any explicit
   `ListenAddress` ports or included files. Run `sudo /usr/sbin/sshd -t` and check
   the effective port with `sudo /usr/sbin/sshd -T`. If `ssh.socket` owns the
   listener, update its effective `ListenStream` configuration and use the
   distro's socket restart procedure. Otherwise reload the primary `ssh` or
   `sshd` service. Immediately before switching the primary listener, stop
   the temporary unit with `sudo systemctl stop netpassport-ssh-preflight` so
   it releases 2222. Keep the original session and recovery console available.
6. Authenticate again on 2222, then use `ss` to confirm TCP 22 is unbound.
   Replace the old TCP 22 management firewall rule with the restricted probe
   rule only after the primary listener works. If the switch fails, use the
   console to restore the old configuration and TCP 22 listener.

[OpenSSH sshd options and configuration validation](https://man.openbsd.org/sshd)

## Cloud firewall

| Port | Protocol | Purpose and allowed sources |
| --- | --- | --- |
| 2222 | TCP | SSH administration, management sources only |
| 22, 25, 80, 443, 465, 587, 993, 8080 | TCP | Probe echo, authorized trial networks only |
| 53, 443, 3478, 5000 | UDP | Probe echo, DNS, QUIC, and STUN, authorized trial networks only |
| 8000 | TCP | Probe HTTP configuration and echo, authorized trial networks only |
| 8443 | TCP | Probe TLS fingerprint, authorized trial networks only |
| 9443 | TCP | Optional public HTTPS dashboard and API through your TLS reverse proxy |
| 18001, 5173 | TCP | Loopback API and dashboard respectively. Keep closed publicly |
| 5432, 6379, 15432, 16379 | TCP | Database and queue. Keep closed publicly |
| Echo and time exceeded | ICMP | Path MTU and traceroute where supported |

Compose publishes only the diagnostic ports on the probe interface. Postgres
and Redis have no host mappings in production. The API listens internally
on 8000 and on host loopback 18001. The dashboard listens on loopback 5173.
Neither uses host TCP 22, 80, or 443. The web preview is for local use. For a
public deployment, serve the built dashboard with an HTTPS reverse proxy
on 9443, enable SPA fallback, and forward `/v1/` to `127.0.0.1:18001`.
Provision a valid TLS certificate independently of the probe fixture.
After Compose starts, export the built assets with
`docker compose -p netpassport-prod -f docker-compose.yml -f compose.production.yml cp web:/app/dist ./netpassport-dist`
and point the HTTPS server at the exported directory.
Configure an explicit CORS origin if serving the API on a separate origin.
The API rate limiter uses its direct peer, so a reverse proxy can share a
rate-limit bucket across clients.

## Start production Compose

Run from the checkout on the VPS. Generate independent secrets once. Keep the
environment file private, back it up securely, and reuse the same deployment
salt across every probe in this deployment. Changing it splits future crowd
groups. Use a new Compose project with fresh volumes for the first production
start. Existing Postgres volumes keep their initialized password.

```bash
umask 077
test ! -e .env || { printf '%s\n' 'Existing .env. Preserve its secrets.' >&2; exit 1; }
{
  printf 'NETPASSPORT_PROBE_BIND=%s\n' '10.0.0.20' # replace with VPS IPv4 interface
  for key in POSTGRES_PASSWORD REDIS_PASSWORD RATE_SECRET NETWORK_SALT; do
    secret=$(openssl rand -hex 32) || exit 1
    printf 'NETPASSPORT_%s=%s\n' "$key" "$secret"
  done
} > .env
docker compose -p netpassport-prod -f docker-compose.yml -f compose.production.yml config --quiet
docker compose -p netpassport-prod -f docker-compose.yml -f compose.production.yml up -d --build --wait
docker compose -p netpassport-prod -f docker-compose.yml -f compose.production.yml ps
```

Avoid printing the resolved Compose configuration because it contains secrets.
The migration job exits after applying migrations. The long-running services
restart unless explicitly stopped.

## Verify externally

From the trusted checkout, obtain the probe certificate's expected SHA-256
fingerprint. Copy it over an authenticated channel to the Windows operator.

```bash
openssl x509 -in probe/certs/probe.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':'
```

From Windows on **another network**, use PowerShell 7 and Python 3.12. Repeat
from each trial network whose firewall rules you want to verify.

```powershell
./scripts/verify-deploy.ps1 -ProbeHost probe.example.net -Fingerprint '<64 hex characters>'
```

The verifier fetches the probe inventory, checks TCP and UDP echoes, compares
the live TLS fingerprint to the trusted value, and exits 1 on any failed row.
The bundled certificate and key are public diagnostic fixtures. A matching
pin confirms the fixture presented by the listener. Use a separate trusted
certificate for the HTTPS dashboard and API.
For an end-to-end scan, use `netpassport scan --probe probe.example.net --config-port 8000`.
For uploads to a public dashboard endpoint, pass the configured HTTPS URL,
including 9443, via `--api` and review the consent preview.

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
