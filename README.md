# NetPassport

NetPassport checks what works on the network your Windows device is using.
The CLI prints plain verdicts for Git over SSH, email, video calls, exam
portals, and web browsing. With consent, you can upload a scan for a
shareable report and compare results with other users on the same network.

## Start the local demo

From a fresh clone, open PowerShell 7 in the repo root. You need Docker with
Compose 2.24.4 or later, running Linux containers. The dashboard, API,
probe, queue, and database start in Docker.

<!-- verify-quickstart -->
```powershell
./scripts/dev.ps1 -Action Up
if ($LASTEXITCODE -ne 0) { throw 'Compose could not start.' }
./scripts/dev.ps1 -Action Verify
if ($LASTEXITCODE -ne 0) { throw 'A service is unhealthy.' }
docker compose exec -T api python -m netpassport_server.seed
if ($LASTEXITCODE -ne 0) { throw 'The demo reports could not be seeded.' }
```

Open the [local dashboard](http://127.0.0.1:5173/). The seed command prints
three slugs. Open `/reports/<slug>` in the dashboard to see the scan details.
The demo uses synthetic measurements. Running the seed again returns the
same reports.

![A seeded NetPassport report showing the network score and application verdicts](docs/screenshots/report.png)

![The Zoom lookup showing a crowd verdict and the number of scans](docs/screenshots/zoom-lookup.png)

## Run a scan on Windows 11

Install Python 3.12, then run these commands from the repo root. Windows
administrator privileges are unnecessary for the client.

```powershell
py -3.12 -m venv .venv
./.venv/Scripts/python.exe -m pip install -e ./client
./.venv/Scripts/netpassport.exe scan --probe localhost
```

Add `--upload` to see the exact payload and decide whether to submit it to
the local API. The report slug in the printed API link also opens in the
dashboard. Use `history` to see saved scans and links, and `delete <scan-id>` to
permanently delete a report you uploaded.

To scan a real network, point the client at your own deployed probe and at the
API deployed with it, so you measure the path out of that network:

```powershell
./.venv/Scripts/netpassport.exe scan --probe probe.example.net --api https://app.example.net
```

The API tells the client which ports and TLS certificate to expect, so a remote
probe needs both options. See the [deployment guide](docs/DEPLOY.md).

## Development

Use a Python 3.12 environment and Node.js 24. From PowerShell:

```powershell
python -m pip install --upgrade pip
python -m pip install --group dev
python -m pip install -e ./client -e ./server
npm --prefix web ci
npm --prefix web exec -- playwright install chromium
./scripts/gate.ps1 -Phase 9
```

Run `./scripts/dev.ps1 -Action Down` to stop the local services and keep your
data. See the [deployment guide](docs/DEPLOY.md), [architecture](docs/ARCHITECTURE.md),
[scan checks](docs/SYLLABUS_MAPPING.md), [scoring](docs/SCORING.md), and
[privacy policy](docs/PRIVACY.md).

## Limitations

- Verdicts are estimated from the path to your own probe, not real app sessions.
- The TLS check detects interception by untrusted certificates but cannot detect
  interception by a root CA already installed on the device.
- NAT type is not implemented.
- The Wi-Fi check needs Windows location permission.
