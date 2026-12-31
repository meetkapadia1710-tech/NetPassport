# Build log

## Phase 0 · Scaffold and gate

The gate accepts `-Phase 0` or `-All`. Python tests are discovered cumulatively
in each component's `tests/phaseN` directory and the root `tests/phaseN`
directory. Each implemented phase has a smoke script in `scripts/smoke`.

The local sequence uses Python 3.12, Docker Compose, and PowerShell. With a
Python 3.12 interpreter active, install the dev tools using
`python -m pip install --group dev` (pip 25.1 or later), then start the
services with `./scripts/dev.ps1 -Action Up`.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | The injected unit test failed as intended. | Removed the temporary negative-control test after checking the exit code and summary. | Expected failure. Exit 1. Integration and smoke did not run. |
| 2 | None | Ran the phase gate with the permanent tests. | Pass. Exit 0. Five unit tests, two integration tests, and the Compose health smoke passed. |
| 3 | None | Exercised the `-All` entry point from Windows PowerShell. | Pass. Exit 0. All implemented checks passed. |

After the gate, the two integration tests passed in three consecutive runs
against Compose. Both services were healthy at the final status check.

## Phase 1 · Probe server with chaos modes

Baseline: the Phase 0 gate passed before the probe changes.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | Ruff E501 on the unit test's chaos JSON fixture. | Split the JSON into adjacent string literals with the same value. | Fail at Ruff. |
| 2 | Strict mypy found the TLS peer certificate can be absent. | Assert that the handshake returned a certificate before hashing it. | Fail at mypy. |
| 3 | Three clean DNS cases and the DNS tamper test failed. The test decoder used a 10-byte offset for a 12-byte answer header, so it read the length field as part of the address. | Calculate the address offset from the header size and verify the address length. The expected DNS answers are unchanged. | Fail at integration. 24 integration cases passed. |
| 4 | None | Ran the Phase 1 gate after correcting the test decoder. | Pass. 31 cumulative unit cases, 28 cumulative integration cases, and the probe smoke check passed. |

All 26 Phase 1 integration cases passed in three consecutive runs. The
isolated chaos container was removed and the clean probe stayed healthy.

## Phase 2 · Client core and M1/M2

Baseline: the Phase 1 gate passed before the client changes.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | Ruff I001 classified the installable client package as a third-party import. | Added the client source directory to Ruff's first-party roots. | Fail at Ruff. |
| 2 | No gate failures. The smoke result exposed a zero-millisecond median on Windows and HTTP connection fallback inflated the loopback throughput timing. | Moved RTT and throughput timing to the high-resolution performance counter and reused the address that answered probe discovery. | Pass. 58 unit and 31 integration cases passed, along with the CLI smoke check. |
| 3 | None | Ran the gate with the timing and connection changes. | Pass. 58 cumulative unit cases, 31 cumulative integration cases, and the CLI smoke check. The smoke showed a nonzero loopback RTT and skipped Wi-Fi because Windows location permission was unavailable. |

The clean, delayed, and lossy Phase 2 integration cases passed in three
consecutive runs. All temporary quality probe containers were removed.

## Phase 3 · M3 network layer

Baseline: the Phase 2 gate passed before the M3 changes.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | None | Added and tested the M3 path checks and Team Cymru TXT parser. Updated the Phase 2 report inventory assertion to expect the newly requested checks. | Pass. 81 cumulative unit cases, 33 cumulative integration cases, and the M3 smoke check passed. Live ASN resolution is pending the privacy decision. |
| 2 | None | Let the TCP reachability check try all DNS answers in the requested family. Require a timed echo before marking a traceroute destination reached. | Pass. 81 cumulative unit cases, 33 cumulative integration cases, and the M3 smoke check passed. |
| 3 | None | Added the approved prefix-only probe lookup, 24-hour memory cache, and ASN consent preview. Tested real DNS wire encoding with a local stub and checked Compose probe logs for a forwarded test IP. | Pass. 91 cumulative unit cases, 35 cumulative integration cases, and the M3 smoke check with preview passed. |

The two reachability integration cases passed three consecutive runs before
the user approved prefix-only ASN resolution. After the ASN changes, all
four Phase 3 integration cases passed in three consecutive runs.

## Phase 4 · M4/M5 transport and application

Baseline: the Phase 3 gate passed before the M4/M5 changes.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | Ruff I001 in the scan module. | Grouped the resolver import with the other M5 imports. | Fail at Ruff. |
| 2 | Strict mypy assigned both Phase 2 and Phase 4 test files the module name `test_checks`. | Renamed the Phase 4 module to `test_transport_checks`. All tests were retained. | Fail at mypy. |
| 3 | None | Ran the full gate with the new transport/application checks, the rebuilt Compose probe, and Phase 4 smoke script. | Pass. 119 cumulative unit and 41 cumulative integration tests passed, along with the smoke script. |

All six Phase 4 integration cases passed in three consecutive runs. The
clean suite used the Compose probe as a controlled resolver for the system
DNS comparison. The chaos container was removed after each run.

## Phase 5 · Verdict engine and score

Baseline: the Phase 4 gate passed before the verdict changes.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | Strict mypy rejected optional source positions and the trace callback type, flagged a redundant status cast, and found an untyped verdict lookup key in integration. | Narrowed source positions before use, typed the recursive trace callback and app keys, and removed the redundant cast. | Fail at mypy. |
| 2 | None | Ran the cumulative gate and all four CLI chaos scans. | Pass. 169 cumulative unit tests, 42 cumulative integration tests, and four Phase 5 e2e tests passed. Verdict line coverage was 100% (112/112). |

The Phase 5 integration case passed three consecutive runs. The four e2e
cases verified the printed verdicts for SSH refusal, UDP loss, a wrong TLS
certificate, and DNS tampering. The temporary chaos probe was removed.

## Phase 6 · Backend API, queue, worker, and database

Baseline: the Phase 5 gate passed before the backend changes. Approved dependencies
were pinned in `server/pyproject.toml` and installed before the Phase 6 gate.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | Ruff found three import groups split across statements and an overlong database engine call. | Consolidated the imports and wrapped the engine options. | Fail at Ruff. |
| 2 | Strict mypy inferred incompatible nested container types in the traceroute payload fixture. | Typed the fixture as a JSON payload so nested values use the same representation as the upload model. | Fail at mypy. |
| 3 | None | Rebuilt Compose and ran the post-install gate. | Pass. 193 cumulative unit and 50 cumulative integration tests passed, along with the backend smoke script. |

All eight Phase 6 integration cases passed in three consecutive runs. Each
run exercised 50 parallel uploads, verified the five database tables, and
confirmed that another worker could claim and finish a scan after a kill
while the original worker was blocked on its database row.

### Pre-Phase 7 coverage audit

Ran the eight existing pytest functions below directly by node ID against
the local Compose services. All 25 cases passed in 17.87 seconds, including
the parameterized privacy and payload-size cases.

| Requirement | Test | Result |
| --- | --- | --- |
| Rate limit returns HTTP 429 | `tests/phase6/test_backend_integration.py::test_per_ip_rate_limit_returns_429` | Pass |
| Poison message reaches the dead-letter stream | `tests/phase6/test_backend_integration.py::test_poison_message_reaches_dead_letter_after_retries` | Pass |
| Duplicate scan delivery creates no extra rows | `tests/phase6/test_backend_integration.py::test_post_retry_and_duplicate_delivery_are_idempotent` | Pass |
| Raw SSID, IP, and MAC are rejected | `server/api/tests/phase6/test_upload_validation.py::test_top_level_privacy_and_schema_fields` and `server/api/tests/phase6/test_upload_validation.py::test_nested_fields_reject_raw_identifiers_and_invalid_values` | Pass |
| Oversized payload returns HTTP 413 | `server/api/tests/phase6/test_upload_validation.py::test_payload_limit_with_content_length_and_streaming` | Pass |
| Alembic upgrades and downgrades an empty database | `tests/phase6/test_backend_integration.py::test_migrations_upgrade_and_downgrade_empty_database` | Pass |
| All 50 parallel POSTs are processed exactly once | `tests/phase6/test_backend_integration.py::test_50_parallel_submissions_are_processed_exactly_once` | Pass |

## Phase 7 · Client upload and history

Before coding, temporarily removed `WifiCheck()` from the registered scan.
`client/tests/phase2/test_scan_integration.py::test_clean_probe_is_ok` failed
at the inventory assertion with `Extra items in the right set: 'wifi'`.
Restored the scanner byte-for-byte and reran the identical test successfully.
The Phase 6 baseline gate then passed.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | Ruff E501 in a history SQL statement and the network-key test name. | Wrapped the SQL string and shortened the function name. | Fail at Ruff. |
| 2 | The chaos upload report used `Details` as its network label because the table-header loop overwrote the CLI's optional label. | Renamed the loop variable and added assertions that the preview preserves explicit labels and omits an unspecified label. | Fail in the Phase 7 e2e smoke. All 52 integration cases passed. |
| 3 | Ruff E501 in the new assertion for unspecified labels. | Wrapped the assertion without changing its condition. | Fail at Ruff. |
| 4 | None | Reran the full gate with the corrected upload label. | Pass. 204 cumulative unit and 52 cumulative integration cases passed, along with the Phase 7 chaos upload e2e. |

The Phase 3 ASN preview smoke and all four Phase 5 verdict e2e cases passed
with isolated history storage. Both Phase 7 integration cases then passed
three consecutive runs. Each run stopped and restarted an isolated API,
verified both reports arrived, and confirmed declining consent sent zero
requests to the backend.

### Pre-Phase 8 crowd grouping fix

Changed the default to an opaque shared deployment key derived by the
probe from ASN and a masked IPv4 `/24` or IPv6 `/48`. Removed SSID and
gateway MAC from key derivation. The installation salt is used for
`--private-network-key` and scan-specific fallback keys.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | None | Rebuilt Compose and ran the Phase 7 gate with the prefix, upload privacy, and two-installation grouping tests. | Pass. 208 cumulative unit tests, 53 cumulative integration tests, and the Phase 7 e2e smoke passed. This was the Phase 8 baseline. |

The live two-installation grouping test passed on two further runs, confirming
the shared default and distinct private keys three times.

## Phase 8 · React dashboard

Baseline: the Phase 7 gate passed after the shared network-key correction.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| Compose preflight | The web container exited before the gate because the unprivileged Node user could not write Vite's temporary config bundle. | Assigned the Vite temporary directory to the runtime user. | Rebuilt the container to verify startup. |
| 1 | Two Playwright cases could not match exact verdict labels because the rendered text included the decorative badge symbol. Browser snapshots confirmed the expected verdicts. | Put the status label in a separate span and kept both exact-text assertions. | Fail at Phase 8 smoke. All 208 Python unit, 6 web unit, and 53 integration tests passed. |
| 2 | Three Vitest verdict cases still asserted the old markup, where the label immediately followed the icon as a bare text node. | Updated the unit assertions to require the status class, an ARIA-hidden icon, and the exact label inside its own span. | Fail at web unit tests. The revised Playwright scenarios passed in a separate run before this gate. |
| 3 | The Phase 7 consent integration case timed out in setup while waiting for its API. The fixture discarded startup logs and each health request could use almost the entire readiness budget. | Bound each readiness request to one second within the original startup budget and report the last health result and child process output on failure. Kept the real API and consent assertions. | Fail at integration setup. All 208 Python unit and 6 web unit cases passed, as did 52 of 53 integration cases. |
| 4 | None | Reran the full Phase 8 gate with the verdict markup and the bounded API readiness checks. | Pass. Ruff, strict mypy, ESLint, strict TypeScript, 208 Python unit, 6 web unit, 53 integration, and 5 Playwright cases passed. |

All five Playwright cases passed in three consecutive runs after the green
gate. The suite seeded three networks through the Compose API and worker,
tested the report, network search, crowd summary, Zoom lookup, missing
report, and phone viewport, then removed its fixture rows.

## Phase 9 · Hardening and documentation

Baseline: the Phase 8 gate passed Ruff, strict mypy, ESLint, strict TypeScript,
208 Python unit tests, 6 web unit tests, 53 integration tests, and all five
Playwright cases.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | None | Added request IDs and JSON logs, explicit CORS origins, API upload limits, worker and probe health checks, an idempotent demo seed, and a fresh-checkout README smoke. | Pass. Ruff, strict mypy, ESLint, strict TypeScript, 216 Python unit cases, 6 web unit cases, 57 integration cases, and the Phase 9 smoke passed. |

All four Phase 9 live integration cases passed in three consecutive runs
after the green gate. The README smoke ran the documented startup and seed
commands in a fresh checkout, checked the dashboard and its API proxy, and
removed the isolated Compose project and its data volumes.

## Phase 10 · Final regression

The first Phase 9 baseline stopped during integration setup for the rate-limit
and 50-parallel-upload tests. The Windows Uvicorn subprocess never reported
startup and the readiness request timed out. Replaced the fixture's separate
test API process and temporary port selection with a real Uvicorn listener on
a socket bound by the test harness. The API restart and worker kill cases
still use real HTTP, Postgres, and Redis, and the worker stays in its own
process.

The second Phase 9 baseline passed all backend readiness tests. It stopped
on a `warn` from the clean-probe verdict integration scan. Added the check
result to the failure message to capture the measured values while keeping
the exact `ok` assertion.

All 12 diagnostic scans received 50 of 50 packets, and the warning did not
recur. The third Phase 9 baseline passed all 57 integration cases and the
fresh-checkout smoke. The full regressions reset the isolated Compose project
with `down -v` before each run. The regular project's volumes were retained.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | The worker-recovery test timed out waiting for a reclaimed scan after restart. On Windows the subprocess handle belonged to the virtual environment redirector, with the real Python worker beneath it. | Launch the interpreter directly with the virtual environment context, as CPython's Windows multiprocessing module does. Report worker output and exit status on readiness failures. | Fail. 56 of 57 integration cases passed. |
| 2 | None | Verified the worker recovery and offline API restart cases directly, then reran `-All` from empty regression volumes. | Pass. First consecutive green run, 357.15 seconds. |
| 3 | None | Removed the regression volumes, verified the empty state, and reran `-All`. | Pass. Second consecutive green run, 302.60 seconds. |
| 4 | The concurrent upload test accepted all 50 requests, then the worker exceeded the 30-second processing deadline. | Batch the five per-app statistics upserts into one statement per scan and capture Postgres row counts and Redis stream state on timeout. Keep the deadline and exactly-once assertions. | Fail. 56 of 57 integration cases passed. Consecutive count reset. |
| 5 | The run ended during integration before the gate emitted an exit status. The next session found Docker Desktop stopped. | Confirmed the 50-upload fix passed in the completed Phase 6 integration file. Restarted Docker and retained the interrupted run separately. | Interrupted. Counts toward the attempt limit and does not count as a pass. |
| 6 | None | Cleaned up the interrupted project and ran `-All` from empty volumes after restarting Docker. | Pass. First consecutive green run, 271.65 seconds. |
| 7 | None | Removed the regression volumes, verified the empty state, and reran `-All`. | Pass. Second consecutive green run, 215.46 seconds. |
| 8 | None | Removed the regression volumes, verified the empty state, and reran `-All`. | Pass. Third consecutive green run, 196.05 seconds. |

Each of the final three runs passed 216 Python unit cases, 6 web unit
cases, 57 integration cases, 10 end-to-end cases, and the fresh-checkout
smoke. The verdict module reached 100.00% executable-line coverage on
each run. See [TEST_REPORT.md](TEST_REPORT.md).

### GitHub Actions shallow checkout correction

The Phase 9 README smoke failed in GitHub Actions when the fresh checkout
could not read the synthetic snapshot tree. Reproduced exit 128 with a
depth-one source clone. The verifier now initializes an empty repository
and fetches the snapshot commit directly. The Phase 9 smoke passed from
the depth-one source, including Compose startup, seeding, and teardown.
The full local `-All` gate then passed on the first run.

### Clean-probe verdict and backend coverage follow-up

Ran 100 consecutive scans before and another 100 after the fixes against
the same local Compose probe. The local JSONL logs contain the complete
report from every scan, including all warnings, failures, and skips.

| Result | Before | After |
| --- | ---: | ---: |
| Scans with any warning or failure | 100/100 | 0/100 |
| UDP quality warnings | 1/100 | 0/100 |
| Windows path MTU warnings | 100/100 | 0/100 |

Scan 48 reported 46 of 50 UDP replies, 8% loss, 11.6 ms median latency,
and 13.0 ms jitter. Loss alone triggered the warning. The original pacing
armed a timer per packet, allowing timers that expired during a scheduling
stall to dispatch back-to-back. The sampler now paces sends from the
previous send and keeps concurrent response deadlines. The loss threshold
and clean verdict assertion are unchanged. The original historical scan
did not capture packet timings, so its exact transport cause is unconfirmed.

The Windows MTU warning came from a successful DF reply at the ping
utility's 65,500-byte ceiling. The client now reports a healthy measured
lower bound and leaves the exact MTU unspecified. The environment still
skips Wi-Fi, IPv6, ASN, and system DNS when their prerequisites are absent.

Coverage.py 7.17.1 ran the API and worker unit and integration suites with
branch tracking and subprocess startup via `COVERAGE_PROCESS_START` and
`coverage.process_startup()`. Combined the parent and child data. The first
instrumented run timed out in three worker-backed cases and was discarded.
The completed run passed all 55 selected cases. It includes every backend
production module and both migration files, with zero excluded lines.

| Component | Lines | Branches | Combined line and branch coverage |
| --- | ---: | ---: | ---: |
| Server, including shared queue, store, and migrations | 522/577 | 69/100 | 87.30% |
| Worker entry point and health module | 81/92 | 17/24 | 84.48% |
| Backend total | 603/669 | 86/124 | 86.89% |

No module was below 70% combined coverage in the completed run. The
incomplete first run flagged queue, store, and worker. Added tests for
database retry exhaustion, Redis reconnection and unexpected errors,
idempotent dead-letter delivery, per-client expiring rate buckets, and
graceful shutdown after a worker subprocess processes a real job. A worker
deliberately killed by the recovery test cannot flush its own coverage data.

Branch-only coverage below 70% remains in the migration environment (50%),
the Redis queue (30%), the scan store (67.86%), and worker health (50%).
The full `scripts/gate.ps1 -All` passed on the first follow-up run.

### Public VPS deployment review

Added a production Compose override with explicit probe binds, private
Postgres and Redis, Redis authentication, loopback API and dashboard ports,
restart policies, and required environment secrets and shared probe salt.
The VPS guide now covers authenticating on a temporary SSH 2222 listener
before switching the primary daemon, source-restricted cloud firewall rules,
and diagnosing an inbound provider-side TCP 25 block.

Three deployment integration cases passed. They verified the rendered
production bindings and restart policies, all local TCP and UDP probe
listeners plus DNS, and rejection of the wrong TLS fingerprint. An isolated
production Compose project also started healthy with fresh volumes and host
publishing disabled for the test. All 15 verifier rows passed from the API
container, including the production port layout and TLS fingerprint. The
initial isolated preflight used a build-only dashboard image with
`--no-build`; rebuilding the project image resolved that startup issue.
The full `scripts/gate.ps1 -All` passed on iteration 1, including all 64
integration cases and the Phase 0–9 smoke stages.

### Two-host public HTTPS deployment and secret scan

Split the public deployment across two hosts because the probe owns TCP
22, 80, and 443 on the probe VPS (`probe.example.net`). Updated
`compose.production.yml` to assign non-probe services to the `app` profile so
only `probe` runs on the probe VPS. Added `docker-compose.app.yml` and
`deploy/Caddyfile` for the app host (`app.example.net`), keeping Postgres,
Redis, API, worker, and web private while exposing only Caddy on TCP 80 and
443 with automatic TLS. Updated `web/vite.config.ts` to allow the configured
`NETPASSPORT_APP_HOST` in `vite preview` and verified `vite preview` returns
HTTP 200 with a `Host: app.example.net` header.

Updated `client/netpassport/transport.py` and `client/netpassport/cli.py` so
`--probe` accepts `http://` URLs as well as hostnames/IPs, reads
`NETPASSPORT_PROBE_URL`, and defaults to `http://127.0.0.1:18000` alongside
`--api` / `NETPASSPORT_API_URL` (`http://127.0.0.1:8000`). Updated
`docs/CLIENT.md` and `docs/DEPLOY.md` for both public hostnames. Extended
`scripts/verify-deploy.ps1` and `scripts/verify_deploy.py` with `-ApiUrl` /
`--api-url` to verify `GET /healthz`, `POST /v1/scans`, and
`GET /v1/reports/<slug>` over verified HTTPS. Expanded `.gitignore` for
`.env.*`, `*.key`, `*.pem`, `*.p12`, and `*.pfx` (keeping the tracked public
probe fixture certs), added `scripts/scan_secrets.py`, and wired it into
`scripts/gate.ps1`.

| Check | Result | Notes |
| --- | --- | --- |
| Secret scan (`scripts/scan_secrets.py`) | Pass | Verified `.gitignore` coverage and zero leaked secrets across tracked/non-ignored files |
| Ruff, strict mypy (80 files), ESLint, TypeScript | Pass | Zero lint or type errors |
| Python unit (`pytest -m unit`) and Web unit (`vitest`) | Pass | 235 Python unit cases and 6 Vitest cases passed |
| Live integration (`pytest -m integration`) | Pass | 66 cases passed (with `NO_PROXY=127.0.0.1,localhost` for sandbox loopback proxy exclusion), including probe-only compose, app compose, and HTTPS API verifier checks |
| Phase 0–8 smoke stages | Pass | Includes 100.00% verdict line coverage (112/112), 4 CLI chaos e2e, Phase 7 upload e2e, and 5 Playwright e2e cases |
| Phase 9 smoke (`scripts/verify-readme.ps1`) | Blocked by environment | Updated `verify-readme.ps1` for PowerShell 5.1; `docker compose up -d --build` for `web` (`FROM node:24-slim`) failed fetching `https://auth.docker.io/token` (`x509: certificate signed by unknown authority`) because `node:24-slim` is uncached behind the sandbox HTTPS proxy |

### TLS fingerprint trust fix

Removed reliance on a hardcoded probe fingerprint and plain-HTTP probe
discovery for `tls_interception`. `client/netpassport/transport.py`,
`client/netpassport/scan.py`, `client/netpassport/m5.py`,
`client/netpassport/upload.py`, and `client/netpassport/cli.py` now fetch
`/v1/probe/config` (ports and expected `tls_fingerprint_sha256`) from the API
(`NETPASSPORT_API_URL` / `--api`) over verified HTTPS, strip any
`tls_fingerprint_sha256` from loopback plain-HTTP discovery, and return
`skip: cannot verify` whenever the API config fetch or TLS verification fails.
Plain `http://` probe and API URLs are rejected for non-loopback hosts and
allowed only for `localhost` / `127.0.0.1` (`::1`) development. Added unit and
integration tests for tampered plain-HTTP probe config, chaos `wrong_cert`,
localhost development, and HTTPS config failures, and updated `docs/DEPLOY.md`,
`docs/CLIENT.md`, and `docs/PRIVACY.md`.

Pulled `node:24-slim` locally and ran `./scripts/gate.ps1 -All` with
`NO_PROXY=127.0.0.1,localhost`:

| Iteration / Run | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | None | Pulled `node:24-slim` and ran `./scripts/gate.ps1 -All` after the TLS trust fix | Pass (18/18 checks: Secret scan, Ruff, mypy, 239 Python unit, ESLint, TypeScript, 6 web unit, 69 integration, Phase 0–9 smoke) |
| 2 (clean `down -v`) | None | Reset Compose volumes with `docker compose down -v` and reran `./scripts/gate.ps1 -All` | Pass (18/18 checks) |
| 3 (clean `down -v`) | None | Reset Compose volumes with `docker compose down -v` and reran `./scripts/gate.ps1 -All` | Pass (18/18 checks) |

### Skipped-check verdict hardening

Added `tls_interception` as a required check for `web` in
`client/netpassport/verdict_rules.yaml` and updated `docs/SCORING.md` so that
skipping `tls_interception` (for example `skip: cannot verify`) marks both
`exam_portal` and `web` as `risky` (`TLS certificate could not be verified.`)
rather than plain `ok`, and awards zero score points for the skipped check.
Added table-driven unit tests in `client/tests/phase5/test_verdict.py` covering
`skip` on `tls_interception`, `dns`, `path_mtu`, `stun`, `udp_3478`, and
`udp_quality`.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | None | Added `tls_interception` to `web` verdict rules and added skipped-check table tests, then ran `./scripts/gate.ps1 -All` | Pass (18/18 checks: Secret scan, Ruff, mypy, 247 Python unit, ESLint, TypeScript, 6 web unit, 69 integration, Phase 0–9 smoke; verdict coverage 100.00%) |

### Public deployment readiness

Added the `Limitations` section to `README.md`, added `skipped_reason` to
`client/netpassport/verdict.py` and `client/netpassport/verdict_rules.yaml` so
skipped `tls_interception` checks explain the unreachable API in plain English
for both `exam_portal` and `web` verdicts, updated `TlsCheck` error wording,
and added unit tests in `client/tests/phase5/test_verdict.py`. Scanned all 17
commits (487 git objects) in full git history with zero leaked secrets or
`.env` files found (only public `probe/certs/` diagnostic fixtures and local
dev defaults). Created `docs/DEMO_CHECKLIST.md` and `docs/RESULTS_TEMPLATE.md`.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | None | Added README limitations, API-unreachable verdict reasons, unit tests, and demo checklist/results template, then ran `./scripts/gate.ps1 -All` | Pass (18/18 checks: Secret scan, Ruff, mypy, 249 Python unit, ESLint, TypeScript, 6 web unit, 69 integration, Phase 0–9 smoke; verdict coverage 100.00% at 115/115 lines) |

### Production probe TLS certificate generation and fixture guard

Split `probe/Dockerfile` into `production` (no `probe/certs/` test fixtures)
and `dev` targets; updated `docker-compose.yml` to target `dev` and
`compose.production.yml` to target `production` with `NETPASSPORT_ENV=production`
and persistent certificate paths (`/var/lib/netpassport/probe-tls.pem` and
`probe-tls.key` in the `probe-salt` volume). Updated `probe/service.py` and
`probe/__main__.py` so production mode auto-generates a fresh ECDSA P-256
key and self-signed certificate on first start, publishes the live production
certificate's SHA-256 fingerprint at `/v1/probe/config`, and refuses to start
with exit code 1 if any committed fixture certificate fingerprint is detected.
Updated `docs/DEPLOY.md` and `docs/DEMO_CHECKLIST.md` with Linux `openssl` and
Windows PowerShell certificate fingerprint commands.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | None | Added multi-stage probe Dockerfile, production cert generation + fixture refusal, unit/integration tests, and docs updates, then ran `./scripts/gate.ps1 -All` | Pass (18/18 checks: Secret scan, Ruff, mypy, 253 Python unit, ESLint, TypeScript, 6 web unit, 70 integration, Phase 0–9 smoke) |

### IPv6 reachability consistency and DNS test zone clarity

Fixed two inconsistencies in `client/netpassport/m3.py` and
`client/netpassport/m5.py`:

- **IPv6 reachability:** Phase 2 smoke (`--probe localhost`) previously printed
  `fail` while Phases 3 and 4 (`--probe 127.0.0.1`) printed `skip` because
  Windows resolves `localhost` to `::1` and rejects connections to the
  IPv4-only Compose probe (`127.0.0.1`), and Windows reports missing IPv6
  network routes as `WinError 1231` (`errno == EINVAL`). Added
  `NO_LOCAL_ROUTE_WINERROR` (`1231`, `10049`, `10051`) /
  `UNSUPPORTED_FAMILY_WINERROR` checks and an IPv4-only `localhost` fallback
  check so missing probe IPv6 or missing network IPv6 routes consistently return
  `skip` without affecting the score, while blocked IPv6 still returns `fail`.
- **System DNS test zone:** Updated `SystemDnsCheck` to report `"Resolver
  filtering was not checked because no DNS test zone is configured."` when
  `--dns-zone` is omitted, and documented the exact `probe.<zone>` / `echo.<zone>`
  records and `NXDOMAIN` check in `docs/DEMO_CHECKLIST.md` and `docs/CLIENT.md`.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | None | Fixed `IPReachabilityCheck` Windows route and `localhost` handling, updated `SystemDnsCheck` skip message, added unit/integration tests and DNS test zone docs, then ran `./scripts/gate.ps1 -All` | Pass (18/18 checks: Secret scan, Ruff, mypy, 258 Python unit, ESLint, TypeScript, 6 web unit, 71 integration, Phase 0–9 smoke) |

### Linux CI (`ubuntu-latest`) mypy and `OSError.winerror` compatibility fix

Reproduced two `ubuntu-latest` CI failures inside a Linux Python 3.12
container:
1. Strict `mypy` on Linux flagged `sockaddr[0]` (`str | int`) in
   `client/netpassport/network_paths.py` and the `sanitized` dict literal type
   in `client/netpassport/upload.py`.
2. `test_ipv6_skips_on_windows_network_unreachable_winerror` passed `1231` as
   the 4th positional argument to `OSError(...)`, which does not populate
   `.winerror` on POSIX.

Narrowed `sockaddr[0]` with `isinstance(host, str)`, annotated `sanitized:
dict[str, JsonValue]`, and used `setattr(error, "winerror", 1231)` in the test.
Verified Ruff, strict mypy (80 files), and 257 unit tests inside the Linux
container, and passed all 18 checks of `./scripts/gate.ps1 -All` on Windows.

### Worker stall, false verdict, and UDP loop fixes

Fixed five problems found in a full project review (pull request 1, `a7d6c5d`):

- **Worker stall:** a scan dated near year 9999 left Python's date range once
  converted to UTC, so its row could not be read and the worker never reached
  its queue. `ScanUpload` now accepts dates from 2000 to 2099 only. The worker
  no longer loads that column, so an existing bad row is dead-lettered as
  `invalid_payload`, and a failing outbox pass no longer blocks queued jobs.
- **Remote probe ports:** `--probe` for a remote host without `--api` used the
  local API's ports and made a healthy network look blocked. A remote probe now
  requires `--api` or `NETPASSPORT_API_URL`, and the scan stops with
  `ProbeMismatch` if that API describes a probe on another HTTP port.
- **Path MTU:** pings that time out are tried up to three times. If ping gets no
  answer at all, a completed `upload_throughput` check satisfies the `web` rule.
  It never overrides an MTU problem that ping measured, and score weights are
  unchanged. In a simulation with 2% ping loss, false `risky` results for `web`
  fell from 5.8% to 0.0%.
- **UDP echo loop:** a forged source port could make two echo ports answer each
  other without end (14,950 packets in 0.5 seconds from one datagram). The probe
  now ignores datagrams from source ports below 1024 or matching its own UDP
  ports, except DNS questions.
- **UDP quality:** the check now runs alone before the others, so the 128 KiB
  upload cannot distort latency and jitter.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | None | Made the five fixes and added a regression test for each. The new worker test times out on the old code against live Postgres | Pass locally: secret scan, Ruff, mypy (82 files), 296 Python unit, ESLint, TypeScript, 6 web unit, 72 integration, 5 CLI e2e, 5 Playwright, Phase 0–4, 6 and 9 smoke; verdict coverage 100.00% at 131/131 lines |
| 2 | None | Ran `./scripts/gate.ps1 -All` in CI | Pass (2/2 runs) |

Not tested on a real network that blocks ping or on a slow uplink.

### Report deletion, lost-job recovery, and probe certificate pin

Fixed the smaller issues from the same review (pull request 2, `79c0d03`):

- **Deletion:** added `netpassport delete <scan-id>` and
  `DELETE /v1/scans/{scan_id}`. Each upload carries `delete_key`, a SHA-256 hash
  of a secret derived from the installation salt and the scan ID, so a public
  report link cannot delete a report. Deleting also removes the scan's share of
  the crowd counts, and the network once its last scan is gone. Documented
  retention in `docs/PRIVACY.md`.
- **Network names:** a network takes the label most of its scans use instead of
  the first one uploaded. The oldest label wins a tie.
- **Redis data loss:** at startup and every 30 seconds, the worker requeues scans
  that were published over a minute ago and never finished, if the stream is
  empty.
- **Probe certificate pin:** the API compares the probe's advertised certificate
  with `NETPASSPORT_PROBE_FINGERPRINT` and answers `/v1/probe/config` with 503
  if they differ. `docker-compose.app.yml` requires the setting.
- **Windows CI:** added a `windows` job that runs mypy and the unit tests.
- **Demo checklist:** explained that the printed report link opens JSON and how
  to get the visual report.

Older servers reject `delete_key`, so the server must be updated before clients.
Reports uploaded earlier have no delete key and cannot be removed this way.

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | Two worker unit tests reached a mocked database through the new recovery pass | Replaced `ScanQueue.is_empty()` with `has_jobs()`, which left the existing tests unchanged | Pass locally: secret scan, Ruff, mypy (82 files), 306 Python unit, ESLint, TypeScript, 6 web unit, 79 integration, 5 CLI e2e, 5 Playwright, Phase 0–4, 6 and 9 smoke; verdict coverage 100.00% |
| 2 | None | Ran `./scripts/gate.ps1 -All` and the new `windows` job in CI | Pass (2/2 runs of each) |

Not tested on a real two-host deployment.

### Test container port clash in CI

CI on `main` failed once after pull request 1 was merged, in the Phase 5 smoke:
`probe-verdict` could not bind port 40080 because it was already in use. An
earlier run had failed the same way on port 40022. Linux hands out ports from
32768 for temporary connections, and `probe-quality` and `probe-verdict`
published ports between 35000 and 48443. Which program held the ports was not
identified.

Changed the port offsets in `docker-compose.yml` from 30000 and 40000 to 21000
and 22000, so the containers publish ports between 22022 and 30443. Added a unit
test that keeps every local port below 32768 and unique (pull request 3,
`968a796`).

| Iteration | Failure | Change | Result |
| --- | --- | --- | --- |
| 1 | None | Moved the ports and added the unit test, which fails on the old ports | Pass locally: secret scan, Ruff, mypy (82 files), 307 Python unit, 60 integration, Phase 2 and 5 smoke, Phase 7 e2e |
| 2 | None | Ran `./scripts/gate.ps1 -All` and the `windows` job in CI, on the pull request and on `main` after merging | Pass (3/3 runs of each) |

The clash was random, so passing runs do not prove that it is gone.
