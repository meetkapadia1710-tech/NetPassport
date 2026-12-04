# NetPassport final test report

December 4, 2026

## Clean-volume regression

`./scripts/gate.ps1 -All` passed three consecutive times on Windows with
Python 3.12.13 and Docker Compose. Before each run, `docker compose down -v`
removed the isolated project's volumes. The runner checked that no project
volumes remained before starting Postgres, Redis, the probe, and the app.
The regular local project's data was preserved.

| Phase 10 attempt | Result | Gate time |
| --- | --- | ---: |
| 6 | First consecutive pass | 271.65 s |
| 7 | Second consecutive pass | 215.46 s |
| 8 | Third consecutive pass | 196.05 s |

The Phase 9 baseline passed after two unsuccessful baseline runs. The full
regressions led to two changes. The Windows fixture now starts and kills the
actual worker interpreter. The worker now batches each scan's five app-count
upserts in one Postgres statement. Attempt 5 stopped before a gate result
was available and counted toward the attempt limit. See the
[build log](BUILD_LOG.md) for each failure, fix, and rerun.

## Tests per layer

| Layer | Cases per green run |
| --- | ---: |
| Python unit, pytest | 216 |
| Web unit, Vitest | 6 |
| Live integration, pytest | 57 |
| CLI and upload end-to-end, pytest | 5 |
| Browser end-to-end, Playwright | 5 |
| Fresh-checkout startup and seed smoke | 1 |

Each run also passed Ruff, strict mypy, ESLint, strict TypeScript, and all
ten phase smoke stages. The end-to-end cases and the fresh-checkout smoke
run inside those stages. The Phase 5 coverage check repeats a subset of
unit cases already reflected in the table.

## Executable-line coverage

| Measured code | Executed lines | Coverage |
| --- | ---: | ---: |
| Verdict engine, dedicated unit suite | 112 / 112 | 100.00% |
| Python client | 1,519 / 2,034 | 74.68% |
| Python probe | 505 / 729 | 69.27% |
| Python server and worker | 352 / 904 | 38.94% |
| Python application total | 2,376 / 3,667 | 64.79% |

The dedicated verdict measurement ran in each green gate and exceeded its
90% target. Component totals came from a separate run of all 216 Python
unit cases using the same bytecode-based executable-line denominator and
Python line tracing. Those totals cover in-process Python application code.
Migrations, service subprocesses, browser code, integration and end-to-end
runs, and branch coverage are outside that measurement.

## Gate iterations by phase

| Phase | Iterations |
| --- | ---: |
| 0 · Scaffold and gate | 3 |
| 1 · Probe and chaos modes | 4 |
| 2 · Client core and M1/M2 | 3 |
| 3 · M3 network layer | 3 |
| 4 · M4/M5 transport and application | 3 |
| 5 · Verdict engine and scoring | 2 |
| 6 · API, queue, worker and database | 3 |
| 7 · Upload and history | 4 |
| Crowd grouping correction before Phase 8 | 1 |
| 8 · Dashboard | 4 |
| 9 · Hardening and docs | 1 |
| 10 · Full regression | 8 `-All` attempts |

Phase 0 includes the deliberate failure that verified the gate's nonzero
exit status. Previous-phase baseline reruns and focused diagnostic cases
are tracked separately from each phase's gate iterations.

## Known limitations

- App verdicts estimate capabilities from the path to the owned probe.
  The Zoom result uses generic video-call evidence. The QUIC check covers
  version negotiation. Real application sessions and the three demo
  networks are outside the automated regression.
- NAT classification remains a TODO. IPv6 and Wi-Fi checks can skip when
  the route, interface, or OS permissions are unavailable. System DNS
  comparison requires a matching operator-owned DNS test zone.
- Shared network keys group clients by ASN and masked IPv4 `/24` or IPv6
  `/48`. Distinct networks sharing that routing prefix can share a group.
- A VPS provider's port restrictions can affect probe results. Measure
  against the deployed probe on its advertised destination ports.
- One clean-probe verdict scan warned during the baseline. The exact
  `ok` assertion now prints the check details on failure. Twelve focused
  scans and the final three full runs passed. The cause of that warning
  remains unconfirmed.

## Manual demo steps

1. Deploy the owned probe to a VPS and verify its health and advertised
   ports from an allowed client. Follow the [VPS guide](DEPLOY.md).
2. Run one Windows scan against that probe from home, college, and a phone
   hotspot.
3. Record each network's score, app verdicts, and notable check results.
   If you consent to an upload, save its report link for the demo.
