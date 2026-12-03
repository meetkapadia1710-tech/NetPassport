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
