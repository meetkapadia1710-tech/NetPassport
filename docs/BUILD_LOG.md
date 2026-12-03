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
