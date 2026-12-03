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
