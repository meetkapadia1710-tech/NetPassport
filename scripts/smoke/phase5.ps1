$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Push-Location $repo
try {
    $python = 'python'
    foreach ($candidate in @('.venv/Scripts/python.exe', '.venv/bin/python')) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $python = Join-Path $repo $candidate
            break
        }
    }
    & $python ./scripts/check_verdict_coverage.py
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $python -m pytest -m e2e client/tests/phase5
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
