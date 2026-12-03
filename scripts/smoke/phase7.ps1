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
    & $python -m pytest -m e2e tests/phase7
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
