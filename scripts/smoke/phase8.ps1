$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Push-Location $repo
try {
    npm --prefix web run test:e2e
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
