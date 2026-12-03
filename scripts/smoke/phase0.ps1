$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot '../dev.ps1') -Action Verify
exit $LASTEXITCODE
