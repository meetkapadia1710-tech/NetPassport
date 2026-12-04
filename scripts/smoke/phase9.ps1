$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot '../verify-readme.ps1')
exit $LASTEXITCODE
