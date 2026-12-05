[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ProbeHost,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F]{64}$')] [string]$Fingerprint,
    [ValidateRange(1, 65535)] [int]$ConfigPort = 8000,
    [string]$Python = 'python'
)

$ErrorActionPreference = 'Stop'
& $Python (Join-Path $PSScriptRoot 'verify_deploy.py') --host $ProbeHost `
    --config-port $ConfigPort --fingerprint $Fingerprint
exit $LASTEXITCODE
