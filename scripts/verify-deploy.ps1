[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ProbeHost,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F]{64}$')] [string]$Fingerprint,
    [ValidateRange(1, 65535)] [int]$ConfigPort = 8000,
    [string]$ApiUrl = '',
    [string]$Python = 'python'
)

$ErrorActionPreference = 'Stop'
$arguments = @(
    (Join-Path $PSScriptRoot 'verify_deploy.py'),
    '--host', $ProbeHost,
    '--config-port', $ConfigPort,
    '--fingerprint', $Fingerprint
)
if ($ApiUrl) {
    $arguments += @('--api-url', $ApiUrl)
}
& $Python @arguments
exit $LASTEXITCODE
