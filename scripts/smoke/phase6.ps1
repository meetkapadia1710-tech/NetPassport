$ErrorActionPreference = 'Stop'
$base = 'http://127.0.0.1:8000'
$health = Invoke-RestMethod -Uri "$base/healthz" -TimeoutSec 5
if ($health.status -ne 'ok') { throw 'Backend dependencies are not ready.' }
$config = Invoke-RestMethod -Uri "$base/v1/probe/config" -TimeoutSec 5
if ($config.tls_fingerprint_sha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw 'Backend probe config is incomplete.'
}
$null = Invoke-RestMethod -Uri "$base/v1/networks/search?limit=1" -TimeoutSec 5
Write-Host 'Backend health, probe config, and network search are available.'
exit 0
