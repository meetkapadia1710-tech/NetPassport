$ErrorActionPreference = 'Stop'
$config = Invoke-RestMethod -Uri 'http://127.0.0.1:18000/v1/probe/config' -TimeoutSec 5
if ($config.tcp_ports.Count -ne 8 -or $config.udp_ports.Count -ne 4 -or
    $config.tls_fingerprint_sha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw 'The local probe returned incomplete configuration.'
}
Write-Host 'Local probe configuration is available.'
exit 0
