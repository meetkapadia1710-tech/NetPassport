$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'phase2.ps1') -Probe '127.0.0.1' -Checks @(
    'tcp_22', 'tcp_443', 'udp_443', 'quic', 'stun', 'dns_system', 'tls_interception'
)
exit $LASTEXITCODE
