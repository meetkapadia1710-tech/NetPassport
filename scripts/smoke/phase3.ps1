$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'phase2.ps1') -Probe '127.0.0.1' -PreviewUpload -Checks @(
    'ipv4_reachability', 'ipv6_reachability', 'path_mtu', 'traceroute', 'asn',
    'ASN upload consent preview', 'Your IP is not stored'
)
exit $LASTEXITCODE
