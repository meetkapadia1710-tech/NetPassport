$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$command = 'netpassport'
foreach ($candidate in @('.venv/Scripts/netpassport.exe', '.venv/bin/netpassport')) {
    $path = Join-Path $repo $candidate
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $command = $path
        break
    }
}
$output = & $command scan --probe localhost
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$output | Out-Host
$report = $output -join "`n"
foreach ($expected in @('NetPassport scan', 'udp_quality', 'upload_throughput', 'captive_portal')) {
    if ($report -notmatch $expected) { throw "The scan table is missing $expected." }
}
exit 0
