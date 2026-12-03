param(
    [string]$Probe = 'localhost',
    [string[]]$Checks = @('udp_quality', 'upload_throughput', 'captive_portal'),
    [switch]$PreviewUpload
)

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
$scanArguments = @('scan', '--probe', $Probe)
if ($PreviewUpload) { $scanArguments += '--preview-upload' }
$previousStateDir = $env:NETPASSPORT_STATE_DIR
try {
    $env:NETPASSPORT_STATE_DIR = Join-Path $repo '.pytest_cache/netpassport-smoke'
    $output = & $command @scanArguments
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
    $env:NETPASSPORT_STATE_DIR = $previousStateDir
}
$output | Out-Host
$report = $output -join "`n"
foreach ($expected in (@('NetPassport scan') + $Checks)) {
    if ($report -notmatch $expected) { throw "The scan table is missing $expected." }
}
exit 0
