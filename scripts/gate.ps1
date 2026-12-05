[CmdletBinding(DefaultParameterSetName = 'Phase')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Phase')]
    [ValidateRange(0, 10)]
    [int]$Phase,

    [Parameter(Mandatory, ParameterSetName = 'All')]
    [switch]$All
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $smokeDir = Join-Path $PSScriptRoot 'smoke'
    if ($All) {
        $Phase = Get-ChildItem -LiteralPath $smokeDir -File | ForEach-Object {
            if ($_.BaseName -match '^phase(\d+)$' -and $_.Extension -eq '.ps1') {
                [int]$Matches[1]
            }
        } | Sort-Object -Descending | Select-Object -First 1
        if ($null -eq $Phase) { throw 'No implemented phases found.' }
    }

    $testRoots = @('client/tests', 'server/api/tests', 'server/worker/tests',
        'probe/tests', 'web/tests', 'tests')
    $testPaths = @()
    foreach ($number in 0..$Phase) {
        $smoke = Join-Path $smokeDir "phase$number.ps1"
        if (-not (Test-Path -LiteralPath $smoke -PathType Leaf)) {
            throw "Phase $number has no smoke script."
        }
        $testPaths += @(foreach ($root in $testRoots) {
            $path = Join-Path $root "phase$number"
            if (Test-Path -LiteralPath $path -PathType Container) { $path }
        })
    }
    if ($testPaths.Count -eq 0) { throw "No test directories found through phase $Phase." }

    $python = 'python'
    foreach ($candidate in @('.venv/Scripts/python.exe', '.venv/bin/python')) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $python = Join-Path $repoRoot $candidate
            break
        }
    }

    $steps = @(
        @{ Name = 'Secret scan'; Command = $python; Arguments = @('scripts/scan_secrets.py') }
        @{ Name = 'Ruff'; Command = $python; Arguments = @('-m', 'ruff', 'check', '.') }
        @{ Name = 'mypy (strict)'; Command = $python; Arguments = @('-m', 'mypy', '.') }
        @{ Name = 'Unit tests'; Command = $python; Arguments = @('-m', 'pytest', '-m', 'unit') + $testPaths }
    )
    if ($Phase -ge 8) {
        $steps += @(
            @{ Name = 'Web lint'; Command = 'npm'; Arguments = @('--prefix', 'web', 'run', 'lint') }
            @{ Name = 'Web typecheck'; Command = 'npm'; Arguments = @('--prefix', 'web', 'run', 'typecheck') }
            @{ Name = 'Web unit tests'; Command = 'npm'; Arguments = @('--prefix', 'web', 'test') }
        )
    }
    $steps += @{
        Name = 'Integration tests'
        Command = $python
        Arguments = @('-m', 'pytest', '-m', 'integration') + $testPaths
    }
    $smokePhases = @($Phase)
    if ($All) { $smokePhases = 0..$Phase }
    foreach ($number in $smokePhases) {
        $steps += @{
            Name = "Phase $number smoke"
            Command = Join-Path $smokeDir "phase$number.ps1"
            Arguments = @()
        }
    }

    $failed = $false
    $results = foreach ($step in $steps) {
        $status = 'Not run'
        $duration = '-'
        if (-not $failed) {
            Write-Host "`n== $($step.Name) =="
            $timer = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $arguments = $step.Arguments
                $global:LASTEXITCODE = 0
                & $step.Command @arguments | Out-Host
                if ($LASTEXITCODE -ne 0) {
                    throw "$($step.Name) exited with code $LASTEXITCODE."
                }
                $status = 'Pass'
            }
            catch {
                Write-Host $_
                $status = 'Fail'
                $failed = $true
            }
            finally {
                $timer.Stop()
                $duration = '{0:F2}s' -f $timer.Elapsed.TotalSeconds
            }
        }
        [pscustomobject]@{ Check = $step.Name; Result = $status; Duration = $duration }
    }
    $results | Format-Table -AutoSize | Out-Host
    if ($failed) { exit 1 }
    exit 0
}
finally {
    Pop-Location
}
