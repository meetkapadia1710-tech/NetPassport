[CmdletBinding()]
param(
    [ValidateSet('Up', 'Down', 'Status', 'Verify')]
    [string]$Action = 'Up'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    switch ($Action) {
        'Up' {
            docker compose up -d --build --wait --wait-timeout 120
            exit $LASTEXITCODE
        }
        'Down' {
            docker compose down
            exit $LASTEXITCODE
        }
        'Status' {
            docker compose ps
            exit $LASTEXITCODE
        }
        'Verify' {
            foreach ($service in @('postgres', 'redis', 'probe', 'api', 'worker', 'web')) {
                $container = docker compose ps --quiet $service
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
                if (-not $container) { throw "Compose service $service is not running." }

                $health = docker inspect --format '{{.State.Health.Status}}' $container
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
                if ($health -ne 'healthy') { throw "Compose service $service is $health." }
                Write-Host "$service is healthy."
            }
            exit 0
        }
    }
}
finally {
    Pop-Location
}
