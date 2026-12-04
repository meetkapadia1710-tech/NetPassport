$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = Split-Path -Parent $PSScriptRoot
$tempRoot = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath()))
$project = 'netpassport-readme-' + [guid]::NewGuid().ToString('N')
$workspace = Join-Path $tempRoot $project
$checkout = Join-Path $workspace 'checkout'
$environment = @{}
foreach ($name in @('GIT_INDEX_FILE', 'COMPOSE_FILE', 'COMPOSE_PROJECT_NAME', 'COMPOSE_PROFILES')) {
    $environment[$name] = [Environment]::GetEnvironmentVariable($name)
}

function Invoke-Git {
    git @args
    if ($LASTEXITCODE -ne 0) { throw "Git failed while preparing the README checkout ($LASTEXITCODE)." }
}

New-Item -ItemType Directory -Path $workspace | Out-Null
try {
    # Include proposed files without staging them in the working repository.
    $env:GIT_INDEX_FILE = Join-Path $workspace 'snapshot-index'
    Invoke-Git -C $repo read-tree HEAD
    Invoke-Git -C $repo -c core.safecrlf=false add -A -- .
    $tree = Invoke-Git -C $repo write-tree
    $snapshot = Invoke-Git -C $repo -c 'user.name=NetPassport smoke' `
        -c user.email=smoke@netpassport.test -c commit.gpgsign=false `
        commit-tree $tree -m 'README verification snapshot'
    $env:GIT_INDEX_FILE = $environment['GIT_INDEX_FILE']
    # Transfer the synthetic snapshot and its tree even when CI's source is shallow.
    Invoke-Git init --quiet $checkout
    Invoke-Git -C $checkout fetch --quiet --no-tags --depth=1 -- $repo $snapshot
    Invoke-Git -C $checkout checkout --quiet --detach FETCH_HEAD

    $markdown = Get-Content -LiteralPath (Join-Path $checkout 'README.md') -Raw
    $quickstart = [regex]::Match($markdown, '(?ms)^<!-- verify-quickstart -->\r?\n```powershell\r?\n(.+?)^```')
    if (-not $quickstart.Success) { throw 'README quickstart block is missing.' }

    # Keep the fresh stack off host ports so it can run alongside the dev stack.
    $override = Join-Path $checkout 'compose.readme.yml'
    @'
services:
  postgres:
    ports: !reset []
  redis:
    ports: !reset []
  probe:
    ports: !reset []
  api:
    ports: !reset []
  web:
    ports: !reset []
'@ | Set-Content -LiteralPath $override
    $env:COMPOSE_FILE = 'docker-compose.yml' + [IO.Path]::PathSeparator + 'compose.readme.yml'
    $env:COMPOSE_PROJECT_NAME = $project
    $env:COMPOSE_PROFILES = $null
    Push-Location $checkout
    try {
        & ([scriptblock]::Create($quickstart.Groups[1].Value))
        docker compose exec -T web node -e @'
const base = 'http://127.0.0.1:5173';
const html = await fetch(base);
if (!html.ok || !(await html.text()).includes('<title>NetPassport</title>')) {
  throw new Error('Dashboard HTML did not load');
}
const results = await fetch(`${base}/v1/networks/search`);
if (!results.ok || (await results.json()).length !== 3) {
  throw new Error('Dashboard proxy did not find the three seeded networks');
}
'@
        if ($LASTEXITCODE -ne 0) { throw 'Dashboard smoke check failed.' }
    }
    finally {
        docker compose -p $project down --volumes
        $cleanupCode = $LASTEXITCODE
        Pop-Location
        if ($cleanupCode -ne 0) { throw "Could not remove the isolated README project '$project'." }
    }
}
finally {
    foreach ($name in $environment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $environment[$name])
    }
    $target = Get-Item -LiteralPath $workspace
    if ($target.Parent.FullName -ne $tempRoot -or $target.Name -ne $project -or
        ($target.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Refusing to remove a path outside the isolated README workspace.'
    }
    Remove-Item -LiteralPath $target.FullName -Recurse -Force
}
