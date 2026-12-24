# Starts the Docker images in throwaway containers and runs the Playwright
# tests against them. Call from the project directory:
#   .\scripts\e2e-docker.ps1 [-Build] [-Image ca-manager:dev] [-NodeImage ca-node:dev] [-Tests file,...]
# A remote CA server (ca-node) runs next to CA Manager.
param(
    [string]$Image = "ca-manager:dev",
    [string]$NodeImage = "ca-node:dev",
    [switch]$Build,
    [string[]]$Tests = @(),
    [int]$Port = 18070
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

if ($Build) {
    docker build --target manager -t $Image $root
    if ($LASTEXITCODE) { throw "docker build (ca-manager) failed" }
    docker build --target node -t $NodeImage $root
    if ($LASTEXITCODE) { throw "docker build (ca-node) failed" }
}

$name = "ca-manager-e2e-$PID"
$password = "e2e-" + [guid]::NewGuid().ToString("N")
$node = "$name-node"
docker network create $name | Out-Null
if ($LASTEXITCODE) { throw "docker network create failed" }
docker run -d --rm --name $name --network $name -p "127.0.0.1:${Port}:8080" `
    -e CA_MANAGER_BOOTSTRAP_ADMIN_USER=admin `
    -e CA_MANAGER_BOOTSTRAP_ADMIN_PASSWORD=$password `
    -e CA_MANAGER_CA_PORTS=9000-9020 `
    $Image | Out-Null
if ($LASTEXITCODE) { docker network rm $name | Out-Null; throw "docker run failed" }

try {
    # Without --rm: the test stops and starts this container.
    docker run -d --name $node --network $name $NodeImage | Out-Null
    if ($LASTEXITCODE) { throw "docker run (ca-node) failed" }
    $env:E2E_NODE_CONTAINER = $node
    $env:E2E_NODE_ADDRESS = "${node}:9443"
    $url = "http://127.0.0.1:$Port"
    $ok = $false
    for ($i = 0; $i -lt 60; $i++) {
        try { Invoke-RestMethod "$url/api/health" -TimeoutSec 2 | Out-Null; $ok = $true; break } catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $ok) { docker logs $name; throw "Container not reachable" }
    $health = Invoke-RestMethod "$url/api/health"
    Write-Host "==> Container is up, version $($health.version)"

    $env:E2E_BASE_URL = $url
    $env:E2E_ADMIN_USER = "admin"
    $env:E2E_ADMIN_PASSWORD = $password
    Push-Location (Join-Path $root "e2e")
    try {
        # With "Stop", Windows PowerShell 5.1 treats stderr output of native
        # programs as an error; only the exit code matters here.
        $ErrorActionPreference = "Continue"
        npx playwright test @Tests
        $code = $LASTEXITCODE
    } finally { Pop-Location; $ErrorActionPreference = "Stop" }
    if ($code) { docker logs --tail 50 $name; docker logs --tail 50 $node; throw "E2E tests failed" }
} finally {
    Remove-Item Env:\E2E_BASE_URL, Env:\E2E_ADMIN_USER, Env:\E2E_ADMIN_PASSWORD, Env:\E2E_NODE_CONTAINER, Env:\E2E_NODE_ADDRESS -ErrorAction SilentlyContinue
    docker stop $name | Out-Null
    docker rm -f -v $node | Out-Null
    docker network rm $name | Out-Null
}
