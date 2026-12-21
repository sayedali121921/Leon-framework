#!/usr/bin/env powershell
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPython = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
$AppRoot = Join-Path $env:LOCALAPPDATA 'CyberAgentFramework'
$ConfigDir = Join-Path $AppRoot 'config'

function Refresh-ProcessPath {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $env:Path = "$userPath;$machinePath"
}

function Install-WingetPackage([string]$PackageId) {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        throw "Windows Package Manager (winget) is needed to install $PackageId. Install App Installer from Microsoft Store, then rerun this script."
    }
    & winget install --exact --id $PackageId --silent --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0) { throw "Could not install $PackageId through winget (exit $LASTEXITCODE)." }
    Refresh-ProcessPath
}

Write-Host 'Checking Python...' -ForegroundColor Cyan
$python = Get-Command python -ErrorAction SilentlyContinue
$pythonReady = $false
if ($python) {
    try {
        & $python.Source -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,11) and sys.version_info < (3,14) else 1)' 2>$null
        $pythonReady = $LASTEXITCODE -eq 0
    } catch { $pythonReady = $false }
}
if (-not $pythonReady) {
    Install-WingetPackage 'Python.Python.3.12'
    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) { throw 'Python installed, but python.exe is still not discoverable. Restart PowerShell and rerun install.ps1.' }
    & $python.Source -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,11) and sys.version_info < (3,14) else 1)'
    if ($LASTEXITCODE -ne 0) { throw 'Python 3.11, 3.12, or 3.13 is required. Select a supported Python interpreter, then rerun install.ps1.' }
}

if (-not (Test-Path -LiteralPath $VenvPython)) {
    Write-Host 'Creating the private Python environment...' -ForegroundColor Cyan
    & $python.Source -m venv (Join-Path $ProjectRoot '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the Python environment.' }
}

Push-Location $ProjectRoot
try {
    Write-Host 'Installing pinned framework and interface dependencies...' -ForegroundColor Cyan
    & $VenvPython -m pip install '.[ui,rag]'
    if ($LASTEXITCODE -ne 0) { throw 'Python package setup failed. Check the network and rerun install.ps1.' }

    New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
    foreach ($name in @('base.yaml', 'local.yaml', 'agents.yaml')) {
        $target = Join-Path $ConfigDir $name
        if (-not (Test-Path -LiteralPath $target)) {
            Copy-Item -LiteralPath (Join-Path $ProjectRoot "framework\config\$name") -Destination $target
        }
    }
    $env:CYBER_AGENT_CONFIG_DIR = $ConfigDir

    $launcher = @'
$ErrorActionPreference = 'Stop'
$env:CYBER_AGENT_CONFIG_DIR = Join-Path $env:LOCALAPPDATA 'CyberAgentFramework\config'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'The private Python environment is missing. Run install.ps1 again.' }
Push-Location $PSScriptRoot
try { & $python -m ui.launcher } finally { Pop-Location }
'@
    Set-Content -LiteralPath (Join-Path $ProjectRoot 'run-ui.ps1') -Value $launcher -Encoding utf8
    Write-Host 'Python setup is complete. Start the app with .\run-ui.ps1. The first-run screen will check and install the pinned local inference tools.' -ForegroundColor Green
} finally {
    Pop-Location
}
