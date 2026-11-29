#!/usr/bin/env powershell
[CmdletBinding()]
param(
    [ValidateSet(0, 6, 8, 16)]
    [int]$Tier = 0
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPython = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
$ConfigDir = Join-Path $env:APPDATA 'CyberAgentFramework\config'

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

Write-Host 'Checking Python and Ollama...' -ForegroundColor Cyan
$python = Get-Command python -ErrorAction SilentlyContinue
$pythonReady = $false
if ($python) {
    try {
        & $python.Source -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)' 2>$null
        $pythonReady = $LASTEXITCODE -eq 0
    } catch { $pythonReady = $false }
}
if (-not $pythonReady) {
    Install-WingetPackage 'Python.Python.3.12'
    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) { throw 'Python installed, but python.exe is still not discoverable. Restart PowerShell and rerun install.ps1.' }
    & $python.Source -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)'
    if ($LASTEXITCODE -ne 0) { throw 'Python 3.11 or newer is required.' }
}

$ollama = Get-Command ollama -ErrorAction SilentlyContinue
if (-not $ollama) {
    Install-WingetPackage 'Ollama.Ollama'
    $ollama = Get-Command ollama -ErrorAction SilentlyContinue
}
if (-not $ollama) {
    $candidate = Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe'
    if (Test-Path -LiteralPath $candidate) { $ollama = Get-Item -LiteralPath $candidate }
}
if (-not $ollama) { throw 'Ollama installation was not found. Install Ollama for Windows, then rerun setup.' }
if ($ollama -is [System.IO.FileInfo]) { $OllamaExe = $ollama.FullName } else { $OllamaExe = $ollama.Source }

if (-not (Test-Path -LiteralPath $VenvPython)) {
    Write-Host 'Creating the private Python environment...' -ForegroundColor Cyan
    & $python.Source -m venv (Join-Path $ProjectRoot '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the Python environment.' }
}
Push-Location $ProjectRoot
try {
    Write-Host 'Installing framework and UI dependencies...' -ForegroundColor Cyan
    & $VenvPython -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw 'Python package setup failed while updating pip.' }
    & $VenvPython -m pip install '.[ui,ollama]'
    if ($LASTEXITCODE -ne 0) { throw 'Python package setup failed. Check the network and rerun install.ps1.' }

    $apiReady = $false
    try { Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2 | Out-Null; $apiReady = $true } catch { }
    if (-not $apiReady) {
        Start-Process -FilePath $OllamaExe -ArgumentList 'serve' -WindowStyle Hidden
        for ($attempt = 0; $attempt -lt 60; $attempt++) {
            Start-Sleep -Seconds 1
            try { Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2 | Out-Null; $apiReady = $true; break } catch { }
        }
    }
    if (-not $apiReady) { throw 'Ollama did not start. Restart Windows, confirm Ollama is installed, and rerun setup.' }

    Write-Host 'Detecting hardware, selecting models, and downloading the recommended set...' -ForegroundColor Cyan
    $setupArgs = @('-m', 'framework.onboarding', '--config-dir', $ConfigDir, '--ollama-exe', $OllamaExe)
    if ($Tier -gt 0) { $setupArgs += @('--tier', [string]$Tier) }
    & $VenvPython @setupArgs
    if ($LASTEXITCODE -ne 0) { throw 'Model setup or the built-in sample task failed. Rerun install.ps1 to retry.' }

    $launcher = @'
$ErrorActionPreference = 'Stop'
$env:CYBER_AGENT_CONFIG_DIR = Join-Path $env:APPDATA 'CyberAgentFramework\config'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'The private Python environment is missing. Run install.ps1 again.' }
Push-Location $PSScriptRoot
try { & $python -m ui.launcher } finally { Pop-Location }
'@
    Set-Content -LiteralPath (Join-Path $ProjectRoot 'run-ui.ps1') -Value $launcher -Encoding utf8
    Write-Host 'Setup complete. Start the app with .\run-ui.ps1' -ForegroundColor Green
} finally {
    Pop-Location
}
