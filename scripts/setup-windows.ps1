<#
.SYNOPSIS
    Repeatable, safe Windows setup script for SkillGuard development and CLI usage.
.DESCRIPTION
    - Verifies Git and Python 3.11+ are installed.
    - Installs uv via winget if missing (using --source winget to avoid msstore prompts).
    - Creates/updates .venv and installs SkillGuard with dev dependencies.
    - Runs skillguard doctor and pytest summary check without executing untrusted code.
#>
param(
    [switch]$SkipTests,
    [switch]$InstallOptionalScanners
)

$ErrorActionPreference = "Stop"

function Refresh-Path {
    $env:Path = "$([Environment]::GetEnvironmentVariable('Path','Machine'));$([Environment]::GetEnvironmentVariable('Path','User'))"
}

Refresh-Path
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    Write-Host "=== SkillGuard Windows Setup ===" -ForegroundColor Cyan

    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        throw "Git is not installed. Install via: winget install --id Git.Git --source winget"
    }
    if (-not (Get-Command python -ErrorAction SilentlyContinue) -and -not (Get-Command py -ErrorAction SilentlyContinue)) {
        throw "Python 3.11+ is not installed. Install via: winget install --id Python.Python.3.13 --source winget"
    }

    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        Write-Host "Installing uv via official winget package..." -ForegroundColor Yellow
        winget install --id astral-sh.uv --source winget --accept-source-agreements --accept-package-agreements --silent
        Refresh-Path
    }

    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        throw "uv installation did not place uv on PATH. Restart your terminal and rerun this script."
    }

    Write-Host "Syncing Python environment with uv..." -ForegroundColor Cyan
    uv sync --all-extras
    if ($LASTEXITCODE -ne 0) {
        throw "uv sync failed with exit code $LASTEXITCODE"
    }

    if ($InstallOptionalScanners) {
        Write-Host "Attempting optional upstream scanner installs (isolated uv tools)..." -ForegroundColor Cyan
        uv tool install --python 3.12 git+https://github.com/NVIDIA/skillspector.git
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "NVIDIA SkillSpector install failed or unavailable in this environment."
        }
        uv tool install --python 3.12 skill-scanner
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Cisco Skill Scanner install failed or unavailable in this environment."
        }
    }

    Write-Host "Verifying CLI installation..." -ForegroundColor Cyan
    uv run skillguard doctor
    if ($LASTEXITCODE -ne 0) {
        throw "skillguard doctor exited with $LASTEXITCODE"
    }

    if (-not $SkipTests) {
        Write-Host "Running test suite..." -ForegroundColor Cyan
        uv run pytest
        if ($LASTEXITCODE -ne 0) {
            throw "pytest failed with exit code $LASTEXITCODE"
        }
    }

    Write-Host "`nSetup complete!" -ForegroundColor Green
}
finally {
    Pop-Location
}
