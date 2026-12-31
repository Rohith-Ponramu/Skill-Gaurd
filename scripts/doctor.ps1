<#
.SYNOPSIS
    SkillGuard Windows environment doctor (read-only).
#>
$ErrorActionPreference = "Continue"

# Refresh PATH from registry so newly installed tools are visible
$env:Path = "$([Environment]::GetEnvironmentVariable('Path','Machine'));$([Environment]::GetEnvironmentVariable('Path','User'))"

Write-Host "=== SkillGuard Windows Doctor ===" -ForegroundColor Cyan
Write-Host "PSVersion : $($PSVersionTable.PSVersion)"

$tools = @("git", "py", "python", "uv", "gh", "skillspector", "skill-scanner", "docker", "podman", "cosign")
foreach ($t in $tools) {
    $cmd = Get-Command $t -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) {
        Write-Host ("  {0,-15} : FOUND ({1})" -f $t, $cmd.Source) -ForegroundColor Green
    } else {
        Write-Host ("  {0,-15} : MISSING" -f $t) -ForegroundColor Yellow
    }
}

Write-Host "`n=== Versions ===" -ForegroundColor Cyan
foreach ($check in @(
    @{ Name = "git"; Args = @("--version") },
    @{ Name = "python"; Args = @("--version") },
    @{ Name = "uv"; Args = @("--version") },
    @{ Name = "gh"; Args = @("--version") }
)) {
    if (Get-Command $check.Name -ErrorAction SilentlyContinue) {
        $out = & $check.Name @($check.Args) 2>&1 | Select-Object -First 1
        Write-Host ("  {0,-15} : {1}" -f $check.Name, $out)
    }
}

Write-Host "`n=== Virtual Environment ===" -ForegroundColor Cyan
if (Test-Path ".venv\Scripts\skillguard.exe") {
    Write-Host "  .venv           : READY (skillguard.exe installed)" -ForegroundColor Green
} else {
    Write-Host "  .venv           : NOT READY (run scripts\setup-windows.ps1)" -ForegroundColor Yellow
}
