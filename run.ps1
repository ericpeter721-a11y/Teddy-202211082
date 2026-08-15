<#
    WiFi Auditor - launcher
    -----------------------
    Boots the reskinned WiFi Auditor (this Teddy-202211082 copy).

    Usage:
        Right-click this file  ->  "Run with PowerShell"
        or from a PowerShell prompt in this folder:  .\run.ps1

    First run creates a local .venv and installs dependencies; later
    runs reuse it, so they start almost instantly.

    If you get "running scripts is disabled on this system", start it with:
        powershell -ExecutionPolicy Bypass -File .\run.ps1
#>

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

Write-Host ""
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "  WiFi Auditor  -  Romer command center" -ForegroundColor Cyan
Write-Host "==============================================" -ForegroundColor Cyan

# --- AI (Ollama) config: only set when not already provided in the shell ---
if (-not $env:AI_API_BASE) { $env:AI_API_BASE = 'http://127.0.0.1:11434/v1' }
if (-not $env:AI_API_KEY)  { $env:AI_API_KEY  = 'ollama' }
if (-not $env:AI_MODEL)    { $env:AI_MODEL    = 'tinyllama' }
Write-Host ("  AI model : {0}  ({1})" -f $env:AI_MODEL, $env:AI_API_BASE) -ForegroundColor DarkGray

# --- Find a system Python to bootstrap the venv (python, then py -3) ---
$sysPython = $null
$pyArgs    = @()
if (Get-Command python -ErrorAction SilentlyContinue) {
    $sysPython = 'python'
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    $sysPython = 'py'; $pyArgs = @('-3')
} else {
    Write-Host ""
    Write-Host "  ERROR: Python 3 was not found on PATH." -ForegroundColor Red
    Write-Host "  Install it from https://www.python.org/downloads/ and re-run." -ForegroundColor Red
    Write-Host ""
    Read-Host "Press Enter to close"
    exit 1
}

# --- Create the virtual environment on first run ---
$venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPython)) {
    Write-Host "  Creating virtual environment (.venv) ..." -ForegroundColor Yellow
    & $sysPython @pyArgs -m venv .venv
}

# --- Install / update dependencies ---
Write-Host "  Installing dependencies from requirements.txt ..." -ForegroundColor Yellow
& $venvPython -m pip install --upgrade pip *> $null
& $venvPython -m pip install -r requirements.txt

# --- Launch -----------------------------------------------------------------
Write-Host ""
Write-Host "  Starting on  http://localhost:5000" -ForegroundColor Green
Write-Host "  Login: admin / admin123     (press Ctrl+C to stop)" -ForegroundColor DarkGray
Write-Host "  Tip: after it starts, hard-refresh the page with Ctrl+F5" -ForegroundColor DarkGray
Write-Host ""

& $venvPython app\main.py

# Keep the window open if the app exits (e.g. on an error) so you can read it.
Write-Host ""
Read-Host "App stopped. Press Enter to close"
