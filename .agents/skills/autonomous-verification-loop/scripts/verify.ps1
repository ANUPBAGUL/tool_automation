param(
    [string]$Target = "",
    [switch]$SkipE2E,
    [switch]$AllowMissingTools
)

$ErrorActionPreference = "Stop"
$Failed = $false

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")).Path

function Resolve-Tool {
    param([string]$Name)
    $venvPath = Join-Path $RepoRoot ".venv\Scripts\$Name.exe"
    if (Test-Path $venvPath) {
        return $venvPath
    }
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    return $null
}

function Handle-MissingTool {
    param([string]$ToolName)
    if ($AllowMissingTools) {
        Write-Host "SKIPPED: $ToolName not found in .venv or on PATH" -ForegroundColor Yellow
    } else {
        Write-Host "FAILED: required tool '$ToolName' not found in .venv or on PATH" -ForegroundColor Red
        $script:Failed = $true
    }
}

function Run-Step {
    param(
        [string]$Name,
        [string]$Executable,
        [string[]]$Arguments
    )
    Write-Host "`n=== $Name ===" -ForegroundColor Cyan
    Write-Host "> $Executable $($Arguments -join ' ')" -ForegroundColor DarkGray
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: $Name (exit $LASTEXITCODE)" -ForegroundColor Red
        $script:Failed = $true
    } else {
        Write-Host "PASSED: $Name" -ForegroundColor Green
    }
}

Push-Location $RepoRoot
try {
    $HasSrc = Test-Path "src"
    $HasTests = Test-Path "tests"

    $ruff = Resolve-Tool "ruff"
    if ($ruff) {
        Run-Step "Ruff lint" $ruff @("check", ".")
        Run-Step "Ruff format check" $ruff @("format", "--check", ".")
    } elseif ($HasSrc -or $HasTests) {
        Handle-MissingTool "ruff"
    } else {
        Write-Host "SKIPPED: ruff not found (no src/ or tests/ yet)" -ForegroundColor Yellow
    }

    if ($HasSrc) {
        $mypy = Resolve-Tool "mypy"
        if ($mypy) {
            Run-Step "Mypy strict" $mypy @("--strict", "src")
        } else {
            Handle-MissingTool "mypy"
        }
    } else {
        Write-Host "SKIPPED: src/ directory does not exist yet" -ForegroundColor Yellow
    }

    if ($HasTests) {
        $pytest = Resolve-Tool "pytest"
        if ($pytest) {
            $pytestArgs = @()
            if ($Target) {
                $pytestArgs += $Target
            }
            if ($SkipE2E) {
                $pytestArgs += @("-m", "not e2e")
            }
            Run-Step "Pytest" $pytest $pytestArgs
        } else {
            Handle-MissingTool "pytest"
        }
    } else {
        Write-Host "SKIPPED: tests/ directory does not exist yet" -ForegroundColor Yellow
    }
} finally {
    Pop-Location
}

if ($Failed) {
    Write-Host "`nVERIFICATION FAILED" -ForegroundColor Red
    exit 1
}

Write-Host "`nVERIFICATION COMPLETE" -ForegroundColor Green
exit 0
