$ErrorActionPreference = "SilentlyContinue"

$rawInput = [Console]::In.ReadToEnd()
if ([string]::IsNullOrWhiteSpace($rawInput)) {
    Write-Output "{}"
    exit 0
}

try {
    $payload = $rawInput | ConvertFrom-Json
} catch {
    Write-Output "{}"
    exit 0
}

# Only gate normal turn completions, and never loop if a Stop hook already forced continuation.
if ($payload.continuationActive -eq $true -or $payload.terminationReason -ne "NO_TOOL_CALL") {
    Write-Output "{}"
    exit 0
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$hasSrc = Test-Path (Join-Path $repoRoot "src")
$hasTests = Test-Path (Join-Path $repoRoot "tests")
if (-not $hasSrc -and -not $hasTests) {
    Write-Output "{}"
    exit 0
}

$verifyScript = Join-Path $repoRoot ".agents\skills\autonomous-verification-loop\scripts\verify.ps1"
if (-not (Test-Path $verifyScript)) {
    Write-Output "{}"
    exit 0
}

try {
    Push-Location $repoRoot -ErrorAction Stop
    try {
        $output = & powershell -NoProfile -ExecutionPolicy Bypass -File $verifyScript 2>&1 | Out-String
        $exitCode = $LASTEXITCODE
    } finally {
        Pop-Location
    }
} catch {
    Write-Output "{}"
    exit 0
}

if ($exitCode -is [int] -and $exitCode -ne 0) {
    # Extract failing step blocks so pytest output cannot truncate ruff/mypy errors.
    $sections = ($output -split "(?m)^=== ") | Where-Object { $_ -match "FAILED:" }
    if ($sections) {
        $summary = (($sections | ForEach-Object { "=== " + $_.Trim() }) -join "`n`n")
        if ($summary.Length -gt 2500) {
            $summary = $summary.Substring(0, 2500) + "`n... (truncated)"
        }
    } else {
        $summary = ($output -split "`r?`n" | Select-Object -Last 25) -join "`n"
    }

    $reason = "Verification failed before finishing. Fix the root cause and re-run verify.ps1:`n$summary"
    $result = @{
        decision = "continue"
        reason   = $reason
    } | ConvertTo-Json -Compress
    Write-Output $result
    exit 0
}

Write-Output "{}"
exit 0
