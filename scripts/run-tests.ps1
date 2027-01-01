<#
.SYNOPSIS
    Runs the Agent-Native Debian test pyramid layers in bottom-up order and reports results.
.DESCRIPTION
    Executes unit -> integration -> story -> system via `uvx pytest`, printing live output
    and a consolidated summary table at the end. Compatible with Windows PowerShell 5.1 and 7+.
#>
[CmdletBinding()]
param(
    [switch]$IncludeSystem,
    [switch]$WithCoverage,
    [switch]$VerboseOutput
)

$ErrorActionPreference = "Continue"

if (-not (Get-Command uvx -ErrorAction SilentlyContinue)) {
    Write-Error "uvx was not found on PATH. Install uv/uvx before running this script."
    exit 1
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$HadSystemEnv = Test-Path Env:OKHAM_SYSTEM_TESTS
$PrevSystemEnv = $env:OKHAM_SYSTEM_TESTS

$Layers = @(
    @{ Name = "unit";        Path = "tests/unit";        Marker = "unit" },
    @{ Name = "integration"; Path = "tests/integration"; Marker = "integration" },
    @{ Name = "story";       Path = "tests/stories";     Marker = "story" },
    @{ Name = "system";      Path = "tests/system";      Marker = "system" }
)

$Results = @()
$OverallExit = 0

Push-Location $RepoRoot
try {
    if ($IncludeSystem) {
        $env:OKHAM_SYSTEM_TESTS = "1"
    }

    foreach ($Layer in $Layers) {
        Write-Host ""
        Write-Host ("=== Layer: {0} ({1}) ===" -f $Layer.Name, $Layer.Path) -ForegroundColor Cyan

        $PytestArgs = @()
        if ($WithCoverage) {
            $PytestArgs += @("--with", "pytest-cov")
        }
        $PytestArgs += @("pytest", $Layer.Path, "-m", $Layer.Marker)
        if ($WithCoverage -and $Layer.Name -ne "system") {
            $PytestArgs += "--cov"
        }
        if ($VerboseOutput) {
            $PytestArgs += @("-v", "-rx")
        }

        $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $CapturedLines = @()
        & uvx @PytestArgs 2>&1 | ForEach-Object {
            $Line = $_.ToString()
            $CapturedLines += $Line
            Write-Host $Line
        }
        $ExitCode = $LASTEXITCODE
        $Stopwatch.Stop()

        $SummaryLine = ($CapturedLines | Where-Object { $_ -match "^=+ .+ in [0-9\.]+s =+$" } | Select-Object -Last 1)
        if (-not $SummaryLine) {
            $SummaryLine = ($CapturedLines | Select-Object -Last 1)
        }
        if ($SummaryLine) {
            $SummaryLine = $SummaryLine.Trim("=").Trim()
        } else {
            $SummaryLine = "no summary captured"
        }

        $StatusText = if ($ExitCode -eq 0) { "PASS" } else { "FAIL (exit $ExitCode)" }
        if ($ExitCode -ne 0) {
            $OverallExit = $ExitCode
        }

        $Results += [PSCustomObject]@{
            Layer    = $Layer.Name
            Target   = $Layer.Path
            Status   = $StatusText
            Duration = ("{0:N2}s" -f $Stopwatch.Elapsed.TotalSeconds)
            Summary  = $SummaryLine
        }
    }
}
finally {
    if ($IncludeSystem) {
        if ($HadSystemEnv) {
            $env:OKHAM_SYSTEM_TESTS = $PrevSystemEnv
        } else {
            Remove-Item Env:OKHAM_SYSTEM_TESTS -ErrorAction SilentlyContinue
        }
    }
    Pop-Location
}

Write-Host ""
Write-Host "=== Test Pyramid Summary ===" -ForegroundColor Yellow
$Results | Format-Table -AutoSize

exit $OverallExit
