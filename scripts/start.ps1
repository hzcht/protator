# Start protator as a background process (no console window).
# Safe to re-run: stops any existing instance first, so it also doubles as a
# restart. Useful for ops:
#   .\start.ps1               normal start
#   .\start.ps1 -Config alt   different config file
#   .\start.ps1 -NoBuild      use the existing bin/protator.exe as-is
#   .\start.ps1 -Check        validate config + files, then exit (no daemon)
# data/instance_err.log (the daemon's stderr) is rotated on start when it
# exceeds -MaxErrLogMB (default 32, -KeepErrLogs generations, default 2).
param(
    [string]$Config = "config/config.toml",
    [switch]$Check,
    [switch]$NoBuild,
    [switch]$Debug,
    [int]$MaxErrLogMB = 32,
    [int]$KeepErrLogs = 2
)

$ErrorActionPreference = "Stop"

$root = Split-Path $PSScriptRoot -Parent
$exe = Join-Path $root "bin/protator.exe"

# Stop the old instance BEFORE building: Windows denies writing a running
# exe, so build-first broke every restart by default. Match by path, not
# name (-Name "main" would kill unrelated main.exe processes).
$old = @(Get-Process -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path -eq $exe })
if ($old) {
    # Prefer the graceful stop (cooperative shutdown + save); it lives next
    # to this script and falls back to a hard kill on its own.
    & (Join-Path $PSScriptRoot "stop.ps1")
    foreach ($p in $old) {
        try { $p.WaitForExit(5000) | Out-Null } catch { }
    }
    $still = @(Get-Process -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path -eq $exe })
    if ($still) {
        $still | Stop-Process -Force
        Write-Host "stopped old instance(s) after timeout: $($still.Id -join ', ')"
    } else {
        Write-Host "stopped old instance(s): $($old.Id -join ', ')"
    }
}

# Rebuild by default. Skipping this is how you end up running yesterday's
# binary: a stale main.exe in this directory is silently "the app", and the
# symptom is a fix that looks like it did nothing (e.g. an admin page that
# never got its new routes).
if (-not $Check -and -not $NoBuild) {
    New-Item -ItemType Directory -Force -Path (Join-Path $root "bin") | Out-Null
        Push-Location $root
    try {
        Write-Host "building..."
        & go build -tags with_utls -o $exe ./cmd/protator
        if ($LASTEXITCODE -ne 0) {
            Write-Error "go build failed (exit $LASTEXITCODE)"
            exit 1
        }
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path $exe)) {
    Write-Error "protator.exe not found in bin (run 'go build -tags with_utls -o bin/protator.exe ./cmd/protator' first)"
    exit 1
}
if (-not (Test-Path (Join-Path $root $Config))) {
    Write-Error "config file not found: $Config"
    exit 1
}

if ($Check) {
    & $exe -config (Join-Path $root $Config) -check
    exit $LASTEXITCODE
}

# The daemon reads config/ and data/ by relative path, so its working
# directory must be the repo root — ".." resolved against the invoker's CWD
# (the old bug) put those paths outside the repo and started with an empty
# queue and no sites every time the script was run from elsewhere.
$argList = @("-config", (Join-Path $root $Config))
if ($Debug) { $argList += "-debug" }

# data/instance_err.log is the daemon's stderr redirect below. The file sink
# mirrors every file-log line to stderr, so this file is a second full copy of
# the logs with no cap of its own; rotate it on every start.
$errLog = Join-Path $root "data/instance_err.log"
& (Join-Path $PSScriptRoot "rotate-log.ps1") -Path $errLog -MaxMB $MaxErrLogMB -Keep $KeepErrLogs
Start-Process -FilePath $exe `
    -ArgumentList $argList `
    -WorkingDirectory $root `
    -WindowStyle Hidden `
    -RedirectStandardError $errLog

Start-Sleep -Seconds 1
$p = @(Get-Process -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path -eq $exe })
if (-not $p) {
    Write-Error "instance failed to start - see $errLog"
    exit 1
}
Write-Host "started pid(s): $($p.Id -join ', ')"
