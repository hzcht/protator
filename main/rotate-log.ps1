# Rotate one log file once it exceeds -MaxMB, keeping -Keep generations
# (<path>.1 newest ... <path>.<Keep> oldest).
#
# start.ps1 uses this for data/instance_err.log: that file is a raw stderr
# redirect (the daemon mirrors every file-log line to stderr), so it has no
# size cap of its own and grew to 54 MB in 12 days. A locked file only warns:
# failing to rotate must never stop the daemon from starting.
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [int]$MaxMB = 32,
    [int]$Keep = 2
)

$ErrorActionPreference = "Stop"
if ($MaxMB -lt 1) { $MaxMB = 32 }
if ($Keep -lt 1) { $Keep = 1 }
if (-not (Test-Path -LiteralPath $Path)) { exit 0 }

$size = (Get-Item -LiteralPath $Path).Length
if ($size -le ($MaxMB * 1MB)) { exit 0 }

# Shift .N-1 -> .N first, so the oldest generation is the one dropped.
for ($i = $Keep - 1; $i -ge 1; $i--) {
    $from = "$Path.$i"
    if (-not (Test-Path -LiteralPath $from)) { continue }
    $to = "$Path.$($i + 1)"
    Remove-Item -LiteralPath $to -Force -ErrorAction SilentlyContinue
    try {
        Move-Item -LiteralPath $from -Destination $to
    } catch {
        Write-Warning "rotate $from -> $to failed: $_"
    }
}
Remove-Item -LiteralPath "$Path.1" -Force -ErrorAction SilentlyContinue
try {
    Move-Item -LiteralPath $Path -Destination "$Path.1"
    Write-Host ("rotated {0} ({1:N1} MB > {2} MB)" -f (Split-Path -Leaf $Path), ($size / 1MB), $MaxMB)
} catch {
    Write-Warning "rotate $Path failed: $_"
}
exit 0
