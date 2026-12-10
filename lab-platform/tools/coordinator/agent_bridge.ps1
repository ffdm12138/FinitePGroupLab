[CmdletBinding()]
param(
    [string]$Provider = "generic",
    [string]$Root = ""
)

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$bridgePy = Join-Path $scriptDir "agent_bridge.py"

# Configure an absolute Python executable; no implicit PATH fallback.
$ErrorActionPreference = "Stop"
$python = $env:FPG_PYTHON
if (-not $python -or -not (Test-Path -LiteralPath $python -PathType Leaf)) {
    [Console]::Error.WriteLine("VERIFIED_PYTHON311_REQUIRED")
    exit 127
}
$env:PYTHONIOENCODING = "utf-8"
$arguments = @("-B", "-X", "utf8", $bridgePy, "--provider", $Provider)
if ($Root) { $arguments += @("--root", $Root) }
& $python @arguments
exit $LASTEXITCODE
