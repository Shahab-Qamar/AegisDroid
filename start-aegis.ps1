param([switch]$NoBrowser)
$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot 'backend\.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'Backend environment missing. Run .\setup-aegis.ps1 first.' }
$arguments = @((Join-Path $PSScriptRoot 'scripts\run-dev.py'))
if ($NoBrowser) { $arguments += '--no-browser' }
& $python -B @arguments
exit $LASTEXITCODE
