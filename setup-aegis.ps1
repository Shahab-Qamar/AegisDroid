param()
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $bootstrap = Join-Path $PSScriptRoot '.bootstrap\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $bootstrap)) {
        & python -m venv .bootstrap
        if ($LASTEXITCODE -ne 0) { throw 'Python bootstrap environment creation failed.' }
    }
    & $bootstrap -m pip install uv==0.13.7
    if ($LASTEXITCODE -ne 0) { throw 'uv bootstrap failed.' }
    $uv = Join-Path $PSScriptRoot '.bootstrap\Scripts\uv.exe'
    $env:UV_PYTHON_INSTALL_DIR = Join-Path $PSScriptRoot '.python'
    & $uv python install 3.13.18 --no-bin --no-registry
    if ($LASTEXITCODE -ne 0) { throw 'Python runtime setup failed.' }
    & $uv sync --project backend --python 3.13.18 --extra dev --locked --inexact
    if ($LASTEXITCODE -ne 0) { throw 'Locked backend setup failed.' }
    $python = Join-Path $PSScriptRoot 'backend\.venv\Scripts\python.exe'
    & $python scripts/setup-tools.py
    if ($LASTEXITCODE -ne 0) { throw 'Tool setup failed.' }
    Push-Location frontend
    try { & npm.cmd ci; if ($LASTEXITCODE -ne 0) { throw 'Frontend setup failed.' } }
    finally { Pop-Location }
    & $uv pip check --python $python
    if ($LASTEXITCODE -ne 0) { throw 'Dependency consistency check failed.' }
    Write-Host 'Setup complete. Start with .\start-aegis.ps1'
}
finally { Pop-Location }
