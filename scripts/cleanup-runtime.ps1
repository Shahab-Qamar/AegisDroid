[CmdletBinding(SupportsShouldProcess = $true)]
param([Parameter(Mandatory = $true)][ValidateSet('Full', 'Artifacts')][string]$Mode)
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$runtimeRoot = [IO.Path]::GetFullPath((Join-Path $projectRoot 'runtime'))
if (-not (Test-Path -LiteralPath (Join-Path $projectRoot 'backend\main.py'))) {
    throw 'Project root could not be verified. No files deleted.'
}

function Assert-InRuntime([string]$Path) {
    $resolved = [IO.Path]::GetFullPath($Path)
    if (-not $resolved.StartsWith($runtimeRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing path outside project runtime: $resolved"
    }
}

# These scripts intentionally clean only this checkout's default local runtime.
$defaults = @{
    AEGIS_HOME = $runtimeRoot
    AEGIS_DATA_DIR = (Join-Path $runtimeRoot 'data')
    AEGIS_DATA_DIR = (Join-Path $runtimeRoot 'data')
    UPLOAD_DIR = (Join-Path $runtimeRoot 'uploads')
    REPORT_DIR = (Join-Path $runtimeRoot 'reports')
    AEGIS_SCAN_DIR = (Join-Path $runtimeRoot 'artifacts')
    AEGIS_TEMP_DIR = (Join-Path $runtimeRoot 'tmp')
    AEGIS_CACHE_DIR = (Join-Path $runtimeRoot 'cache')
    AEGIS_LOG_DIR = (Join-Path $runtimeRoot 'logs')
    AEGIS_JADX_STATE_DIR = (Join-Path $runtimeRoot 'cache\jadx')
}
$python = Join-Path $projectRoot 'backend\.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'Backend environment missing; no cleanup performed.' }
$configCode = "import json,sys; sys.path.insert(0,sys.argv[1]); from aegis.artifacts.paths import runtime_environment; import os; print(json.dumps({'paths':runtime_environment(),'ports':[int(os.environ.get('AEGIS_BACKEND_PORT','9005')),int(os.environ.get('AEGIS_FRONTEND_PORT','5173'))]}))"
$resolvedConfig = (& $python -B -c $configCode (Join-Path $projectRoot 'backend')) | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Configuration could not be validated; no cleanup performed.' }
foreach ($property in $resolvedConfig.paths.PSObject.Properties) {
    if ($defaults.ContainsKey($property.Name)) {
        if ([IO.Path]::GetFullPath($property.Value).TrimEnd('\', '/') -ne $defaults[$property.Name].TrimEnd('\', '/')) {
            throw "Custom $($property.Name) in configuration. Default local cleanup refused."
        }
    }
}
foreach ($name in $defaults.Keys) {
    $value = [Environment]::GetEnvironmentVariable($name)
    if ($value) {
        if (-not [IO.Path]::IsPathRooted($value)) { $value = Join-Path $projectRoot $value }
        if ([IO.Path]::GetFullPath($value).TrimEnd('\', '/') -ne $defaults[$name].TrimEnd('\', '/')) {
            throw "Custom $name detected. These scripts only support the default project-local runtime. No files deleted."
        }
    }
}

foreach ($port in (@(9005, 5173) + @($resolvedConfig.ports) | Select-Object -Unique)) {
    $client = New-Object Net.Sockets.TcpClient
    try {
        $connection = $client.ConnectAsync('127.0.0.1', $port)
        try { $null = $connection.Wait(400) } catch { }
        if ($client.Connected) { throw "Aegis Droid may be running (port $port). Stop it with Ctrl+C in the launcher, then retry." }
    } finally { $client.Dispose() }
}

if (-not (Test-Path -LiteralPath $runtimeRoot)) { Write-Host 'Runtime already empty.'; return }
$rootItem = Get-Item -LiteralPath $runtimeRoot -Force
if ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked runtime folder refused.' }
if ($Mode -eq 'Full') {
    $targets = @(Get-ChildItem -LiteralPath $runtimeRoot -Force | Where-Object { $_.Name -ne 'README.md' })
} else {
    # Keep data/scans result JSON, DB/auth, reports, logs, backups and tool caches.
    $targets = @(foreach ($name in @('artifacts', 'tmp', 'uploads', 'verification')) {
        $path = Join-Path $runtimeRoot $name
        if (Test-Path -LiteralPath $path) { Get-Item -LiteralPath $path -Force }
    })
}

# Validate every target and descendant before the first mutation. Never traverse links.
foreach ($target in $targets) {
    Assert-InRuntime $target.FullName
    if ($target.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Linked target refused: $($target.FullName)" }
    if ($target.PSIsContainer) {
        foreach ($entry in Get-ChildItem -LiteralPath $target.FullName -Force -Recurse) {
            Assert-InRuntime $entry.FullName
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Linked entry refused: $($entry.FullName)" }
        }
    }
}
Write-Host "Cleanup mode: $Mode | Runtime: $runtimeRoot"
foreach ($target in $targets) {
    if ($PSCmdlet.ShouldProcess($target.FullName, 'Delete runtime content')) {
        Remove-Item -LiteralPath $target.FullName -Recurse -Force -ErrorAction Stop
    }
}
if (-not $WhatIfPreference) {
    Write-Host 'Cleanup complete. Installed tools and project source preserved.'
    if ($Mode -eq 'Full') { Write-Host 'Fresh start: run .\start-aegis.ps1 and use the normal first-start login/setup.' }
    else { Write-Host 'Saved results/login preserved. Old source viewers need extracted files and may now be unavailable.' }
}
