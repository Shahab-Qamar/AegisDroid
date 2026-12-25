[CmdletBinding(SupportsShouldProcess = $true)]
param()
& (Join-Path $PSScriptRoot 'scripts\cleanup-runtime.ps1') -Mode Artifacts -WhatIf:$WhatIfPreference
