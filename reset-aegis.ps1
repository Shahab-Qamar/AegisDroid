[CmdletBinding(SupportsShouldProcess = $true)]
param()
# Explicit invocation requests a full local reset; -WhatIf previews the targets.
& (Join-Path $PSScriptRoot 'scripts\cleanup-runtime.ps1') -Mode Full -WhatIf:$WhatIfPreference
