#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [Parameter(Mandatory)]$Review,
    [Parameter(Mandatory)]$BuildReceipt,
    [Parameter(Mandatory)][string]$SignedCopy,
    [string]$Unsigned = $BuildReceipt.path
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'powershell-runtime.ps1')
$null = Assert-AiwPowerShellRuntime
. (Join-Path $PSScriptRoot 'local-directory.ps1')
. (Join-Path $PSScriptRoot 'portable-msix-manifest.ps1')
. (Join-Path $PSScriptRoot 'machine-sdk.ps1')
. (Join-Path $PSScriptRoot 'portable-msix-verification.ps1')
. (Join-Path $PSScriptRoot 'signed-portable-msix-verification.ps1')
Test-AiwSignedCopy $Review $BuildReceipt $Unsigned $SignedCopy
