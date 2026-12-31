#Requires -Version 7.6
#Requires -PSEdition Core
# Explicit local maintainer action. Dry run unless -Apply is supplied.
[CmdletBinding()]
param([switch]$Apply)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'build-storage.ps1')
Invoke-AiwBuildLibraryPrune -RepositoryRoot (Split-Path $PSScriptRoot -Parent) -Apply:$Apply | ConvertTo-Json -Depth 4