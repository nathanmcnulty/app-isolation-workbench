#Requires -Version 7.6
#Requires -PSEdition Core
# Candidate assembly only; an MSIX archive is not an isolation or installation result.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Aiw,
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$PackageSha256,
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]{2,49}$')][string]$Name,
    [Parameter(Mandatory)][ValidatePattern('^CN=[A-Za-z0-9][A-Za-z0-9 .-]{0,62}(, ?(?:O|OU|L|S|ST|C)=[A-Za-z0-9][A-Za-z0-9 .-]{0,62})*$')][string]$Publisher,
    [Parameter(Mandatory)][version]$Version,
    [ValidateSet('FullTrust','AppContainer','AppContainerInternetClient')][string]$PackageMode='FullTrust',
    [Parameter(Mandatory)][string]$Output,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$ApprovePlanSha256
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'powershell-runtime.ps1')
$null = Assert-AiwPowerShellRuntime
. (Join-Path $PSScriptRoot 'portable-msix-manifest.ps1')
. (Join-Path $PSScriptRoot 'portable-msix-verification.ps1')
. (Join-Path $PSScriptRoot 'local-directory.ps1')
. (Join-Path $PSScriptRoot 'machine-sdk.ps1')
. (Join-Path $PSScriptRoot 'portable-msix-candidate.ps1')
$root = Get-AiwExistingLocalDirectoryPath $Package
if ($Aiw -cnotmatch '^[A-Za-z]:\\' -or $Aiw.Contains('/') -or $Aiw.Contains('\\') -or [IO.Path]::GetFileName($Aiw) -ine 'aiw.exe') { throw 'Supply the absolute local path to your trusted AIW CLI.' }
$cliParent = Get-AiwExistingLocalDirectoryPath ($Aiw.Substring(0,[Math]::Max(3,$Aiw.LastIndexOf('\'))))
$cli = [IO.Path]::Combine($cliParent,'aiw.exe')
if ([IO.Path]::GetFileName($cli) -ine 'aiw.exe' -or $cli.StartsWith($root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) {
    throw 'Use your trusted AIW CLI from outside the package, never an executable supplied by the application.'
}
if ([IO.File]::GetAttributes($cli) -band [IO.FileAttributes]::ReparsePoint) { throw 'AIW CLI cannot be a redirect.' }
$cliHandle = [IO.File]::OpenRead($cli)
try {
    $cliPin=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cliHandle)).ToLowerInvariant()
    $verified = & $cli application verify-assessment-package --package $root --expected-manifest-sha256 $PackageSha256
    if ($LASTEXITCODE -ne 0) { throw 'Protected replay package verification failed; no assembly.' }
} finally { $cliHandle.Dispose() }
$source = ($verified -join [Environment]::NewLine) | ConvertFrom-Json
$logo = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot '../gui/icons/icon.png'))
$params = @{} + $PSBoundParameters
$params.Remove('Aiw')
Invoke-AiwPortableMsixCandidate @params -Source $source -LogoBytes $logo -VerificationEngine cli -VerificationEngineSha256 $cliPin
