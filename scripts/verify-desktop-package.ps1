#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string]$PackageRoot,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-f]{64}$')] [string]$ReceiptSha256,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-f]{40}$')] [string]$SourceRevision
)

# AIW runtime contract: stable PowerShell Core >=7.6; no compatibility session.
if ($PSVersionTable.PSEdition -cne 'Core' -or $PSVersionTable.PSVersion -lt [version]'7.6' -or $PSVersionTable.PSVersion.PreReleaseLabel -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') { throw 'AIW requires stable x64 PowerShell Core 7.6 or later' }
foreach ($aiwNativeModule in @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security','Microsoft.PowerShell.Archive')) { Import-Module (Join-Path $PSHOME ('Modules\'+$aiwNativeModule+'\'+$aiwNativeModule+'.psd1')) -SkipEditionCheck -ErrorAction Stop }
$PSModuleAutoLoadingPreference = 'None'
if (@(Get-PSSession | Where-Object Name -eq 'WinPSCompatSession').Count) { throw 'AIW prohibits Windows PowerShell compatibility sessions' }
$PSNativeCommandUseErrorActionPreference = $false
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PackageRoot)).TrimEnd('\')
$receiptPath = Join-Path $root 'receipt.json'

function Get-CanonicalJsonBytes([object]$Value) {
    $json = $Value | ConvertTo-Json -Depth 30 -Compress
    return ,([Text.UTF8Encoding]::new($false).GetBytes($json))
}

function Get-LowerSha256([byte[]]$Bytes) {
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha256.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $sha256.Dispose() }
}

function Sort-OrdinalStrings([string[]]$Values) {
    $sorted = [string[]]@($Values)
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    return $sorted
}

function Assert-Ordinary([string]$Path, [string]$Label, [switch]$Directory) {
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { throw "$Label is missing" }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "$Label is a reparse point" }
    if ($item.PSIsContainer -ne [bool]$Directory) { throw "$Label has an unexpected file type" }
    return $item
}

$null = Assert-Ordinary $root 'Package root' -Directory
$receiptItem = Assert-Ordinary $receiptPath 'Package receipt'
if ($receiptItem.Length -gt 1048576) { throw 'Package receipt exceeds the bounded contract' }
$rootPrefix = $root.TrimEnd('\') + '\'

$receipt = Get-Content -Raw -LiteralPath $receiptPath | ConvertFrom-Json
$historicalProducts = @('notepad-plus-plus', 'notepad-plus-plus-interactive')
$currentProducts = @('notepad-plus-plus', 'notepad-plus-plus-interactive', 'bambu-studio')
$neutral = $receipt.schemaVersion -ceq 'aiw.dev/desktop-package/v0alpha4'
$expectedProducts = @()
if ($receipt.schemaVersion -ceq 'aiw.dev/desktop-package/v0alpha1') { $expectedProducts = $historicalProducts }
elseif ($receipt.schemaVersion -cin @('aiw.dev/desktop-package/v0alpha2','aiw.dev/desktop-package/v0alpha3')) { $expectedProducts = $currentProducts }
if ((-not $neutral -and $expectedProducts.Count -eq 0) -or
    ($neutral -and ($receipt.productIds -isnot [array] -or $receipt.productIds.Count -ne 0)) -or
    $receipt.receiptLast -ne $true -or
    $receipt.sourceRevision -cne $SourceRevision -or
    (ConvertTo-Json @($receipt.productIds) -Compress) -cne (ConvertTo-Json @($expectedProducts) -Compress)) {
    throw 'Package receipt does not match the closed desktop package contract'
}

$records = @($receipt.files)
if ($records.Count -eq 0) { throw 'Package receipt has no payload records' }
$recordPaths = @($records | ForEach-Object { [string]$_.path })
$sortedRecordPaths = Sort-OrdinalStrings $recordPaths
if ((ConvertTo-Json $recordPaths -Compress) -cne (ConvertTo-Json $sortedRecordPaths -Compress)) { throw 'Package receipt paths are not sorted' }
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$safeRecords = foreach ($record in $records) {
    $relative = [string]$record.path
    if ($relative -eq 'receipt.json' -or $relative -notmatch '^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$' -or [IO.Path]::IsPathRooted($relative)) { throw "Package receipt contains an unsafe path: $relative" }
    if (-not $seen.Add($relative)) { throw "Package receipt contains duplicate paths: $relative" }
    if ([string]$record.sha256 -notmatch '^[0-9a-f]{64}$' -or [long]$record.sizeBytes -lt 0) { throw "Package receipt contains an invalid file record: $relative" }
    [ordered]@{ path = $relative; sizeBytes = [long]$record.sizeBytes; sha256 = [string]$record.sha256 }
}

$receiptCore = [ordered]@{
    schemaVersion = [string]$receipt.schemaVersion
    sourceRevision = [string]$receipt.sourceRevision
    productIds = @($receipt.productIds)
    cliSha256 = [string]$receipt.cliSha256
    desktopSha256 = [string]$receipt.desktopSha256
    guestAgentSha256 = [string]$receipt.guestAgentSha256
    files = @($safeRecords)
    receiptLast = $true
}
$calculatedReceiptSha256 = Get-LowerSha256 (Get-CanonicalJsonBytes $receiptCore)
if ($calculatedReceiptSha256 -cne $ReceiptSha256 -or [string]$receipt.receiptSha256 -cne $ReceiptSha256) { throw 'Package receipt identity differs from the independently supplied hash' }
if ([string]$receipt.cliSha256 -notmatch '^[0-9a-f]{64}$' -or [string]$receipt.desktopSha256 -notmatch '^[0-9a-f]{64}$' -or [string]$receipt.guestAgentSha256 -notmatch '^[0-9a-f]{64}$') { throw 'Package executable or guest-agent identities are invalid' }

foreach ($record in $safeRecords) {
    $relative = [string]$record.path
    $segments = $relative.Split('/')
    $parent = $root
    if ($segments.Count -gt 1) {
        foreach ($segment in $segments[0..($segments.Count - 2)]) {
            $parent = Join-Path $parent $segment
            $null = Assert-Ordinary $parent "Package payload parent for $relative" -Directory
        }
    }
    $path = [IO.Path]::GetFullPath((Join-Path $root ($relative.Replace('/', '\'))))
    if (-not $path.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) { throw "Package payload escapes the package root: $relative" }
    $item = Assert-Ordinary $path "Package payload $relative"
    if ($item.Length -ne [long]$record.sizeBytes) { throw "Package payload size differs from receipt: $relative" }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne [string]$record.sha256) { throw "Package payload hash differs from receipt: $relative" }
}

$reparse = Get-ChildItem -LiteralPath $root -Recurse -Force | Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 }
if ($reparse) { throw 'Package tree contains a reparse point' }
if ($neutral -and @(Get-ChildItem -LiteralPath $root -Directory -Force).Count) { throw 'Current desktop package must contain only flat AIW files' }
# Compare paths within the package so the spelling of its absolute root is immaterial.
$actualPaths = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force |
    ForEach-Object { [IO.Path]::GetRelativePath($root, $_.FullName).Replace('\', '/') } |
    Where-Object { $_ -cne 'receipt.json' })
$actualPaths = Sort-OrdinalStrings $actualPaths
if ((ConvertTo-Json $actualPaths -Compress) -cne (ConvertTo-Json $recordPaths -Compress)) { throw 'Package inventory contains missing or unexpected files' }

$required = @('aiw.exe', 'aiw-desktop.exe', 'README.txt', 'LICENSE', 'verify-desktop-package.ps1')
if ($neutral) { $required += @('aiw-guest-agent.exe','aiw-msix-worker.exe','THIRD-PARTY-NOTICES.txt') }
else { $required += @( 'product/notepad-plus-plus/manifest.json', 'product/notepad-plus-plus/project.yaml', 'product/notepad-plus-plus/tools/aiw-guest-agent.exe', 'product/notepad-plus-plus-interactive/manifest.json', 'product/notepad-plus-plus-interactive/project.yaml', 'product/notepad-plus-plus-interactive/tools/aiw-guest-agent.exe') }
if ($receipt.schemaVersion -cin @('aiw.dev/desktop-package/v0alpha2','aiw.dev/desktop-package/v0alpha3')) { $required += @('product/bambu-studio/manifest.json', 'product/bambu-studio/project.json', 'product/bambu-studio/tools/aiw-guest-agent.exe') }
if ($receipt.schemaVersion -ceq 'aiw.dev/desktop-package/v0alpha3') { $required += 'aiw-msix-worker.exe' }
foreach ($path in $required) { if (-not $seen.Contains($path) -or ($neutral -and $recordPaths -cnotcontains $path)) { throw "Closed package file is missing: $path" } }
if ($seen.Count -ne $required.Count) { throw 'Package receipt contains files outside the closed desktop contract' }

$executables=@(@{ path = 'aiw.exe'; expected = [string]$receipt.cliSha256 }, @{ path = 'aiw-desktop.exe'; expected = [string]$receipt.desktopSha256 })
if ($neutral) { $executables += @{path='aiw-guest-agent.exe';expected=[string]$receipt.guestAgentSha256} }
foreach ($exe in $executables) {
    $record = $null
    foreach ($candidate in @($safeRecords)) { if ([string]$candidate.path -ceq $exe.path) { $record = $candidate; break } }
    if ($null -eq $record -or [string]$record.sha256 -cne $exe.expected) { throw "Executable identity is not bound by the receipt: $($exe.path)" }
}

if (-not $neutral) {
foreach ($product in @(
    @{ directory = 'notepad-plus-plus'; id = 'notepad-plus-plus-local-settings'; scenario = 'install-launch-close'; project = 'project.yaml'; noLaunchProfile = $false },
    @{ directory = 'notepad-plus-plus-interactive'; id = 'notepad-plus-plus-interactive'; scenario = 'install-launch-close'; project = 'project.yaml'; noLaunchProfile = $true },
    $(if ($receipt.schemaVersion -cin @('aiw.dev/desktop-package/v0alpha2','aiw.dev/desktop-package/v0alpha3')) { @{ directory = 'bambu-studio'; id = 'bambu-studio-export'; scenario = 'local-file-export'; project = 'project.json'; noLaunchProfile = $true } })
)) {
    if ($null -eq $product) { continue }
    $productRoot = Join-Path $root "product\$($product.directory)"
    $manifestPath = Join-Path $productRoot 'manifest.json'
    $projectPath = Join-Path $productRoot $product.project
    $guestPath = Join-Path $productRoot 'tools\aiw-guest-agent.exe'
    $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
    if (@($manifest.PSObject.Properties.Name) -ccontains 'guestAgentControlSourceSha256' -and
        [string]$manifest.guestAgentControlSourceSha256 -cnotmatch '^[0-9a-f]{64}$') {
        throw 'Optional guest control-source enrollment identity is invalid'
    }
    if ($manifest.schemaVersion -cne 'aiw.dev/admin-product-assets/v0alpha1' -or $manifest.productId -cne $product.id -or $manifest.projectPath -cne $product.project -or $manifest.guestAgentPath -cne 'tools/aiw-guest-agent.exe' -or $manifest.scenarioId -cne $product.scenario -or ($product.noLaunchProfile -and (@($manifest.PSObject.Properties.Name) -ccontains 'launchProfilePath' -or @($manifest.PSObject.Properties.Name) -ccontains 'launchProfileSha256'))) { throw "Product manifest does not match its fixed contract: $($product.directory)" }
    if ((Get-FileHash -LiteralPath $projectPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne [string]$manifest.projectSha256 -or (Get-FileHash -LiteralPath $guestPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne [string]$manifest.guestAgentSha256 -or [string]$manifest.guestAgentSha256 -cne [string]$receipt.guestAgentSha256) { throw "Product asset identity differs from its manifest or receipt: $($product.directory)" }
}

}

[ordered]@{ schemaVersion = 'aiw.dev/desktop-package-verification/v0alpha1'; packageSchemaVersion = $receipt.schemaVersion; sourceRevision = $SourceRevision; receiptSha256 = $calculatedReceiptSha256; filesVerified = $records.Count; exactInventory = $true } | ConvertTo-Json -Compress
