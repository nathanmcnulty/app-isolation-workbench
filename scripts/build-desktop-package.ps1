#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string]$OutputDirectory,
    [Parameter(Mandatory)] [Alias('SourceHead')] [ValidatePattern('^[0-9a-f]{40}$')] [string]$SourceRevision,
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string]$GuestAgent,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-f]{64}$')] [string]$GuestAgentSha256
)

# AIW runtime contract: stable PowerShell Core >=7.6; no compatibility session.
if ($PSVersionTable.PSEdition -cne 'Core' -or $PSVersionTable.PSVersion -lt [version]'7.6' -or $PSVersionTable.PSVersion.PreReleaseLabel -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') { throw 'AIW requires stable x64 PowerShell Core 7.6 or later' }
foreach ($aiwNativeModule in @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security','Microsoft.PowerShell.Archive')) { Import-Module (Join-Path $PSHOME ('Modules\'+$aiwNativeModule+'\'+$aiwNativeModule+'.psd1')) -SkipEditionCheck -ErrorAction Stop }
$PSModuleAutoLoadingPreference = 'None'
if (@(Get-PSSession | Where-Object Name -eq 'WinPSCompatSession').Count) { throw 'AIW prohibits Windows PowerShell compatibility sessions' }
$PSNativeCommandUseErrorActionPreference = $false
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'build-storage.ps1')
$verifier = Join-Path $PSScriptRoot 'verify-desktop-package.ps1'
$output = [IO.Path]::GetFullPath($OutputDirectory)
$targetTriple = 'x86_64-pc-windows-msvc'

function Write-Utf8NoBom([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text + [Environment]::NewLine, [Text.UTF8Encoding]::new($false)) }
function Get-CanonicalJsonBytes([object]$Value) { return ,([Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 30 -Compress))) }
function Get-LowerSha256([byte[]]$Bytes) { $sha = [Security.Cryptography.SHA256]::Create(); try { ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() } }
function Sort-OrdinalRecords([object[]]$Items) {
    $sorted = [Collections.Generic.List[object]]::new()
    foreach ($item in $Items) {
        $index = 0
        while ($index -lt $sorted.Count -and [StringComparer]::Ordinal.Compare([string]$sorted[$index].path, [string]$item.path) -lt 0) { $index++ }
        $sorted.Insert($index, $item)
    }
    return $sorted.ToArray()
}
function Assert-OrdinaryDirectory([string]$Path, [string]$Label) {
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw "$Label is missing: $Path" }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "$Label is a reparse point: $Path" }
}
function Assert-Source([string]$Expected) {
    $head = (& git -C $repoRoot rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $head -cne $Expected) { throw "Source HEAD differs from the supplied revision: $head" }
    $status = & git -C $repoRoot status --porcelain=v1 --untracked-files=all
    if ($LASTEXITCODE -ne 0) { throw 'Source tree status could not be resolved' }
    if ($status) { throw 'Source checkout must be clean for desktop package assembly' }
}
function Assert-LowerHash([string]$Value, [string]$Label) { if ($Value -notmatch '^[0-9a-f]{64}$') { throw "$Label must be a lowercase SHA-256" } }
Assert-Source $SourceRevision
$genericAssessmentGuide = (Get-Content -LiteralPath (Join-Path $repoRoot 'packaging\desktop\generic-assessment.txt') -Raw).TrimEnd().Replace('{SOURCE_REVISION}', $SourceRevision)
Assert-OrdinaryDirectory (Split-Path -Parent $output) 'Output parent'
if (Test-Path -LiteralPath $output) { throw "Output directory already exists; choose a fresh path: $output" }
if ($output.Equals($repoRoot, [StringComparison]::OrdinalIgnoreCase) -or $output.StartsWith($repoRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Output directory must be outside the source checkout' }
$guiManifest = Join-Path $repoRoot 'gui\Cargo.toml'
if (-not (Test-Path -LiteralPath $guiManifest -PathType Leaf)) { throw "Desktop GUI manifest is missing: $guiManifest" }
Assert-LowerHash $GuestAgentSha256 'GuestAgentSha256'
$GuestAgent = [IO.Path]::GetFullPath($GuestAgent)
if (-not (Test-Path -LiteralPath $GuestAgent -PathType Leaf)) { throw "Guest agent is missing: $GuestAgent" }
$guestItem = Get-Item -LiteralPath $GuestAgent -Force
if (($guestItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Guest agent is a reparse point' }
if ((Get-FileHash -LiteralPath $GuestAgent -Algorithm SHA256).Hash.ToLowerInvariant() -cne $GuestAgentSha256) { throw 'Guest agent bytes differ from the independently retained hash' }

$buildTarget = (Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot).targetDirectory
$builtDesktopSource = Join-Path $buildTarget "$targetTriple\release\aiw-desktop.exe"
$builtWorkerSource = Join-Path $buildTarget "$targetTriple\release\aiw-msix-worker.exe"
$builtCliSource = Join-Path $buildTarget "$targetTriple\release\aiw.exe"
[IO.Directory]::CreateDirectory($buildTarget) | Out-Null
Assert-OrdinaryDirectory $buildTarget 'Shared Cargo target directory'
Push-Location -LiteralPath $repoRoot
try {
    $targetRustFlagsName = 'CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS'
    $targetRustFlagsPath = "Env:$targetRustFlagsName"
    $hadTargetRustFlags = Test-Path $targetRustFlagsPath
    $originalTargetRustFlags = if ($hadTargetRustFlags) { (Get-Item $targetRustFlagsPath).Value } else { $null }
    $targetDirectoryPath = 'Env:CARGO_TARGET_DIR'
    $hadTargetDirectory = Test-Path $targetDirectoryPath
    $originalTargetDirectory = if ($hadTargetDirectory) { (Get-Item $targetDirectoryPath).Value } else { $null }
    try {
        Set-Item -Path $targetDirectoryPath -Value ([IO.Path]::GetFullPath($buildTarget))
        $metadataText = & cargo metadata --manifest-path ([IO.Path]::GetFullPath($guiManifest)) --format-version 1 --no-deps --locked | Out-String
        if ($LASTEXITCODE -ne 0) { throw 'GUI Cargo metadata resolution failed' }
        $metadata = $metadataText | ConvertFrom-Json
        $metadataTarget = [IO.Path]::GetFullPath([string]$metadata.target_directory)
        if (-not $metadataTarget.TrimEnd('\').Equals($buildTarget.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) { throw "GUI Cargo target directory differs from the shared target: $metadataTarget" }
        $targetRustFlags = '-C target-feature=+crt-static'
        Set-Item -Path $targetRustFlagsPath -Value $targetRustFlags
        $null = Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot
        & cargo +stable build --manifest-path ([IO.Path]::GetFullPath($guiManifest)) --locked --release --target $targetTriple | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'release aiw-desktop build failed' }
        $null = Assert-AiwBuildStoragePolicy -RepositoryRoot $repoRoot
        & cargo +stable build --locked --release --target $targetTriple -p aiw-cli -p aiw-msix-worker | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'release CLI and MSIX worker build failed' }
    }
    finally {
        if ($hadTargetRustFlags) { Set-Item -Path $targetRustFlagsPath -Value $originalTargetRustFlags } else { Remove-Item $targetRustFlagsPath -ErrorAction SilentlyContinue }
        if ($hadTargetDirectory) { Set-Item -Path $targetDirectoryPath -Value $originalTargetDirectory } else { Remove-Item $targetDirectoryPath -ErrorAction SilentlyContinue }
    }
}
finally { Pop-Location }
Assert-Source $SourceRevision
if (-not (Test-Path -LiteralPath $builtDesktopSource -PathType Leaf)) { throw "Fresh desktop executable is missing: $builtDesktopSource" }
$desktopItem = Get-Item -LiteralPath $builtDesktopSource -Force
if (($desktopItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Fresh desktop executable is a reparse point' }
$desktopHash = (Get-FileHash -LiteralPath $builtDesktopSource -Algorithm SHA256).Hash.ToLowerInvariant()
$workerItem = Get-Item -LiteralPath $builtWorkerSource -Force
if ($workerItem.PSIsContainer -or $workerItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Fresh MSIX worker is not an ordinary executable file' }
$workerHash = (Get-FileHash -LiteralPath $builtWorkerSource -Algorithm SHA256).Hash.ToLowerInvariant()
$cliItem=Get-Item -LiteralPath $builtCliSource -Force
if ($cliItem.PSIsContainer -or $cliItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Fresh CLI is not an ordinary executable file' }
$cliHash=(Get-FileHash -LiteralPath $builtCliSource -Algorithm SHA256).Hash.ToLowerInvariant()
New-Item -ItemType Directory -Path $output | Out-Null
foreach ($binary in @(
    @{source=$builtCliSource;name='aiw.exe';hash=$cliHash},
    @{source=$builtDesktopSource;name='aiw-desktop.exe';hash=$desktopHash},
    @{source=$builtWorkerSource;name='aiw-msix-worker.exe';hash=$workerHash},
    @{source=$GuestAgent;name='aiw-guest-agent.exe';hash=$GuestAgentSha256}
)) {
    $destination=Join-Path $output $binary.name
    Copy-Item -LiteralPath $binary.source -Destination $destination
    if ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant() -cne $binary.hash) { throw "Copied executable changed during assembly: $($binary.name)" }
}
Copy-Item -LiteralPath $verifier -Destination (Join-Path $output 'verify-desktop-package.ps1')
Copy-Item -LiteralPath (Join-Path $repoRoot 'LICENSE') -Destination $output
$noticePath = Join-Path $output 'THIRD-PARTY-NOTICES.txt'
try {
    $notice = & (Join-Path $PSScriptRoot 'build-third-party-notices.ps1') -RepositoryRoot $repoRoot -SourceRevision $SourceRevision
    if (-not $notice -or [string]::IsNullOrWhiteSpace($notice.text)) { throw 'Dependency notice inventory produced no text' }
    Write-Utf8NoBom $noticePath $notice.text
    Write-Warning "Candidate dependency notices: $($notice.runtimePackages) runtime-graph packages, $($notice.buildOnlyPackages) additional build/proc-macro packages. Publication review remains outstanding."
} catch {
    # An unsigned development assembly need not download more license data or
    # stop, but the fallback must remain explicitly incomplete.
    Write-Utf8NoBom $noticePath ((Get-Content -LiteralPath (Join-Path $repoRoot 'packaging\desktop\THIRD-PARTY-NOTICES.txt') -Raw).TrimEnd() + [char]10 + 'Automatic notice inventory did not complete during this build. See the build log.')
    Write-Warning "Dependency notice inventory incomplete: $($_.Exception.Message)"
}
$readme = @"
Runtime prerequisite: stable x64 PowerShell Core >=7.6 (recommended CI pin 7.6.11).
Open the verified machine runtime explicitly for PowerShell command handoffs:
  & 'C:\Program Files\PowerShell\7\pwsh.exe' -NoProfile
No runtime installation or Windows PowerShell compatibility fallback is performed.

Application Isolation Workbench — unsigned development GUI

Launch directly from this folder with:
  .\aiw-desktop.exe

This package is an unsigned development build assembled from a fresh GUI and
CLI and MSIX worker release build under the declared source revision.

$genericAssessmentGuide

Source revision: $SourceRevision
CLI SHA-256: $cliHash
Desktop SHA-256: $desktopHash
MSIX worker SHA-256: $workerHash
Guest agent SHA-256 (retained independently): $GuestAgentSha256
"@
Write-Utf8NoBom (Join-Path $output 'README.txt') $readme.TrimEnd()

$payload = @(Get-ChildItem -LiteralPath $output -Recurse -File -Force | Where-Object { $_.FullName -cne (Join-Path $output 'receipt.json') } | ForEach-Object {
    [ordered]@{ path = [IO.Path]::GetRelativePath($output, $_.FullName).Replace('\', '/'); sizeBytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
})
$payload = @(Sort-OrdinalRecords $payload)
$core = [ordered]@{ schemaVersion = 'aiw.dev/desktop-package/v0alpha4'; sourceRevision = $SourceRevision; productIds = @(); cliSha256 = $cliHash; desktopSha256 = $desktopHash; guestAgentSha256 = $GuestAgentSha256; files = $payload; receiptLast = $true }
$receiptHash = Get-LowerSha256 (Get-CanonicalJsonBytes $core)
Write-Utf8NoBom (Join-Path $output 'receipt.json') (([ordered]@{ schemaVersion = $core.schemaVersion; sourceRevision = $core.sourceRevision; productIds = $core.productIds; cliSha256 = $core.cliSha256; desktopSha256 = $core.desktopSha256; guestAgentSha256 = $core.guestAgentSha256; files = $core.files; receiptLast = $true; receiptSha256 = $receiptHash }) | ConvertTo-Json -Depth 30)
$verification = (& $verifier -PackageRoot $output -ReceiptSha256 $receiptHash -SourceRevision $SourceRevision | ConvertFrom-Json)
if ($verification.exactInventory -ne $true) { throw 'Desktop package inventory did not verify' }
Assert-Source $SourceRevision
[ordered]@{ schemaVersion = 'aiw.dev/desktop-package/v0alpha4'; sourceRevision = $SourceRevision; packageRoot = $output; receiptSha256 = $receiptHash; cliSha256 = $cliHash; desktopSha256 = $desktopHash; guestAgentSha256 = $GuestAgentSha256; products = @(); unsigned = $true; exactInventory = $true } | ConvertTo-Json -Depth 10 -Compress
