#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$CoreDirectory,
    [Parameter(Mandatory)] [string]$DesktopDirectory,
    [Parameter(Mandatory)] [string]$TextDirectory,
    [Parameter(Mandatory)] [string]$ManifestPath,
    [Parameter(Mandatory)] [string]$ManifestSha256,
    [Parameter(Mandatory)] [string]$SourceRevision,
    [Parameter(Mandatory)] [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or $PSVersionTable.PSEdition -cne 'Core' -or
    $PSVersionTable.PSVersion -lt [version]'7.6' -or $PSVersionTable.PSVersion.PreReleaseLabel -or
    [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'Distribution assembly requires stable x64 PowerShell Core 7.6 or later on Windows'
}
foreach ($module in @('Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility')) {
    Import-Module (Join-Path $PSHOME ('Modules\' + $module + '\' + $module + '.psd1')) -SkipEditionCheck
}
$PSModuleAutoLoadingPreference = 'None'
if (@(Get-PSSession | Where-Object Name -eq 'WinPSCompatSession').Count) {
    throw 'AIW prohibits Windows PowerShell compatibility sessions'
}
if ($ManifestSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $SourceRevision -cnotmatch '\A[0-9a-f]{40}\z') {
    throw 'Supply a lowercase manifest SHA-256 and full lowercase source revision'
}

function Resolve-LocalPath([string]$Path) {
    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ($resolved -notmatch '\A[A-Za-z]:\\' -or $resolved.Substring(2).Contains(':')) {
        throw 'Use an ordinary local filesystem path'
    }
    $full = [IO.Path]::GetFullPath($resolved)
    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($full)).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Distribution assembly requires paths on fixed local volumes'
    }
    return [IO.Path]::TrimEndingDirectorySeparator($full)
}

function Get-OrdinaryItem([string]$Path) {
    $ancestors = [Collections.Generic.Stack[string]]::new()
    for ($current = $Path; $current; $current = [IO.Path]::GetDirectoryName($current)) {
        $ancestors.Push($current)
    }
    while ($ancestors.Count) {
        $item = Get-Item -LiteralPath ($ancestors.Pop()) -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Reparse paths are not supported: $($item.FullName)"
        }
    }
    return $item
}

function Resolve-OrdinaryDirectory([string]$Path) {
    $item = Get-OrdinaryItem (Resolve-LocalPath $Path)
    if (-not $item.PSIsContainer) { throw "Expected a directory: $Path" }
    return $item.FullName
}

function Open-AssemblyInput([string]$Path, [long]$MaximumBytes) {
    $item = Get-OrdinaryItem $Path
    if ($item.PSIsContainer) { throw "Expected a file: $Path" }
    $inputFile = [IO.File]::Open($item.FullName, 'Open', 'Read', 'Read')
    try {
        foreach ($stream in Get-Item -LiteralPath $item.FullName -Stream '*' -Force) {
            if ($stream.Stream -cne ':$DATA') { throw "Assembly input has a named data stream: $Path" }
        }
        if ($inputFile.Length -lt 1 -or $inputFile.Length -gt $MaximumBytes) {
            throw "Assembly input is outside its size limit: $Path"
        }
        return $inputFile
    } catch {
        $inputFile.Dispose()
        throw
    }
}

function Copy-AssemblyInput([IO.FileStream]$InputFile, [string]$Destination) {
    $outputFile = [IO.File]::Open($Destination, 'CreateNew', 'Write', 'None')
    try {
        $createdFiles.Add($Destination)
        $remaining = $InputFile.Length
        $buffer = [byte[]]::new(65536)
        while ($remaining -gt 0) {
            $count = [int][Math]::Min($remaining, $buffer.Length)
            $InputFile.ReadExactly($buffer, 0, $count)
            $outputFile.Write($buffer, 0, $count)
            $remaining -= $count
        }
        if ($InputFile.ReadByte() -ne -1) { throw 'Assembly input grew during the bounded copy' }
        $outputFile.Flush($true)
    } finally {
        $outputFile.Dispose()
    }
}

$core = Resolve-OrdinaryDirectory $CoreDirectory
$desktop = Resolve-OrdinaryDirectory $DesktopDirectory
$text = Resolve-OrdinaryDirectory $TextDirectory
$sources = [ordered]@{
    'aiw.exe' = $core
    'aiw-control-fixture.exe' = $core
    'aiw-desktop.exe' = $desktop
    'aiw-guest-agent.exe' = $core
    'LICENSE' = $text
    'README.txt' = $text
    'THIRD-PARTY-NOTICES.txt' = $text
}
$output = Resolve-LocalPath $OutputDirectory
$parent = Resolve-OrdinaryDirectory ([IO.Path]::GetDirectoryName($output))
if (Test-Path -LiteralPath $output) { throw 'Assembly requires a fresh output directory' }
$repository = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
if ($output.Equals($repository, [StringComparison]::OrdinalIgnoreCase) -or
    $output.StartsWith($repository + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Distribution output must be outside the source checkout'
}

$stageLeaf = 'aiw-assessment-assembly-' + [guid]::NewGuid().ToString('N')
$stage = Join-Path $parent $stageLeaf
$package = Join-Path $stage 'package'
$stagedInventory = Join-Path $stage 'inventory.json'
$stageCreated = $false
$packageCreated = $false
$createdFiles = [Collections.Generic.List[string]]::new()
$inputs = [ordered]@{}
$manifest = $null
try {
    $manifest = Open-AssemblyInput (Resolve-LocalPath $ManifestPath) 16KB
    $observedHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($manifest)).ToLowerInvariant()
    if ($observedHash -cne $ManifestSha256) {
        throw 'Distribution manifest does not match the independently supplied SHA-256'
    }
    $manifest.Position = 0
    foreach ($name in $sources.Keys) {
        $inputs[$name] = Open-AssemblyInput (Join-Path $sources[$name] $name) 128MB
    }

    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($parent)).AvailableFreeSpace -lt 10GB) {
        throw 'Distribution assembly requires at least 10 GiB free on the destination volume'
    }
    New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
    $stageCreated = $true
    New-Item -ItemType Directory -Path $package -ErrorAction Stop | Out-Null
    $packageCreated = $true
    foreach ($name in $inputs.Keys) {
        Copy-AssemblyInput $inputs[$name] (Join-Path $package $name)
    }
    Copy-AssemblyInput $manifest $stagedInventory

    $verifier = Join-Path $PSScriptRoot 'verify-assessment-distribution.ps1'
    $verification = & $verifier -PackageRoot $package -ManifestPath $stagedInventory -ManifestSha256 $ManifestSha256 -SourceRevision $SourceRevision | ConvertFrom-Json
    if ($verification.exactInventory -ne $true -or $verification.filesVerified -ne $sources.Count) {
        throw 'The staged distribution did not verify'
    }
    [IO.Directory]::Move($stage, $output)
    $stageCreated = $false
    [ordered]@{
        schemaVersion = 'aiw.dev/assessment-distribution-assembly/v0alpha1'
        packageRoot = Join-Path $output 'package'
        manifestPath = Join-Path $output 'inventory.json'
        manifestSha256 = $verification.manifestSha256
        sourceRevision = $verification.sourceRevision
        target = $verification.target
        filesVerified = $verification.filesVerified
        exactInventory = $true
    } | ConvertTo-Json -Compress
} finally {
    foreach ($inputFile in $inputs.Values) { $inputFile.Dispose() }
    if ($manifest) { $manifest.Dispose() }
    if ($stageCreated) {
        if ([IO.Path]::GetDirectoryName($stage) -cne $parent -or
            [IO.Path]::GetFileName($stage) -cnotmatch '\Aaiw-assessment-assembly-[0-9a-f]{32}\z') {
            throw 'Refusing cleanup outside the owned assembly stage'
        }
        $null = Get-OrdinaryItem $stage
        if ($packageCreated) { $null = Get-OrdinaryItem $package }
        foreach ($path in $createdFiles) {
            $item = Get-OrdinaryItem $path
            if ($item.PSIsContainer) { throw 'Refusing to remove a directory in place of an owned file' }
            [IO.File]::Delete($path)
        }
        if ($packageCreated) { [IO.Directory]::Delete($package, $false) }
        [IO.Directory]::Delete($stage, $false)
    }
}
