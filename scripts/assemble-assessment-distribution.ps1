#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding(DefaultParameterSetName = 'Distribution')]
param(
    [Parameter(Mandatory)] [string]$CoreDirectory,
    [Parameter(Mandatory)] [string]$DesktopDirectory,
    [Parameter(Mandatory)] [string]$TextDirectory,
    [Parameter(Mandatory)] [string]$ManifestPath,
    [Parameter(Mandatory)] [string]$ManifestSha256,
    [Parameter(Mandatory)] [string]$SourceRevision,
    [Parameter(Mandatory)] [string]$OutputDirectory,
    [Parameter(ParameterSetName = 'Distribution')] [switch]$IncludeArchive,
    [Parameter(Mandatory, ParameterSetName = 'SigningInputs')] [switch]$StageSigningInputs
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

if (-not ('AiwAssessmentDistribution.DirectoryHandle' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AiwAssessmentDistribution
{
    public static class DirectoryHandle
    {
        private const uint FileListDirectory = 0x1;
        private const uint FileReadAttributes = 0x80;
        private const uint FileShareReadAndWrite = 0x3;
        private const uint OpenExisting = 3;
        private const uint BackupSemantics = 0x02000000;
        private const uint OpenReparsePoint = 0x00200000;
        private const int FileAttributeTagInfoClass = 9;
        private const uint FileAttributeDirectory = 0x10;
        private const uint FileAttributeReparsePoint = 0x400;
        private const uint NormalizedVolumeGuidPath = 0x1;

        [StructLayout(LayoutKind.Sequential)]
        private struct FileAttributeTagInfo
        {
            public uint Attributes;
            public uint ReparseTag;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int informationClass,
            out FileAttributeTagInfo information, uint size);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path,
            uint capacity, uint flags);

        public static SafeFileHandle OpenOrdinary(string path)
        {
            // Hold the directory against delete or rename while assembly uses it.
            SafeFileHandle handle = CreateFileW(path, FileListDirectory | FileReadAttributes, FileShareReadAndWrite,
                IntPtr.Zero, OpenExisting, BackupSemantics | OpenReparsePoint, IntPtr.Zero);
            try
            {
                if (handle.IsInvalid)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not hold directory: " + path);
                if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfoClass,
                    out FileAttributeTagInfo info, (uint)Marshal.SizeOf<FileAttributeTagInfo>()))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not inspect held directory: " + path);
                if ((info.Attributes & (FileAttributeDirectory | FileAttributeReparsePoint)) != FileAttributeDirectory)
                    throw new IOException("Expected an ordinary directory: " + path);
                return handle;
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }

        public static string GetPhysicalPath(SafeFileHandle handle)
        {
            var path = new StringBuilder(32768);
            uint length = GetFinalPathNameByHandleW(handle, path, (uint)path.Capacity, NormalizedVolumeGuidPath);
            if (length == 0)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not resolve the held directory");
            if (length >= (uint)path.Capacity)
                throw new IOException("Held directory has no bounded volume GUID path");
            string normalized = path.ToString();
            if (!normalized.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
                throw new IOException("Held directory has no volume GUID path");
            return normalized.TrimEnd('\\');
        }
    }
}
'@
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

function Copy-AssemblyStream([IO.FileStream]$InputFile, [IO.Stream]$Destination) {
    $remaining = $InputFile.Length
    $buffer = [byte[]]::new(65536)
    while ($remaining -gt 0) {
        $count = [int][Math]::Min($remaining, $buffer.Length)
        $InputFile.ReadExactly($buffer, 0, $count)
        $Destination.Write($buffer, 0, $count)
        $remaining -= $count
    }
    if ($InputFile.ReadByte() -ne -1) { throw 'Assembly input grew during the bounded copy' }
}

function Copy-AssemblyInput([IO.FileStream]$InputFile, [string]$Destination) {
    $outputFile = [IO.File]::Open($Destination, 'CreateNew', 'Write', 'None')
    try {
        $createdFiles.Add($Destination)
        Copy-AssemblyStream $InputFile $outputFile
        $outputFile.Flush($true)
    } finally {
        $outputFile.Dispose()
    }
}

function Write-AssemblyArchive([string]$PackageRoot, [string]$Destination, [string[]]$Names) {
    $outputFile = [IO.File]::Open($Destination, 'CreateNew', 'Write', 'None')
    try {
        $createdFiles.Add($Destination)
        $archive = [IO.Compression.ZipArchive]::new($outputFile, [IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            foreach ($name in $Names) {
                $inputFile = Open-AssemblyInput (Join-Path $PackageRoot $name) 128MB
                try {
                    $entry = $archive.CreateEntry($name, [IO.Compression.CompressionLevel]::Optimal)
                    $entry.LastWriteTime = [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
                    $entryStream = $entry.Open()
                    try { Copy-AssemblyStream $inputFile $entryStream }
                    finally { $entryStream.Dispose() }
                } finally {
                    $inputFile.Dispose()
                }
            }
        } finally {
            $archive.Dispose()
        }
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
$repository = Resolve-OrdinaryDirectory (Split-Path -Parent $PSScriptRoot)

$stageLeaf = 'aiw-assessment-assembly-' + [guid]::NewGuid().ToString('N')
$stage = Join-Path $parent $stageLeaf
$package = Join-Path $stage 'package'
$stagedInventory = Join-Path $stage 'inventory.json'
$stageCreated = $false
$packageCreated = $false
$createdFiles = [Collections.Generic.List[string]]::new()
$inputs = [ordered]@{}
$manifest = $null
$repositoryHandle = $null
$parentHandle = $null
try {
    $repositoryHandle = [AiwAssessmentDistribution.DirectoryHandle]::OpenOrdinary($repository)
    $parentHandle = [AiwAssessmentDistribution.DirectoryHandle]::OpenOrdinary($parent)
    $physicalRepository = [AiwAssessmentDistribution.DirectoryHandle]::GetPhysicalPath($repositoryHandle)
    $physicalParent = [AiwAssessmentDistribution.DirectoryHandle]::GetPhysicalPath($parentHandle)
    if ($physicalParent.Equals($physicalRepository, [StringComparison]::OrdinalIgnoreCase) -or
        $physicalParent.StartsWith($physicalRepository + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Distribution output must be outside the source checkout'
    }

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
    $result = [ordered]@{
        schemaVersion = 'aiw.dev/assessment-distribution-assembly/v0alpha1'
        packageRoot = Join-Path $output 'package'
        manifestPath = Join-Path $output 'inventory.json'
        manifestSha256 = $verification.manifestSha256
        sourceRevision = $verification.sourceRevision
        target = $verification.target
        filesVerified = $verification.filesVerified
        exactInventory = $true
    }
    if ($StageSigningInputs) {
        $receiptName = 'signing-inputs.json'
        $artifactId = 'aiw-assessment-signing-inputs-' + $SourceRevision + '-' + $ManifestSha256
        $receipt = [ordered]@{
            schemaVersion = 'aiw.dev/assessment-signing-inputs/v0alpha1'
            artifactId = $artifactId
            sourceRevision = $verification.sourceRevision
            target = $verification.target
            package = 'package'
            inventory = 'inventory.json'
            manifestSha256 = $verification.manifestSha256
            filesVerified = $verification.filesVerified
            signingPerformed = $false
            signaturesVerified = $false
            releaseReady = $false
        }
        $receiptPath = Join-Path $stage $receiptName
        $bytes = [Text.Encoding]::UTF8.GetBytes(($receipt | ConvertTo-Json -Compress))
        $receiptFile = [IO.File]::Open($receiptPath, 'CreateNew', 'ReadWrite', 'None')
        $createdFiles.Add($receiptPath)
        try {
            $receiptFile.Write($bytes, 0, $bytes.Length)
            $receiptFile.Flush($true)
            $receiptFile.Position = 0
            $result.signingInputReceiptSha256 = [Convert]::ToHexString(
                [Security.Cryptography.SHA256]::HashData($receiptFile)).ToLowerInvariant()
        } finally {
            $receiptFile.Dispose()
        }
        $result.signingInputReceiptPath = Join-Path $output $receiptName
        $result.artifactId = $artifactId
        $result.releaseReady = $false
    }
    if ($IncludeArchive) {
        $archiveName = 'aiw-assessment.zip'
        $stagedArchive = Join-Path $stage $archiveName
        Write-AssemblyArchive $package $stagedArchive $sources.Keys
        $archiveFile = Open-AssemblyInput $stagedArchive ($sources.Count * 128MB + 1MB)
        try {
            $archiveHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($archiveFile)).ToLowerInvariant()
            $archiveVerification = & $verifier -ArchivePath $stagedArchive -ArchiveSha256 $archiveHash `
                -ManifestPath $stagedInventory -ManifestSha256 $ManifestSha256 -SourceRevision $SourceRevision | ConvertFrom-Json
            if ($archiveVerification.exactInventory -ne $true -or $archiveVerification.filesVerified -ne $sources.Count -or
                $archiveVerification.archiveSha256 -cne $archiveHash) {
                throw 'The staged distribution archive did not verify'
            }
        } finally {
            $archiveFile.Dispose()
        }
        $result.archivePath = Join-Path $output $archiveName
        $result.archiveSha256 = $archiveHash
    }
    [IO.Directory]::Move($stage, $output)
    $stageCreated = $false
    $result | ConvertTo-Json -Compress
} finally {
    try {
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
    } finally {
        if ($parentHandle) { $parentHandle.Dispose() }
        if ($repositoryHandle) { $repositoryHandle.Dispose() }
    }
}
