#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding(DefaultParameterSetName = 'Directory')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Directory')] [string]$PackageRoot,
    [Parameter(Mandatory, ParameterSetName = 'Archive')] [string]$ArchivePath,
    [Parameter(Mandatory, ParameterSetName = 'Archive')] [string]$ArchiveSha256,
    [Parameter(Mandatory)] [string]$ManifestPath,
    [Parameter(Mandatory)] [string]$ManifestSha256,
    [Parameter(Mandatory)] [string]$SourceRevision
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or $PSVersionTable.PSEdition -cne 'Core' -or
    $PSVersionTable.PSVersion -lt [version]'7.6' -or $PSVersionTable.PSVersion.PreReleaseLabel -or
    [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'Distribution verification requires stable x64 PowerShell Core 7.6 or later on Windows'
}
foreach ($module in @('Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility')) {
    Import-Module (Join-Path $PSHOME ('Modules\' + $module + '\' + $module + '.psd1')) -SkipEditionCheck
}
$PSModuleAutoLoadingPreference = 'None'
if (@(Get-PSSession | Where-Object Name -eq 'WinPSCompatSession').Count) {
    throw 'AIW prohibits Windows PowerShell compatibility sessions'
}

$requiredFiles = @(
    'aiw.exe'
    'aiw-control-fixture.exe'
    'aiw-desktop.exe'
    'aiw-guest-agent.exe'
    'LICENSE'
    'README.txt'
    'THIRD-PARTY-NOTICES.txt'
)
$target = 'x86_64-pc-windows-msvc'
$maximumMemberBytes = 128MB
$maximumArchiveBytes = $requiredFiles.Count * $maximumMemberBytes + 1MB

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

function Get-Members([Text.Json.JsonElement]$Element, [string[]]$Names, [string]$Label) {
    if ($Element.ValueKind -ne [Text.Json.JsonValueKind]::Object) {
        throw "$Label must be a JSON object"
    }
    $members = [Collections.Generic.Dictionary[string,Text.Json.JsonElement]]::new([StringComparer]::Ordinal)
    foreach ($property in $Element.EnumerateObject()) {
        if ($property.Name -cnotin $Names -or -not $members.TryAdd($property.Name, $property.Value)) {
            throw "$Label has an unexpected or duplicate member"
        }
    }
    if ($members.Count -ne $Names.Count) {
        throw "$Label is missing a required member"
    }
    return ,$members
}

function Get-StreamSha256([IO.Stream]$Stream) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Stream)).ToLowerInvariant()
}

function Get-ArchiveMemberSha256([IO.Stream]$Stream, [long]$Size, [string]$Name) {
    $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        $buffer = [byte[]]::new(64KB)
        $remaining = $Size
        while ($remaining -gt 0) {
            $read = $Stream.Read($buffer, 0, [int][Math]::Min($buffer.Length, $remaining))
            if ($read -eq 0) { throw "Archive member ended before its pinned size: $Name" }
            $hash.AppendData($buffer, 0, $read)
            $remaining -= $read
        }
        if ($Stream.ReadByte() -ne -1) { throw "Archive member exceeds its pinned size: $Name" }
        return [Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant()
    } finally {
        $hash.Dispose()
    }
}

function Assert-NoNamedStreams([string]$Path) {
    foreach ($stream in Get-Item -LiteralPath $Path -Stream '*' -Force) {
        if ($stream.Stream -cne ':$DATA') { throw "Package path has a named data stream: $Path" }
    }
}

function Get-PackageFiles([IO.DirectoryInfo]$Root) {
    Assert-NoNamedStreams $Root.FullName
    $files = [Collections.Generic.Dictionary[string,IO.FileInfo]]::new([StringComparer]::Ordinal)
    foreach ($item in Get-ChildItem -LiteralPath $Root.FullName -Force) {
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.Name -cnotin $requiredFiles) {
            throw "Unexpected package entry: $($item.Name)"
        }
        Assert-NoNamedStreams $item.FullName
        $files.Add($item.Name, $item)
    }
    if ($files.Count -ne $requiredFiles.Count) { throw 'Package is missing required files' }
    return ,$files
}

function Assert-ZipFooter([IO.FileStream]$Stream) {
    # A comment-free ZIP32 footer fixes the count that ZipArchive uses while
    # loading the central directory. The disk, count and offset also exclude
    # the sentinel values that would make ZipArchive look for a ZIP64 footer.
    $footerOffset = $Stream.Length - 22
    if ($footerOffset -lt 0) { throw 'Distribution archive requires a standard ZIP32 footer without a comment or trailing data' }
    $Stream.Position = $footerOffset
    $reader = [IO.BinaryReader]::new($Stream, [Text.Encoding]::UTF8, $true)
    try {
        $signature = $reader.ReadUInt32()
        $disk = $reader.ReadUInt16()
        $directoryDisk = $reader.ReadUInt16()
        $entriesOnDisk = $reader.ReadUInt16()
        $entryCount = $reader.ReadUInt16()
        $directorySize = $reader.ReadUInt32()
        $directoryOffset = $reader.ReadUInt32()
        $commentSize = $reader.ReadUInt16()
    } finally {
        $reader.Dispose()
    }
    if ($signature -ne 0x06054B50 -or $commentSize -ne 0) {
        throw 'Distribution archive requires a standard ZIP32 footer without a comment or trailing data'
    }
    if ($disk -ne 0 -or $directoryDisk -ne 0 -or $directorySize -lt 1 -or $directorySize -gt 1MB -or
        ([long]$directoryOffset + $directorySize) -ne $footerOffset) {
        throw 'Distribution archive requires a single-volume ZIP32 with a bounded central directory'
    }
    if ($entriesOnDisk -ne $requiredFiles.Count -or $entryCount -ne $requiredFiles.Count) {
        throw 'Archive footer must declare exactly seven entries'
    }
}

function Confirm-PackageArchive([IO.FileStream]$Stream) {
    if ($Stream.Length -lt 1 -or $Stream.Length -gt $maximumArchiveBytes) {
        throw 'Distribution archive is outside its size limit'
    }
    if ((Get-StreamSha256 $Stream) -cne $ArchiveSha256) {
        throw 'Distribution archive does not match the independently supplied SHA-256'
    }
    Assert-ZipFooter $Stream
    $Stream.Position = 0
    $zip = [IO.Compression.ZipArchive]::new($Stream, [IO.Compression.ZipArchiveMode]::Read, $true)
    try {
        $entries = [Collections.Generic.Dictionary[string,IO.Compression.ZipArchiveEntry]]::new([StringComparer]::Ordinal)
        foreach ($entry in $zip.Entries) {
            $name = $entry.FullName
            if ($name -cnotin $requiredFiles -or -not $entries.TryAdd($name, $entry)) {
                throw 'Unexpected or duplicate archive entry'
            }
            $attributes = $entry.ExternalAttributes
            $nonFileAttributes = [IO.FileAttributes]'Directory, Device, ReparsePoint'
            $unixFileType = ($attributes -shr 16) -band 0xF000
            if (($attributes -band [int]$nonFileAttributes) -or $unixFileType -notin @(0, 0x8000) -or $entry.IsEncrypted) {
                throw "Archive entry must be an unencrypted regular file: $name"
            }
            if ($entry.Length -ne $records[$name].size) {
                throw "Archive member does not match the pinned size: $name"
            }
        }
        if ($entries.Count -ne $requiredFiles.Count) { throw 'Archive is missing required files' }
        foreach ($name in $requiredFiles) {
            $member = $entries[$name].Open()
            try {
                if ((Get-ArchiveMemberSha256 $member $records[$name].size $name) -cne $records[$name].hash) {
                    throw "Archive member does not match the pinned SHA-256: $name"
                }
            } finally {
                $member.Dispose()
            }
        }
    } finally {
        $zip.Dispose()
    }
}

if ($ManifestSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $SourceRevision -cnotmatch '\A[0-9a-f]{40}\z') {
    throw 'Supply a lowercase manifest SHA-256 and full lowercase source revision'
}
if ($PSCmdlet.ParameterSetName -ceq 'Archive' -and $ArchiveSha256 -cnotmatch '\A[0-9a-f]{64}\z') {
    throw 'Supply a lowercase archive SHA-256'
}

$manifestItem = Get-OrdinaryItem ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ManifestPath))
if ($manifestItem.PSIsContainer) { throw 'Distribution manifest must be a file' }
$records = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$manifestStream = [IO.File]::Open($manifestItem.FullName, 'Open', 'Read', 'Read')
$document = $null
try {
    if ($manifestStream.Length -lt 1 -or $manifestStream.Length -gt 16KB) {
        throw 'Distribution manifest is outside its size limit'
    }
    if ((Get-StreamSha256 $manifestStream) -cne $ManifestSha256) {
        throw 'Distribution manifest does not match the independently supplied SHA-256'
    }
    $manifestStream.Position = 0
    $document = [Text.Json.JsonDocument]::Parse($manifestStream)
    $header = Get-Members $document.RootElement @('schemaVersion', 'sourceRevision', 'target', 'files') 'Distribution manifest'
    if ($header['schemaVersion'].ValueKind -ne [Text.Json.JsonValueKind]::String -or
        $header['schemaVersion'].GetString() -cne 'aiw.dev/assessment-distribution/v0alpha1' -or
        $header['sourceRevision'].ValueKind -ne [Text.Json.JsonValueKind]::String -or
        $header['sourceRevision'].GetString() -cne $SourceRevision -or
        $header['target'].ValueKind -ne [Text.Json.JsonValueKind]::String -or
        $header['target'].GetString() -cne $target) {
        throw 'Distribution manifest schema, source revision, or target differs from the expected contract'
    }
    $manifestFiles = $header['files']
    if ($manifestFiles.ValueKind -ne [Text.Json.JsonValueKind]::Array -or
        $manifestFiles.GetArrayLength() -ne $requiredFiles.Count) {
        throw 'Manifest must contain exactly the required file records'
    }
    foreach ($file in $manifestFiles.EnumerateArray()) {
        $fields = Get-Members $file @('path', 'sizeBytes', 'sha256') 'Distribution file record'
        $size = 0L
        if ($fields['path'].ValueKind -ne [Text.Json.JsonValueKind]::String -or
            $fields['sha256'].ValueKind -ne [Text.Json.JsonValueKind]::String -or
            $fields['sizeBytes'].ValueKind -ne [Text.Json.JsonValueKind]::Number -or
            -not $fields['sizeBytes'].TryGetInt64([ref]$size) -or $size -lt 1 -or $size -gt $maximumMemberBytes) {
            throw 'Invalid distribution file record'
        }
        $name = $fields['path'].GetString()
        $hash = $fields['sha256'].GetString()
        if ($name -cnotin $requiredFiles -or $records.ContainsKey($name) -or $hash -cnotmatch '\A[0-9a-f]{64}\z') {
            throw 'Distribution manifest contains an unexpected path, duplicate path, or invalid file hash'
        }
        $records.Add($name, @{ size = $size; hash = $hash })
    }
} finally {
    if ($null -ne $document) { $document.Dispose() }
    $manifestStream.Dispose()
}

$result = [ordered]@{
    schemaVersion = 'aiw.dev/assessment-distribution-verification/v0alpha1'
    sourceRevision = $SourceRevision
    target = $target
    manifestSha256 = $ManifestSha256
    filesVerified = $requiredFiles.Count
    exactInventory = $true
}
if ($PSCmdlet.ParameterSetName -ceq 'Archive') {
    $archive = Get-OrdinaryItem ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArchivePath))
    if ($archive -isnot [IO.FileInfo]) { throw 'Distribution archive must be a file' }
    $stream = [IO.File]::Open($archive.FullName, 'Open', 'Read', 'Read')
    try {
        Assert-NoNamedStreams $archive.FullName
        Confirm-PackageArchive $stream
    } finally {
        $stream.Dispose()
    }
    $result.archiveSha256 = $ArchiveSha256
} else {
    $root = Get-OrdinaryItem ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PackageRoot))
    if (-not $root.PSIsContainer) { throw 'Distribution root must be a directory' }
    $files = Get-PackageFiles $root
    $heldFiles = [Collections.Generic.List[IO.FileStream]]::new()
    try {
        foreach ($name in $requiredFiles) {
            $stream = [IO.File]::Open($files[$name].FullName, 'Open', 'Read', 'Read')
            $heldFiles.Add($stream)
            if ($stream.Length -ne $records[$name].size -or (Get-StreamSha256 $stream) -cne $records[$name].hash) {
                throw "Package file does not match the pinned size or SHA-256: $name"
            }
        }
        # Recheck the directory while the verified unnamed file streams are held.
        $null = Get-PackageFiles $root
    } finally {
        foreach ($stream in $heldFiles) { $stream.Dispose() }
    }
}
$result | ConvertTo-Json -Compress
