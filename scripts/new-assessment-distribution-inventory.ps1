#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$CoreDirectory,
    [Parameter(Mandatory)] [string]$DesktopDirectory,
    [Parameter(Mandatory)] [string]$TextDirectory,
    [Parameter(Mandatory)] [string]$ManifestPath,
    [Parameter(Mandatory)] [string]$SourceRevision
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or $PSVersionTable.PSVersion.PreReleaseLabel -or
    [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'Candidate inventory generation requires stable x64 PowerShell Core 7.6 or later on Windows'
}
foreach ($module in @('Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility')) {
    Import-Module (Join-Path $PSHOME ('Modules\' + $module + '\' + $module + '.psd1')) -SkipEditionCheck
}
$PSModuleAutoLoadingPreference = 'None'
if (@(Get-PSSession | Where-Object Name -eq 'WinPSCompatSession').Count) {
    throw 'AIW prohibits Windows PowerShell compatibility sessions'
}
if ($SourceRevision -cnotmatch '\A[0-9a-f]{40}\z') {
    throw 'Supply the full lowercase source revision'
}

function Resolve-LocalPath([string]$Path) {
    $provider = $null
    $drive = $null
    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
    if ($provider.Name -cne 'FileSystem' -or $resolved -notmatch '\A[A-Za-z]:\\' -or
        $resolved.Substring(2).Contains(':')) {
        throw 'Use an ordinary local filesystem path'
    }
    $full = [IO.Path]::GetFullPath($resolved)
    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($full)).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Candidate inventory generation requires paths on fixed local volumes'
    }
    return [IO.Path]::TrimEndingDirectorySeparator($full)
}

function Assert-OrdinaryDirectory([string]$Path) {
    $ancestors = [Collections.Generic.Stack[string]]::new()
    for ($current = $Path; $current; $current = [IO.Path]::GetDirectoryName($current)) {
        $ancestors.Push($current)
    }
    while ($ancestors.Count) {
        $directory = $ancestors.Pop()
        $attributes = [IO.File]::GetAttributes($directory)
        if (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
            -not ($attributes -band [IO.FileAttributes]::Directory)) {
            throw "Expected an ordinary directory: $directory"
        }
    }
}

$core = Resolve-LocalPath $CoreDirectory
$desktop = Resolve-LocalPath $DesktopDirectory
$text = Resolve-LocalPath $TextDirectory
$output = Resolve-LocalPath $ManifestPath
$parent = [IO.Path]::GetDirectoryName($output)
if (-not $parent -or $ManifestPath.EndsWith('\') -or $ManifestPath.EndsWith('/')) {
    throw 'Supply a new manifest file path'
}
foreach ($directory in @($core, $desktop, $text, $parent)) { Assert-OrdinaryDirectory $directory }
if (Test-Path -LiteralPath $output) { throw 'Candidate inventory output already exists' }

$inputs = [ordered]@{
    'aiw.exe' = $core
    'aiw-control-fixture.exe' = $core
    'aiw-desktop.exe' = $desktop
    'aiw-guest-agent.exe' = $core
    'LICENSE' = $text
    'README.txt' = $text
    'THIRD-PARTY-NOTICES.txt' = $text
}
$heldFiles = [Collections.Generic.List[IO.FileStream]]::new()
$stage = $null
try {
    $records = @(
        foreach ($name in $inputs.Keys) {
            $directory = $inputs[$name]
            Assert-OrdinaryDirectory $directory
            $entries = @([IO.Directory]::EnumerateFileSystemEntries($directory, $name) |
                Where-Object { [IO.Path]::GetFileName($_) -ceq $name })
            if ($entries.Count -ne 1) { throw "Missing exact inventory input: $name" }
            $path = $entries[0]
            if ([IO.File]::GetAttributes($path) -band
                ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) {
                throw "Expected an ordinary file: $path"
            }

            try {
                $stream = [IO.File]::Open($path, 'Open', 'Read', 'Read')
            } catch [IO.IOException] {
                throw "Could not hold inventory input $name. $($_.Exception.Message)"
            }
            $heldFiles.Add($stream)
            foreach ($dataStream in Get-Item -LiteralPath $path -Stream '*' -Force) {
                if ($dataStream.Stream -cne ':$DATA') { throw "Inventory input has a named data stream: $path" }
            }
            $size = $stream.Length
            if ($size -lt 1 -or $size -gt 128MB) { throw "Inventory input is outside its size limit: $name" }
            [ordered]@{
                path = $name
                sizeBytes = $size
                sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()
            }
        }
    )
    $json = [ordered]@{
        schemaVersion = 'aiw.dev/assessment-distribution/v0alpha1'
        sourceRevision = $SourceRevision
        target = 'x86_64-pc-windows-msvc'
        files = $records
    } | ConvertTo-Json -Depth 5 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)

    Assert-OrdinaryDirectory $parent
    $stagePath = [IO.Path]::Combine($parent, 'aiw-candidate-' + [guid]::NewGuid().ToString('N') + '.tmp')
    $stageStream = [IO.File]::Open($stagePath, 'CreateNew', 'Write', 'None')
    $stage = $stagePath
    try {
        $stageStream.Write($bytes, 0, $bytes.Length)
        $stageStream.Flush($true)
    } finally {
        $stageStream.Dispose()
    }
    [IO.File]::Move($stage, $output)
    $stage = $null
} finally {
    foreach ($stream in $heldFiles) { $stream.Dispose() }
    if ($stage) { [IO.File]::Delete($stage) }
}

# The assembler takes a separately supplied hash after independent review.
$output
