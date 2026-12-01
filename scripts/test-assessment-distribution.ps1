#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$verifier = Join-Path $PSScriptRoot 'verify-assessment-distribution.ps1'
$parent = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath([IO.Path]::GetTempPath()))
$leaf = 'aiw-distribution-test-' + [guid]::NewGuid().ToString('N')
$root = Join-Path $parent $leaf
$package = Join-Path $root 'package'
$manifest = Join-Path $root 'independent-inventory.json'
$report = @{
    PackageRoot = $package
    ManifestPath = $manifest
    ManifestSha256 = ''
    SourceRevision = '1' * 40
}
$cases = [Collections.Generic.List[string]]::new()

function Get-LowerHash([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Set-Manifest([string]$Text) {
    [IO.File]::WriteAllText($manifest, $Text)
    $report.ManifestSha256 = Get-LowerHash $manifest
}

function Assert-Refused([string]$Label, [string]$Message, [hashtable]$Parameters = $report) {
    try {
        & $verifier @Parameters | Out-Null
    } catch {
        if ($_.Exception.Message -notlike "*$Message*") { throw }
        $cases.Add($Label)
        return
    }
    throw "Verifier accepted $Label"
}

if (Test-Path -LiteralPath $root) { throw 'Synthetic fixture path must be fresh' }
$null = New-Item -ItemType Directory -Path $root
try {
    $null = New-Item -ItemType Directory -Path $package
    $contents = [ordered]@{
        'aiw.exe' = 'inert CLI bytes'
        'aiw-control-fixture.exe' = 'inert control bytes'
        'aiw-desktop.exe' = 'inert desktop bytes'
        'aiw-guest-agent.exe' = 'inert guest bytes'
        'LICENSE' = 'inert license text'
        'README.txt' = 'inert readme text'
        'THIRD-PARTY-NOTICES.txt' = 'inert notices text'
    }
    $records = @(
        foreach ($name in $contents.Keys) {
            $path = Join-Path $package $name
            [IO.File]::WriteAllText($path, $contents[$name])
            [ordered]@{ path = $name; sizeBytes = (Get-Item -LiteralPath $path).Length; sha256 = Get-LowerHash $path }
        }
    )
    $validJson = [ordered]@{
        schemaVersion = 'aiw.dev/assessment-distribution/v0alpha1'
        sourceRevision = $report.SourceRevision
        target = 'x86_64-pc-windows-msvc'
        files = $records
    } | ConvertTo-Json -Depth 5 -Compress
    Set-Manifest $validJson
    $verified = & $verifier @report | ConvertFrom-Json
    if (-not $verified.exactInventory -or $verified.filesVerified -ne $records.Count -or
        $verified.sourceRevision -cne $report.SourceRevision -or $verified.manifestSha256 -cne $report.ManifestSha256) {
        throw 'Verifier did not report exact staged inventory and pinned identities'
    }
    $cases.Add('exact synthetic inventory')

    $wrong = $report.Clone()
    $wrong.ManifestSha256 = '2' * 64
    Assert-Refused 'wrong independent pin' 'independently supplied SHA-256' $wrong
    $wrong = $report.Clone()
    $wrong.SourceRevision = '2' * 40
    Assert-Refused 'wrong source revision' 'source revision' $wrong

    # Re-pin changed documents so each case exercises schema validation.
    $firstSize = $records[0].sizeBytes
    foreach ($case in @(
        @{ label = 'unexpected manifest member'; json = $validJson.Replace('{"schemaVersion":', '{"extra":true,"schemaVersion":'); message = 'unexpected or duplicate member' }
        @{ label = 'duplicate JSON member'; json = $validJson.Replace('{"schemaVersion":', '{"schemaVersion":null,"schemaVersion":'); message = 'unexpected or duplicate member' }
        @{ label = 'duplicate manifest path'; json = $validJson.Replace('"aiw.exe"', '"aiw-desktop.exe"'); message = 'duplicate path' }
        @{ label = 'non-canonical member spelling'; json = $validJson.Replace('"aiw.exe"', '"AIW.exe"'); message = 'unexpected path' }
        @{ label = 'escaped member path'; json = $validJson.Replace('"aiw.exe"', '"../aiw.exe"'); message = 'unexpected path' }
        @{ label = 'wrong target'; json = $validJson.Replace('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc'); message = 'target differs' }
        @{ label = 'string byte count'; json = $validJson.Replace(('"sizeBytes":{0}' -f $firstSize), ('"sizeBytes":"{0}"' -f $firstSize)); message = 'Invalid distribution file record' }
    )) {
        if ($case.json -ceq $validJson) { throw "Fixture mutation did not change JSON for $($case.label)" }
        Set-Manifest $case.json
        Assert-Refused $case.label $case.message
    }
    Set-Manifest $validJson

    $first = Join-Path $package 'aiw.exe'
    $saved = Join-Path $root 'stored-fixture-bytes.txt'
    Move-Item -LiteralPath $first -Destination $saved
    try {
        Assert-Refused 'missing package file' 'missing required files'
        [IO.File]::WriteAllText($first, 'other CLI bytes')
        Assert-Refused 'same-size substituted tool' 'does not match the pinned size or SHA-256'
    } finally {
        if (Test-Path -LiteralPath $first) { Remove-Item -LiteralPath $first }
        Move-Item -LiteralPath $saved -Destination $first
    }

    $extra = Join-Path $package 'external-input.msi'
    [IO.File]::WriteAllText($extra, 'inert extra bytes')
    try { Assert-Refused 'extra file' 'Unexpected package entry' }
    finally { Remove-Item -LiteralPath $extra }

    $extraDirectory = Join-Path $package 'product'
    $null = New-Item -ItemType Directory -Path $extraDirectory
    try { Assert-Refused 'extra directory' 'Unexpected package entry' }
    finally { Remove-Item -LiteralPath $extraDirectory }

    Set-Content -LiteralPath $first -Stream 'AiwInventoryFixture' -Value 'inert extra stream'
    try { Assert-Refused 'named data stream' 'named data stream' }
    finally { Remove-Item -LiteralPath $first -Stream 'AiwInventoryFixture' }

    $link = Join-Path $root 'directory-alias'
    $null = New-Item -ItemType Junction -Path $link -Target $root
    try {
        $aliased = $report.Clone()
        $aliased.PackageRoot = Join-Path $link 'package'
        Assert-Refused 'reparse ancestor' 'Reparse paths are not supported' $aliased
    } finally {
        [IO.Directory]::Delete($link, $false)
    }

    # All authentic staged bytes remain readable and unchanged after refused verification.
    foreach ($record in $records) {
        if ((Get-LowerHash (Join-Path $package $record.path)) -cne $record.sha256) {
            throw "Fixture bytes changed during verification: $($record.path)"
        }
    }
    $verified = & $verifier @report | ConvertFrom-Json
    if (-not $verified.exactInventory) { throw 'Restored synthetic fixture did not verify' }
    $cases.Add('unchanged restored fixture')
} finally {
    $resolved = (Resolve-Path -LiteralPath $root).ProviderPath
    if ($resolved -cne $root -or [IO.Path]::GetDirectoryName($resolved) -cne $parent -or
        [IO.Path]::GetFileName($resolved) -cnotmatch '\Aaiw-distribution-test-[0-9a-f]{32}\z' -or
        ((Get-Item -LiteralPath $resolved -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Refusing to remove an unexpected synthetic fixture root'
    }
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($resolved)
    while ($pending.Count) {
        foreach ($item in Get-ChildItem -LiteralPath ($pending.Pop()) -Force) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Refusing to traverse a reparse point during synthetic fixture cleanup'
            }
            if ($item.PSIsContainer) { $pending.Push($item.FullName) }
        }
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
[ordered]@{ passed = $true; cases = $cases.ToArray(); synthetic = $true } | ConvertTo-Json -Compress
