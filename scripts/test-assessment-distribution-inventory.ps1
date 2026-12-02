#Requires -Version 7.6
#Requires -PSEdition Core
$ErrorActionPreference = 'Stop'
$generator = Join-Path $PSScriptRoot 'new-assessment-distribution-inventory.ps1'
$VerifierPath = Join-Path $PSScriptRoot 'verify-assessment-distribution.ps1'
$root = [IO.Path]::Combine([IO.Path]::GetTempPath(), 'aiw-inventory-test-' + [guid]::NewGuid().ToString('N'))
$names = @('aiw.exe', 'aiw-control-fixture.exe', 'aiw-desktop.exe', 'aiw-guest-agent.exe',
    'LICENSE', 'README.txt', 'THIRD-PARTY-NOTICES.txt')
$revision = 'a' * 40
$passed = [Collections.Generic.List[string]]::new()

function Assert-Refused([string]$Label, [string]$Message, [hashtable]$Inputs) {
    try {
        $null = & $generator @Inputs
    } catch {
        if ($_.Exception.Message -notlike "*$Message*") { throw }
        $passed.Add($Label)
        return
    }
    throw "Generator accepted $Label"
}

New-Item -ItemType Directory -Path $root | Out-Null
try {
    $package = Join-Path $root 'package'
    New-Item -ItemType Directory -Path $package | Out-Null
    foreach ($name in $names) {
        [IO.File]::WriteAllText((Join-Path $package $name), "inert fixture $name")
    }
    $parameters = @{
        CoreDirectory = $package
        DesktopDirectory = $package
        TextDirectory = $package
        SourceRevision = $revision
        ManifestPath = Join-Path $root 'candidate.json'
    }
    $writtenPath = & $generator @parameters
    if ($writtenPath -cne $parameters.ManifestPath) { throw 'Generator did not return the new manifest path' }

    $digest = (Get-FileHash -LiteralPath $writtenPath).Hash.ToLowerInvariant()
    $second = $parameters.Clone()
    $second.ManifestPath = Join-Path $root 'second.json'
    $secondPath = & $generator @second
    if ((Get-FileHash -LiteralPath $secondPath).Hash.ToLowerInvariant() -cne $digest) {
        throw 'Identical inventories produced different manifest bytes'
    }
    $passed.Add('byte-stable candidate inventory')
    $observed = & $VerifierPath -PackageRoot $package -ManifestPath $writtenPath -ManifestSha256 $digest -SourceRevision $revision |
        ConvertFrom-Json
    if (-not $observed.exactInventory -or $observed.filesVerified -ne 7) { throw 'Exact verifier did not accept the inventory' }
    $passed.Add('exact verifier round trip')

    Assert-Refused 'existing output' 'already exists' $parameters
    if ((Get-FileHash -LiteralPath $writtenPath).Hash.ToLowerInvariant() -cne $digest) {
        throw 'Existing output was modified'
    }

    $negative = $parameters.Clone()
    $negative.ManifestPath = Join-Path $root 'refused.json'
    $negative.SourceRevision = 'A' * 40
    Assert-Refused 'uppercase revision' 'full lowercase source revision' $negative
    $negative.SourceRevision = $revision
    $license = Join-Path $package 'LICENSE'
    [IO.File]::Delete($license)
    Assert-Refused 'missing input' 'Missing exact inventory input: LICENSE' $negative
    [IO.File]::WriteAllBytes($license, [byte[]]::new(0))
    Assert-Refused 'empty input' 'outside its size limit: LICENSE' $negative
    [IO.File]::WriteAllText($license, 'inert license')
    Set-Content -LiteralPath $license -Stream 'aiw-fixture' -Value 'inert named stream'
    Assert-Refused 'named stream' 'has a named data stream' $negative
    Remove-Item -LiteralPath $license -Stream 'aiw-fixture'
    $writer = [IO.File]::Open($license, 'Open', 'Write', 'Read')
    try {
        Assert-Refused 'active writer' 'Could not hold inventory input LICENSE' $negative
    } finally {
        $writer.Dispose()
    }
    if ([IO.File]::Exists($negative.ManifestPath) -or
        @(Get-ChildItem -LiteralPath $root -Filter 'aiw-candidate-*.tmp' -Force).Count) {
        throw 'A refused candidate left output or a disposable stage'
    }
} finally {
    foreach ($name in $names) { [IO.File]::Delete((Join-Path $package $name)) }
    [IO.Directory]::Delete($package)
    foreach ($name in @('candidate.json', 'second.json', 'refused.json')) {
        [IO.File]::Delete((Join-Path $root $name))
    }
    [IO.Directory]::Delete($root)
}
[ordered]@{ passed = $passed } | ConvertTo-Json -Compress
