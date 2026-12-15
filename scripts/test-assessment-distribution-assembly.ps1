#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param([string]$FixtureParent = [IO.Path]::GetTempPath())

$ErrorActionPreference = 'Stop'
$assembler = Join-Path $PSScriptRoot 'assemble-assessment-distribution.ps1'
$verifier = Join-Path $PSScriptRoot 'verify-assessment-distribution.ps1'
$parent = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($FixtureParent))
if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Fixture parent must exist' }
for ($ancestor = $parent; $ancestor; $ancestor = [IO.Path]::GetDirectoryName($ancestor)) {
    if ((Get-Item -LiteralPath $ancestor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Fixture parent cannot traverse a reparse point'
    }
}
$leaf = 'aiw-assembly-test-' + [guid]::NewGuid().ToString('N')
$root = Join-Path $parent $leaf
$locations = @{
    CoreDirectory = Join-Path $root 'core'
    DesktopDirectory = Join-Path $root 'desktop'
    TextDirectory = Join-Path $root 'text'
}
$inputs = @{
    'aiw.exe' = $locations.CoreDirectory
    'aiw-control-fixture.exe' = $locations.CoreDirectory
    'aiw-desktop.exe' = $locations.DesktopDirectory
    'aiw-guest-agent.exe' = $locations.CoreDirectory
    'LICENSE' = $locations.TextDirectory
    'README.txt' = $locations.TextDirectory
    'THIRD-PARTY-NOTICES.txt' = $locations.TextDirectory
}
$cases = [Collections.Generic.List[string]]::new()

function Get-LowerHash([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-Refused([string]$Label, [string]$Message, [hashtable]$Parameters, [switch]$Existing) {
    $destinationParent = Split-Path -Parent $Parameters.OutputDirectory
    $previousStages = @(Get-ChildItem -LiteralPath $destinationParent -Force -Filter 'aiw-assessment-assembly-*' -Name)
    try {
        & $assembler @Parameters | Out-Null
    } catch {
        if ($_.Exception.Message -notlike "*$Message*") { throw }
        if ((Test-Path -LiteralPath $Parameters.OutputDirectory) -ne $Existing.IsPresent) {
            throw "Unexpected output state after refusing $Label"
        }
        if (Get-ChildItem -LiteralPath $destinationParent -Force -Filter 'aiw-assessment-assembly-*' -Name |
            Where-Object { $_ -cnotin $previousStages }) {
            throw "Disposable assembly stage remains after refusing $Label"
        }
        $cases.Add($Label)
        return
    }
    throw "Assembler accepted $Label"
}

New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
try {
    foreach ($location in $locations.Values) { New-Item -ItemType Directory -Path $location | Out-Null }
    $records = @(
        foreach ($name in ($inputs.Keys | Sort-Object)) {
            $path = Join-Path $inputs[$name] $name
            [IO.File]::WriteAllText($path, "inert fixture: $name")
            [ordered]@{ path = $name; sizeBytes = (Get-Item -LiteralPath $path).Length; sha256 = Get-LowerHash $path }
        }
    )
    [IO.File]::WriteAllText((Join-Path $locations.CoreDirectory 'unreviewed.msi'), 'inert extra bytes')
    $sourceRevision = '1' * 40
    $manifestPath = Join-Path $root 'input-inventory.json'
    $manifest = [ordered]@{
        schemaVersion = 'aiw.dev/assessment-distribution/v0alpha1'
        sourceRevision = $sourceRevision
        target = 'x86_64-pc-windows-msvc'
        files = $records
    } | ConvertTo-Json -Depth 5 -Compress
    [IO.File]::WriteAllText($manifestPath, $manifest)
    $manifestHash = Get-LowerHash $manifestPath
    $params = $locations.Clone()
    $params.ManifestPath = $manifestPath
    $params.ManifestSha256 = $manifestHash
    $params.SourceRevision = $sourceRevision
    $params.OutputDirectory = Join-Path $root 'handoff'

    $assembly = & $assembler @params | ConvertFrom-Json
    if (-not $assembly.exactInventory -or $assembly.filesVerified -ne 7 -or
        $assembly.packageRoot -cne (Join-Path $params.OutputDirectory 'package') -or
        $assembly.manifestPath -cne (Join-Path $params.OutputDirectory 'inventory.json') -or
        $assembly.manifestSha256 -cne $manifestHash -or (Get-LowerHash $assembly.manifestPath) -cne $manifestHash) {
        throw 'Assembly did not publish the expected inventory'
    }
    $observed = & $verifier -PackageRoot $assembly.packageRoot -ManifestPath $assembly.manifestPath -ManifestSha256 $manifestHash -SourceRevision $sourceRevision | ConvertFrom-Json
    if (-not $observed.exactInventory -or $observed.filesVerified -ne 7) {
        throw 'Published handoff did not verify independently'
    }
    if ('archivePath' -in $assembly.PSObject.Properties.Name -or 'archiveSha256' -in $assembly.PSObject.Properties.Name -or
        (Test-Path -LiteralPath (Join-Path $params.OutputDirectory 'aiw-assessment.zip'))) {
        throw 'Default assembly unexpectedly included an archive'
    }
    $cases.Add('published exact inert handoff')
    Assert-Refused 'existing destination' 'fresh output directory' $params -Existing

    $signingParams = $params.Clone()
    $signingParams.OutputDirectory = Join-Path $root 'signing-inputs'
    $signingParams.StageSigningInputs = $true
    $pending = & $assembler @signingParams | ConvertFrom-Json
    $receipt = Get-Content -LiteralPath $pending.signingInputReceiptPath -Raw | ConvertFrom-Json
    $expectedId = "aiw-assessment-signing-inputs-$sourceRevision-$manifestHash"
    $outputNames = @(Get-ChildItem -LiteralPath $signingParams.OutputDirectory -Force -Name | Sort-Object)
    if (($outputNames -join '|') -cne 'inventory.json|package|signing-inputs.json' -or
        $pending.signingInputReceiptPath -cne (Join-Path $signingParams.OutputDirectory 'signing-inputs.json') -or
        $pending.signingInputReceiptSha256 -cne (Get-LowerHash $pending.signingInputReceiptPath) -or
        $pending.artifactId -cne $expectedId -or $pending.releaseReady -ne $false -or
        $receipt.schemaVersion -cne 'aiw.dev/assessment-signing-inputs/v0alpha1' -or
        $receipt.artifactId -cne $expectedId -or $receipt.sourceRevision -cne $sourceRevision -or
        $receipt.target -cne 'x86_64-pc-windows-msvc' -or $receipt.package -cne 'package' -or
        $receipt.inventory -cne 'inventory.json' -or $receipt.manifestSha256 -cne $manifestHash -or
        $receipt.filesVerified -ne 7 -or $receipt.signingPerformed -ne $false -or
        $receipt.signaturesVerified -ne $false -or $receipt.releaseReady -ne $false) {
        throw 'Signing input receipt did not bind the exact inert handoff'
    }
    $observed = & $verifier -PackageRoot $pending.packageRoot -ManifestPath $pending.manifestPath `
        -ManifestSha256 $manifestHash -SourceRevision $sourceRevision | ConvertFrom-Json
    if (-not $observed.exactInventory -or $observed.filesVerified -ne 7) {
        throw 'Published signing inputs did not verify against the reviewed inventory'
    }
    $cases.Add('verified signing input identity and receipt without release archive')
    $wrong = $signingParams.Clone()
    $wrong.OutputDirectory = Join-Path $root 'refused-signing-inputs'
    $wrong.IncludeArchive = $true
    try {
        & $assembler @wrong | Out-Null
        throw 'Signing input staging accepted release archive parameters'
    } catch [System.Management.Automation.ParameterBindingException] {
        if ($_.FullyQualifiedErrorId -notlike 'AmbiguousParameterSet*' -or
            (Test-Path -LiteralPath $wrong.OutputDirectory)) { throw }
        $cases.Add('signing inputs refuse the archive switch')
    }
    $wrong.Remove('IncludeArchive')
    $wrong.ManifestSha256 = '2' * 64
    Assert-Refused 'signing inputs require the independent manifest pin' 'independently supplied SHA-256' $wrong

    $archiveParams = $params.Clone()
    $archiveParams.OutputDirectory = Join-Path $root 'archived-handoff'
    $archiveParams.IncludeArchive = $true
    $archived = & $assembler @archiveParams | ConvertFrom-Json
    if ($archived.archivePath -cne (Join-Path $archiveParams.OutputDirectory 'aiw-assessment.zip') -or
        $archived.archiveSha256 -cne (Get-LowerHash $archived.archivePath) -or
        (Get-LowerHash $archived.manifestPath) -cne $manifestHash) {
        throw 'Assembly did not publish the expected archive and inventory identities'
    }
    $observed = & $verifier -ArchivePath $archived.archivePath -ArchiveSha256 $archived.archiveSha256 `
        -ManifestPath $archived.manifestPath -ManifestSha256 $manifestHash -SourceRevision $sourceRevision | ConvertFrom-Json
    if (-not $observed.exactInventory -or $observed.filesVerified -ne 7 -or
        $observed.archiveSha256 -cne $archived.archiveSha256) {
        throw 'Published archive did not verify against the reviewed inventory'
    }
    $zip = [IO.Compression.ZipFile]::OpenRead($archived.archivePath)
    try {
        $expectedOrder = @('aiw.exe', 'aiw-control-fixture.exe', 'aiw-desktop.exe', 'aiw-guest-agent.exe',
            'LICENSE', 'README.txt', 'THIRD-PARTY-NOTICES.txt')
        if (($zip.Entries.FullName -join '|') -cne ($expectedOrder -join '|')) {
            throw 'Archive did not preserve the expected flat entry order'
        }
    } finally {
        $zip.Dispose()
    }
    $cases.Add('published verified archive in stable entry order')
    Assert-Refused 'existing archive destination' 'fresh output directory' $archiveParams -Existing
    if ((Get-LowerHash $archived.archivePath) -cne $archived.archiveSha256) {
        throw 'Existing archive changed during refusal'
    }

    $wrong = $params.Clone()
    $insideLeaf = 'aiw-refused-output-' + [guid]::NewGuid().ToString('N')
    $checkout = Split-Path -Parent $PSScriptRoot
    $wrong.OutputDirectory = Join-Path $checkout $insideLeaf
    Assert-Refused 'output parent is the checkout' 'outside the source checkout' $wrong
    $caseVariant = Join-Path $checkout 'SCRIPTS'
    $insideParent = if (Test-Path -LiteralPath $caseVariant -PathType Container) { $caseVariant } else { $PSScriptRoot }
    $wrong.OutputDirectory = Join-Path $insideParent $insideLeaf
    Assert-Refused 'output parent is inside the checkout' 'outside the source checkout' $wrong

    $negative = $params.Clone()
    $negative.OutputDirectory = Join-Path $root 'refused'
    $wrong = $negative.Clone()
    $wrong.ManifestSha256 = '2' * 64
    Assert-Refused 'wrong manifest pin' 'independently supplied SHA-256' $wrong
    $wrong = $negative.Clone()
    $wrong.SourceRevision = '2' * 40
    Assert-Refused 'wrong source revision' 'source revision' $wrong

    $cli = Join-Path $locations.CoreDirectory 'aiw.exe'
    $authentic = [IO.File]::ReadAllText($cli)
    try {
        [IO.File]::WriteAllText($cli, $authentic.Replace('inert', 'other'))
        Assert-Refused 'same-size source substitution' 'does not match the pinned size or SHA-256' $negative
        $wrong = $negative.Clone()
        $wrong.IncludeArchive = $true
        Assert-Refused 'same-size source substitution with archive requested' 'does not match the pinned size or SHA-256' $wrong
    } finally {
        [IO.File]::WriteAllText($cli, $authentic)
    }

    Set-Content -LiteralPath $cli -Stream 'AiwAssemblyFixture' -Value 'inert extra stream'
    try { Assert-Refused 'named input stream' 'named data stream' $negative }
    finally { Remove-Item -LiteralPath $cli -Stream 'AiwAssemblyFixture' }

    $junction = Join-Path $root 'core-alias'
    New-Item -ItemType Junction -Path $junction -Target $locations.CoreDirectory | Out-Null
    try {
        $wrong = $negative.Clone()
        $wrong.CoreDirectory = $junction
        Assert-Refused 'reparse input path' 'Reparse paths are not supported' $wrong
    } finally {
        [IO.Directory]::Delete($junction, $false)
    }

    foreach ($record in $records) {
        if ((Get-LowerHash (Join-Path $inputs[$record.path] $record.path)) -cne $record.sha256) {
            throw "Input changed during assembly: $($record.path)"
        }
    }
    if ((Get-LowerHash $manifestPath) -cne $manifestHash) { throw 'Input inventory changed during assembly' }
    $observed = & $verifier -PackageRoot $assembly.packageRoot -ManifestPath $assembly.manifestPath -ManifestSha256 $manifestHash -SourceRevision $sourceRevision | ConvertFrom-Json
    if (-not $observed.exactInventory) { throw 'Existing handoff changed during refusal' }
} finally {
    $resolved = (Resolve-Path -LiteralPath $root).ProviderPath
    if ($resolved -cne $root -or [IO.Path]::GetDirectoryName($resolved) -cne $parent -or
        [IO.Path]::GetFileName($resolved) -cnotmatch '\Aaiw-assembly-test-[0-9a-f]{32}\z' -or
        ((Get-Item -LiteralPath $resolved -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-ChildItem -LiteralPath $resolved -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })) {
        throw 'Refusing to remove an unexpected synthetic fixture root'
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}

[ordered]@{ passed = $true; cases = $cases; scope = 'Offline assembly of inert synthetic files' } | ConvertTo-Json -Compress
