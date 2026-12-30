#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param([switch]$CheckSignedAssembly, [string]$WorkerFixture)

# AIW runtime contract: stable PowerShell Core >=7.6; no compatibility session.
if ($PSVersionTable.PSEdition -cne 'Core' -or $PSVersionTable.PSVersion -lt [version]'7.6' -or $PSVersionTable.PSVersion.PreReleaseLabel -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') { throw 'AIW requires stable x64 PowerShell Core 7.6 or later' }
foreach ($aiwNativeModule in @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security','Microsoft.PowerShell.Archive')) { Import-Module (Join-Path $PSHOME ('Modules\'+$aiwNativeModule+'\'+$aiwNativeModule+'.psd1')) -SkipEditionCheck -ErrorAction Stop }
$PSModuleAutoLoadingPreference = 'None'
if (@(Get-PSSession | Where-Object Name -eq 'WinPSCompatSession').Count) { throw 'AIW prohibits Windows PowerShell compatibility sessions' }
$PSNativeCommandUseErrorActionPreference = $false
$ErrorActionPreference = 'Stop'
$verifier = Join-Path $PSScriptRoot 'verify-desktop-package.ps1'
& (Join-Path $PSScriptRoot 'build-third-party-notices.ps1') -SelfTest | Out-Null
$root = Join-Path ([IO.Path]::GetTempPath()) "aiw-desktop-verifier-$([guid]::NewGuid().ToString('N'))"
$sourceRevision = if ($CheckSignedAssembly) { (git -C (Split-Path -Parent $PSScriptRoot) rev-parse HEAD).Trim() } else { '0123456789abcdef0123456789abcdef01234567' }
$hadInheritedLastExitCode = Test-Path -LiteralPath Variable:LASTEXITCODE
$inheritedLastExitCode = if ($hadInheritedLastExitCode) { $global:LASTEXITCODE } else { $null }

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
function Assert-Rejected([scriptblock]$Operation, [string]$Case) { try { & $Operation | Out-Null } catch { return }; throw "Desktop package verifier accepted $Case" }
function Write-Receipt([string]$Schema, [string[]]$Products, [string]$GuestHash) {
    $rootPrefix = $root.TrimEnd('\') + '\'
    $records = @(Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object { $_.Name -cne 'receipt.json' } | ForEach-Object { [ordered]@{ path = $_.FullName.Substring($rootPrefix.Length).Replace('\', '/'); sizeBytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() } })
    $records = @(Sort-OrdinalRecords $records)
    $core = [ordered]@{ schemaVersion = $Schema; sourceRevision = $sourceRevision; productIds = $Products; cliSha256 = (Get-FileHash -LiteralPath (Join-Path $root 'aiw.exe') -Algorithm SHA256).Hash.ToLowerInvariant(); desktopSha256 = (Get-FileHash -LiteralPath (Join-Path $root 'aiw-desktop.exe') -Algorithm SHA256).Hash.ToLowerInvariant(); guestAgentSha256 = $GuestHash; files = $records; receiptLast = $true }
    $hash = Get-LowerSha256 (Get-CanonicalJsonBytes $core)
    Write-Utf8NoBom (Join-Path $root 'receipt.json') (([ordered]@{ schemaVersion = $core.schemaVersion; sourceRevision = $core.sourceRevision; productIds = $core.productIds; cliSha256 = $core.cliSha256; desktopSha256 = $core.desktopSha256; guestAgentSha256 = $core.guestAgentSha256; files = $core.files; receiptLast = $true; receiptSha256 = $hash }) | ConvertTo-Json -Depth 30)
    return [pscustomobject]@{ hash = $hash; records = $records; core = $core }
}

try {
    # The current package contains only root-level AIW files and no product assets.
    $neutralPaths=@('aiw.exe','aiw-desktop.exe','aiw-guest-agent.exe','aiw-msix-worker.exe','README.txt','LICENSE','THIRD-PARTY-NOTICES.txt','verify-desktop-package.ps1')
    New-Item -ItemType Directory -Path $root | Out-Null
    foreach($name in $neutralPaths){ Write-Utf8NoBom (Join-Path $root $name) "fixture:$name" }
    $workerPath=Join-Path $root 'aiw-msix-worker.exe'
    if ($WorkerFixture) { Copy-Item -LiteralPath $WorkerFixture -Destination $workerPath -Force }
    $guestPath=Join-Path $root 'aiw-guest-agent.exe'
    $guestHash=(Get-FileHash -LiteralPath $guestPath).Hash.ToLowerInvariant()
    $neutral=Write-Receipt 'aiw.dev/desktop-package/v0alpha4' @() $guestHash
    $receiptHash=$neutral.hash
    $valid=& $verifier -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision | ConvertFrom-Json
    if (!$valid.exactInventory -or $valid.packageSchemaVersion -cne 'aiw.dev/desktop-package/v0alpha4' -or $valid.filesVerified -ne $neutralPaths.Count) { throw 'Flat AIW package did not verify' }
    & (Join-Path $PSScriptRoot 'test-desktop-package-archive.ps1') -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision
    $wrongGuest=Write-Receipt 'aiw.dev/desktop-package/v0alpha4' @() ('0'*64)
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $wrongGuest.hash -SourceRevision $sourceRevision } 'divergent standalone guest identity'
    foreach ($name in 'aiw-guest-agent.exe','aiw-msix-worker.exe','THIRD-PARTY-NOTICES.txt') {
        $p=Join-Path $root $name;$saved=[IO.File]::ReadAllBytes($p);[IO.File]::Delete($p)
        try {
            $missing=Write-Receipt 'aiw.dev/desktop-package/v0alpha4' @() $guestHash
            Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $missing.hash -SourceRevision $sourceRevision } "neutral package missing $name"
        } finally { [IO.File]::WriteAllBytes($p,$saved) }
    }
    $wrongProduct=Write-Receipt 'aiw.dev/desktop-package/v0alpha4' @('legacy-product') $guestHash
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $wrongProduct.hash -SourceRevision $sourceRevision } 'neutral package declaring a fixed product'
    $extraDirectory=Join-Path $root 'product'
    New-Item -ItemType Directory -Path $extraDirectory | Out-Null
    Write-Utf8NoBom (Join-Path $extraDirectory 'unexpected.json') '{}'
    $extra=Write-Receipt 'aiw.dev/desktop-package/v0alpha4' @() $guestHash
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $extra.hash -SourceRevision $sourceRevision } 'neutral package with product payload'
    [IO.File]::Delete((Join-Path $extraDirectory 'unexpected.json'))
    $emptyDirReceipt=Write-Receipt 'aiw.dev/desktop-package/v0alpha4' @() $guestHash
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $emptyDirReceipt.hash -SourceRevision $sourceRevision } 'neutral package containing a directory'
    [IO.Directory]::Delete($extraDirectory)
    $neutral=Write-Receipt 'aiw.dev/desktop-package/v0alpha4' @() $guestHash
    if ($neutral.hash -cne $receiptHash){throw 'Restored candidate receipt changed'}
    & {
        # Synthetic signing-policy control: former named guest paths are never
        # consulted, and each standalone tool must have a valid signature.
        foreach ($refusedName in 'aiw-guest-agent.exe','aiw-msix-worker.exe') {
            $probe=[Collections.Generic.List[string]]::new()
            function Get-AuthenticodeSignature {
                param([string]$LiteralPath)
                $probe.Add($LiteralPath)
                $certificate=[pscustomobject]@{}
                $certificate|Add-Member -MemberType ScriptMethod -Name GetNameInfo -Value {param($type,$issuer) 'Nathan McNulty'}
                [pscustomobject]@{Status=$(if([IO.Path]::GetFileName($LiteralPath) -ceq $refusedName){'NotSigned'}else{'Valid'});SignatureType='Authenticode';SignerCertificate=$certificate;TimeStamperCertificate=$certificate}
            }
            $refusal=$root+'-neutral-refusal'
            $reject=$null
            try { & (Join-Path $PSScriptRoot 'desktop-package-archive.ps1') -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision -OutputDirectory $refusal -RequirePublisherSignature | Out-Null } catch {$reject=$_.Exception.Message}
            if ($reject -notlike '*requires valid timestamped Authenticode*' -or @($probe|Where-Object {[IO.Path]::GetFileName($_) -ceq $refusedName}).Count -ne 1 -or @($probe|Where-Object {$_ -match '[\\/]product[\\/]'}).Count -or (Test-Path -LiteralPath $refusal)) {throw 'Neutral signature roster did not refuse an invalid standalone tool'}
        }
    }
    if ($CheckSignedAssembly) {
        # Kept outside the unsigned package's closed inventory.
        $signedInputs = $root + '-signed-inputs'
        New-Item -ItemType Directory -Path $signedInputs | Out-Null
        try {
            foreach ($name in @('aiw.exe', 'aiw-desktop.exe', 'aiw-msix-worker.exe', 'aiw-guest-agent.exe', 'verify-desktop-package.ps1')) { Copy-Item -LiteralPath (Join-Path $root $name) -Destination (Join-Path $signedInputs $name) }
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'desktop-package-archive.ps1') -Destination (Join-Path $signedInputs 'desktop-package-archive.ps1')
            $buildFiles = @(Get-ChildItem -LiteralPath $signedInputs -File | ForEach-Object { @{ name = $_.Name; sizeBytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() } })
            $buildPath = $root + '-build.json'
            @{ sourceRevision = $sourceRevision; receiptSha256 = $receiptHash; files = $buildFiles } | ConvertTo-Json -Depth 5 | Set-Content $buildPath
            $parameters = @{ UnsignedPackageRoot = $root; UnsignedReceiptSha256 = $receiptHash; SourceRevision = $sourceRevision; SignedArtifactsDirectory = $signedInputs; BuildRecord = $buildPath; OutputDirectory = $root + '-assembled'; EvidenceDirectory = $root + '-evidence' }
            [IO.File]::Delete((Join-Path $signedInputs 'aiw-msix-worker.exe'))
            $rejection = $null
            try { & (Join-Path $PSScriptRoot 'assemble-signed-desktop-package.ps1') @parameters | Out-Null } catch { $rejection = $_.Exception.Message }
            if ($rejection -notlike '*exactly the six fixed ordinary files*' -or (Test-Path -LiteralPath $parameters.EvidenceDirectory)) { throw 'Missing worker accepted before signature verification' }
            Copy-Item -LiteralPath $workerPath -Destination (Join-Path $signedInputs 'aiw-msix-worker.exe')
            $rejection = $null
            try { & (Join-Path $PSScriptRoot 'assemble-signed-desktop-package.ps1') @parameters | Out-Null } catch { $rejection = $_.Exception.Message }
            if ($rejection -notlike '*requires valid timestamped Authenticode*') { throw "Expected real unsigned-signature refusal, got: $rejection" }
            if (Test-Path -LiteralPath $parameters.OutputDirectory) { throw 'Unsigned assembly published a package' }
            $negative = Get-Content (Join-Path $parameters.EvidenceDirectory 'aiw.exe.signature.json') -Raw | ConvertFrom-Json
            if ($negative.verified -or $negative.signatureStatus -eq 'Valid') { throw 'Unsigned fixture assembly did not retain a truthful signature refusal' }
            $parameters.EvidenceDirectory = $root + '-bad-record-evidence'
            $badBuild = Get-Content $buildPath -Raw | ConvertFrom-Json
            ($badBuild.files | Where-Object name -CEQ 'aiw-msix-worker.exe').sha256 = '0' * 64
            $badBuild | ConvertTo-Json -Depth 5 | Set-Content $buildPath
            $rejection = $null
            try { & (Join-Path $PSScriptRoot 'assemble-signed-desktop-package.ps1') @parameters | Out-Null } catch { $rejection = $_.Exception.Message }
            if ($rejection -notlike '*Unsigned signing input differs*' -or (Test-Path -LiteralPath $parameters.EvidenceDirectory)) { throw 'Assembly failed to reject build input drift before signature processing' }
        } finally {
            foreach ($owned in @($signedInputs, ($root + '-evidence'))) {
                if (Test-Path -LiteralPath $owned) {
                    if ((Split-Path -Parent $owned) -ine ([IO.Path]::GetTempPath()).TrimEnd('\') -or -not $owned.StartsWith($root + '-', [StringComparison]::OrdinalIgnoreCase) -or (Get-ChildItem -LiteralPath $owned -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })) { throw 'Unexpected signed fixture cleanup target' }
                    Remove-Item -LiteralPath $owned -Recurse -Force
                }
            }
            if (Test-Path -LiteralPath ($root + '-build.json')) { Remove-Item -LiteralPath ($root + '-build.json') -Force }
        }
    }

    [IO.File]::Delete((Join-Path $root 'aiw-guest-agent.exe'))
    [IO.File]::Delete((Join-Path $root 'THIRD-PARTY-NOTICES.txt'))
    $paths = @(
        'aiw.exe', 'aiw-desktop.exe', 'aiw-msix-worker.exe', 'README.txt', 'LICENSE', 'verify-desktop-package.ps1',
        'product/notepad-plus-plus/manifest.json', 'product/notepad-plus-plus/project.yaml', 'product/notepad-plus-plus/tools/aiw-guest-agent.exe',
        'product/notepad-plus-plus-interactive/manifest.json', 'product/notepad-plus-plus-interactive/project.yaml', 'product/notepad-plus-plus-interactive/tools/aiw-guest-agent.exe',
        'product/bambu-studio/manifest.json', 'product/bambu-studio/project.json', 'product/bambu-studio/tools/aiw-guest-agent.exe'
    )
    foreach ($path in $paths) { New-Item -ItemType Directory -Path (Split-Path -Parent (Join-Path $root $path)) -Force | Out-Null; Write-Utf8NoBom (Join-Path $root $path) "fixture:$path" }
    $workerPath=Join-Path $root 'aiw-msix-worker.exe'
    if ($WorkerFixture) { Copy-Item -LiteralPath $WorkerFixture -Destination $workerPath -Force }
    $workerBytes=[IO.File]::ReadAllBytes($workerPath)
    $guestBytes = [Text.UTF8Encoding]::new($false).GetBytes('fixture:shared-guest')
    foreach ($guestPath in @('product\notepad-plus-plus\tools\aiw-guest-agent.exe', 'product\notepad-plus-plus-interactive\tools\aiw-guest-agent.exe', 'product\bambu-studio\tools\aiw-guest-agent.exe')) { [IO.File]::WriteAllBytes((Join-Path $root $guestPath), $guestBytes) }
    foreach ($product in @(@{ dir = 'notepad-plus-plus'; id = 'notepad-plus-plus-local-settings'; project = 'project.yaml'; scenario = 'install-launch-close' }, @{ dir = 'notepad-plus-plus-interactive'; id = 'notepad-plus-plus-interactive'; project = 'project.yaml'; scenario = 'install-launch-close' }, @{ dir = 'bambu-studio'; id = 'bambu-studio-export'; project = 'project.json'; scenario = 'local-file-export' })) {
        $productRoot = Join-Path $root "product\$($product.dir)"
        $project = Join-Path $productRoot $product.project; $guest = Join-Path $productRoot 'tools\aiw-guest-agent.exe'
        $manifest = [ordered]@{ schemaVersion = 'aiw.dev/admin-product-assets/v0alpha1'; productId = $product.id; projectPath = $product.project; projectSha256 = (Get-FileHash -LiteralPath $project -Algorithm SHA256).Hash.ToLowerInvariant(); guestAgentPath = 'tools/aiw-guest-agent.exe'; scenarioId = $product.scenario; guestAgentSha256 = (Get-FileHash -LiteralPath $guest -Algorithm SHA256).Hash.ToLowerInvariant() }
        Write-Utf8NoBom (Join-Path $productRoot 'manifest.json') ($manifest | ConvertTo-Json -Depth 10)
    }
    $guestHash = (Get-FileHash -LiteralPath (Join-Path $root 'product\notepad-plus-plus\tools\aiw-guest-agent.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
    $written = Write-Receipt 'aiw.dev/desktop-package/v0alpha3' @('notepad-plus-plus', 'notepad-plus-plus-interactive', 'bambu-studio') $guestHash
    $receiptHash = $written.hash
    $records = $written.records
    $core = $written.core

    $valid = & $verifier -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision | ConvertFrom-Json
    if ($valid.exactInventory -ne $true -or $valid.filesVerified -ne $records.Count) { throw 'Valid desktop package fixture did not verify' }
    $missingRoot = Join-Path $root 'missing-package'
    try {
        & $verifier -PackageRoot $missingRoot -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision | Out-Null
        throw 'Missing package was accepted'
    } catch {
        if ($_.Exception.Message -cne 'Package root is missing') { throw }
    }
    & {
        # Model a provider that cannot resolve existence and returns the real error on lookup.
        function Test-Path { return $false }
        function Get-Item { throw [UnauthorizedAccessException]::new('Synthetic metadata access failure') }
        try {
            & $verifier -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision | Out-Null
            throw 'Metadata access failure was accepted'
        } catch [UnauthorizedAccessException] {
            if ($_.Exception.Message -cne 'Synthetic metadata access failure') { throw }
        }
    }
    $normalizedRoot = & $verifier -PackageRoot ($root + '\') -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision | ConvertFrom-Json
    if ($normalizedRoot.exactInventory -ne $true) { throw 'Trailing-separator package root did not verify' }
    $differentCasedRoot = $root.ToUpperInvariant()
    $differentCased = & $verifier -PackageRoot $differentCasedRoot -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision | ConvertFrom-Json
    if ($differentCased.exactInventory -ne $true -or $differentCased.filesVerified -ne $records.Count) { throw 'Differently cased Windows package root did not verify' }
    $nestedReceipt = Join-Path $root 'product\receipt.json'
    try {
        Write-Utf8NoBom $nestedReceipt 'unexpected nested fixture'
        Assert-Rejected { & $verifier -PackageRoot $differentCasedRoot -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision } 'an unexpected nested receipt.json'
    }
    finally {
        Remove-Item -LiteralPath $nestedReceipt -Force
    }
    & (Join-Path $PSScriptRoot 'test-desktop-package-archive.ps1') -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision

    # Current receipt binds the worker bytes in the closed payload roster.
    [IO.File]::AppendAllText($workerPath, 'drift')
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision } 'drifted MSIX worker'
    [IO.File]::WriteAllBytes($workerPath,$workerBytes)
    [IO.File]::Delete($workerPath)
    $missingWorker=Write-Receipt 'aiw.dev/desktop-package/v0alpha3' @('notepad-plus-plus','notepad-plus-plus-interactive','bambu-studio') $guestHash
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $missingWorker.hash -SourceRevision $sourceRevision } 'current package missing worker even with recomputed receipt'
    [IO.File]::WriteAllBytes($workerPath,$workerBytes)
    $written=Write-Receipt 'aiw.dev/desktop-package/v0alpha3' @('notepad-plus-plus','notepad-plus-plus-interactive','bambu-studio') $guestHash
    if ($written.hash -cne $receiptHash) { throw 'Restored worker changed receipt' }
    $signedExport = Join-Path ([IO.Path]::GetTempPath()) "aiw-signed-refusal-$([guid]::NewGuid().ToString('N'))"
    Assert-Rejected { & (Join-Path $PSScriptRoot 'desktop-package-archive.ps1') -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision -OutputDirectory $signedExport -RequirePublisherSignature } 'unsigned payload requested as an authenticated handoff'
    if (Test-Path -LiteralPath $signedExport) { throw 'Unsigned handoff was published despite signature refusal' }
    # Isolate the verifier ordering regression: the tool is accepted by the
    # signature probe, while its sibling verifier is explicitly rejected.
    # The real unsigned-signature controls above/below do not use this probe.
    $sidecarRoot = $root + '-sidecar'
    New-Item -ItemType Directory -Path $sidecarRoot | Out-Null
    try {
        $testTool = Join-Path $sidecarRoot 'desktop-package-archive.ps1'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'desktop-package-archive.ps1') -Destination $testTool
        $archiveSource = Get-Content -LiteralPath $testTool -Raw
        $limitDeclaration = '$maximumArchiveBytes = 512MB'
        if ([regex]::Matches($archiveSource, [regex]::Escape($limitDeclaration)).Count -ne 1) { throw 'Archive limit declaration changed' }
        $payloadBytes = [long](($records | Measure-Object -Property sizeBytes -Sum).Sum)
        $receiptBytes = (Get-Item -LiteralPath (Join-Path $root 'receipt.json')).Length
        # Include the receipt in the aggregate. Each synthetic file still fits individually.
        $smallLimit = $payloadBytes + $receiptBytes - 1
        [IO.File]::WriteAllText($testTool, $archiveSource.Replace($limitDeclaration, ('$maximumArchiveBytes = ' + $smallLimit)))
        Copy-Item -LiteralPath $verifier -Destination (Join-Path $sidecarRoot 'verify-desktop-package.ps1')
        $boundedOutput = Join-Path $sidecarRoot 'over-budget'
        & {
            function New-Item { throw 'Archive began staging before checking its limit' }
            try {
                & $testTool -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision -OutputDirectory $boundedOutput | Out-Null
                throw 'Aggregate limit accepted a package one byte over budget'
            } catch {
                if ($_.Exception.Message -cne 'Archive contents exceed the bounded handoff contract') { throw }
            }
        }
        if (Test-Path -LiteralPath $boundedOutput) { throw 'Aggregate refusal published a destination' }
        [IO.File]::WriteAllText($testTool, $archiveSource)
        $marker = Join-Path $sidecarRoot 'verifier-executed.txt'
        "[IO.File]::WriteAllText('$marker', 'executed')" | Set-Content (Join-Path $sidecarRoot 'verify-desktop-package.ps1')
        function Get-AuthenticodeSignature {
            param([string]$LiteralPath)
            $certificate = [pscustomobject]@{}
            $certificate | Add-Member -MemberType ScriptMethod -Name GetNameInfo -Value { param($type, $issuer) 'Nathan McNulty' }
            [pscustomobject]@{ Status = $(if ([IO.Path]::GetFileName($LiteralPath) -ceq 'desktop-package-archive.ps1') { 'Valid' } else { 'HashMismatch' }); SignatureType = 'Authenticode'; SignerCertificate = $certificate; TimeStamperCertificate = $certificate }
        }
        foreach ($operation in @('Export', 'Expand')) {
            $parameters = @{ OutputDirectory = (Join-Path $sidecarRoot $operation); ReceiptSha256 = $receiptHash; SourceRevision = $sourceRevision; RequirePublisherSignature = $true }
            if ($operation -ceq 'Export') { $parameters.PackageRoot = $root } else { $parameters.ArchivePath = Join-Path $sidecarRoot 'unused.zip'; $parameters.ArchiveSha256 = '0' * 64 }
            $rejection = $null
            try { & $testTool @parameters | Out-Null } catch { $rejection = $_.Exception.Message }
            if ($rejection -notlike '*requires valid timestamped Authenticode*' -or (Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath $parameters.OutputDirectory)) { throw 'Signed handoff executed a rejected verifier sidecar' }
        }
        # Simulate valid signatures for existing files but a missing/invalid worker
        # signature. This is an ordering/control test, not real signature evidence.
        Copy-Item -LiteralPath $verifier -Destination (Join-Path $sidecarRoot 'verify-desktop-package.ps1') -Force
        $probePaths=[Collections.Generic.List[string]]::new()
        function Get-AuthenticodeSignature {
            param([string]$LiteralPath)
            $name=[IO.Path]::GetFileName($LiteralPath)
            $probePaths.Add($name)
            $certificate=[pscustomobject]@{}
            $certificate | Add-Member -MemberType ScriptMethod -Name GetNameInfo -Value { param($type,$issuer) 'Nathan McNulty' }
            [pscustomobject]@{ Status=$(if($name -ceq 'aiw-msix-worker.exe'){'NotSigned'}else{'Valid'}); SignatureType='Authenticode';SignerCertificate=$certificate;TimeStamperCertificate=$certificate }
        }
        $workerRefusal=Join-Path $sidecarRoot 'worker-refusal'
        $reject=$null
        try { & $testTool -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision -OutputDirectory $workerRefusal -RequirePublisherSignature | Out-Null } catch { $reject=$_.Exception.Message }
        if ($reject -notlike '*requires valid timestamped Authenticode*' -or $probePaths -cnotcontains 'aiw-msix-worker.exe' -or (Test-Path -LiteralPath $workerRefusal)) { throw 'Signed handoff omitted worker signature enforcement' }
        # Model a signed verifier of the previous result shape, an unknown
        # schema, and a verifier/receipt disagreement. None can downgrade the checks.
        foreach ($version in @($null,'aiw.dev/desktop-package/v0alpha4','aiw.dev/desktop-package/v0alpha2')) {
            $legacyResult=@{exactInventory=$true}
            if ($null -ne $version) { $legacyResult.packageSchemaVersion=$version }
            $json=$legacyResult|ConvertTo-Json -Compress
            [IO.File]::WriteAllText((Join-Path $sidecarRoot 'verify-desktop-package.ps1'),("'"+$json+"'"))
            $probePaths.Clear()
            $reject=$null
            try { & $testTool -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision -OutputDirectory $workerRefusal -RequirePublisherSignature | Out-Null } catch { $reject=$_.Exception.Message }
            if ($reject -notlike '*matching verifier that reports the package schema*' -or $probePaths -ccontains 'aiw.exe' -or (Test-Path -LiteralPath $workerRefusal)) { throw 'Schema ambiguity accepted by signature policy' }
        }
    } finally {
        Remove-Item -LiteralPath Function:Get-AuthenticodeSignature -ErrorAction SilentlyContinue
        if ((Split-Path -Parent $sidecarRoot) -ine ([IO.Path]::GetTempPath()).TrimEnd('\') -or -not $sidecarRoot.StartsWith($root + '-', [StringComparison]::OrdinalIgnoreCase) -or (Get-ChildItem -LiteralPath $sidecarRoot -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })) { throw 'Unexpected sidecar fixture cleanup target' }
        Remove-Item -LiteralPath $sidecarRoot -Recurse -Force
    }
    # Legacy releases remain byte-verified with their original roster and pin.
    [IO.File]::Delete($workerPath)
    $historical2=Write-Receipt 'aiw.dev/desktop-package/v0alpha2' @('notepad-plus-plus','notepad-plus-plus-interactive','bambu-studio') $guestHash
    $v2=& $verifier -PackageRoot $root -ReceiptSha256 $historical2.hash -SourceRevision $sourceRevision | ConvertFrom-Json
    if (!$v2.exactInventory -or $v2.packageSchemaVersion -cne 'aiw.dev/desktop-package/v0alpha2') { throw 'Historical v0alpha2 desktop package did not verify' }
    & (Join-Path $PSScriptRoot 'test-desktop-package-archive.ps1') -PackageRoot $root -ReceiptSha256 $historical2.hash -SourceRevision $sourceRevision
    & {
        # A legacy v0alpha2 signed package still needs all three historical
        # guest signatures; an invalid Bambu guest must prevent export.
        $paths=[Collections.Generic.List[string]]::new()
        function Get-AuthenticodeSignature {
            param([string]$LiteralPath)
            $paths.Add($LiteralPath)
            $certificate=[pscustomobject]@{}
            $certificate | Add-Member -MemberType ScriptMethod -Name GetNameInfo -Value { param($type,$issuer) 'Nathan McNulty' }
            [pscustomobject]@{ Status=$(if($LiteralPath -match 'bambu-studio.*aiw-guest-agent\.exe$'){'NotSigned'}else{'Valid'}); SignatureType='Authenticode';SignerCertificate=$certificate;TimeStamperCertificate=$certificate }
        }
        $legacyRefusal=$root+'-legacy-bambu-refusal'
        $reject=$null
        try { & (Join-Path $PSScriptRoot 'desktop-package-archive.ps1') -PackageRoot $root -ReceiptSha256 $historical2.hash -SourceRevision $sourceRevision -OutputDirectory $legacyRefusal -RequirePublisherSignature | Out-Null } catch { $reject=$_.Exception.Message }
        if ($reject -notlike '*requires valid timestamped Authenticode*' -or @($paths|Where-Object {$_ -match 'bambu-studio.*aiw-guest-agent\.exe$'}).Count -ne 1 -or @($paths|Where-Object {$_ -match 'aiw-msix-worker\.exe$'}).Count -ne 0 -or (Test-Path -LiteralPath $legacyRefusal)) { throw 'Historical v0alpha2 signed roster was not preserved' }
    }
    [IO.File]::WriteAllBytes($workerPath,$workerBytes)
    $extraWorker=Write-Receipt 'aiw.dev/desktop-package/v0alpha2' @('notepad-plus-plus','notepad-plus-plus-interactive','bambu-studio') $guestHash
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $extraWorker.hash -SourceRevision $sourceRevision } 'historical receipt relabeled with extra worker'
    [IO.File]::Delete($workerPath)
    $bambuRoot = Join-Path $root 'product\bambu-studio'
    $bambuFiles = @{}
    foreach ($relative in @('manifest.json', 'project.json', 'tools\aiw-guest-agent.exe')) { $bambuFiles[$relative] = [IO.File]::ReadAllBytes((Join-Path $bambuRoot $relative)) }
    Remove-Item -LiteralPath $bambuRoot -Recurse -Force
    $historical = Write-Receipt 'aiw.dev/desktop-package/v0alpha1' @('notepad-plus-plus', 'notepad-plus-plus-interactive') $guestHash
    $validHistorical = & $verifier -PackageRoot $root -ReceiptSha256 $historical.hash -SourceRevision $sourceRevision | ConvertFrom-Json
    if ($validHistorical.exactInventory -ne $true -or $validHistorical.filesVerified -ne $historical.records.Count) { throw 'Historical v0alpha1 desktop package fixture did not verify' }
    & (Join-Path $PSScriptRoot 'test-desktop-package-archive.ps1') -PackageRoot $root -ReceiptSha256 $historical.hash -SourceRevision $sourceRevision
    foreach ($relative in $bambuFiles.Keys) { New-Item -ItemType Directory -Path (Split-Path -Parent (Join-Path $bambuRoot $relative)) -Force | Out-Null; [IO.File]::WriteAllBytes((Join-Path $bambuRoot $relative), $bambuFiles[$relative]) }
    [IO.File]::WriteAllBytes($workerPath,$workerBytes)
    $written = Write-Receipt 'aiw.dev/desktop-package/v0alpha3' @('notepad-plus-plus', 'notepad-plus-plus-interactive', 'bambu-studio') $guestHash
    $receiptHash = $written.hash; $records = $written.records; $core = $written.core

    $wrongProducts = Write-Receipt 'aiw.dev/desktop-package/v0alpha3' @('notepad-plus-plus', 'notepad-plus-plus-interactive', 'wrong-product') $guestHash
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $wrongProducts.hash -SourceRevision $sourceRevision } 'wrong product set'
    $unknownSchema = Write-Receipt 'aiw.dev/desktop-package/v0alpha5' @() $guestHash
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $unknownSchema.hash -SourceRevision $sourceRevision } 'an unknown desktop package schema'
    $written = Write-Receipt 'aiw.dev/desktop-package/v0alpha3' @('notepad-plus-plus', 'notepad-plus-plus-interactive', 'bambu-studio') $guestHash
    $receiptHash = $written.hash; $records = $written.records; $core = $written.core

    $bambuManifestPath = Join-Path $bambuRoot 'manifest.json'
    $bambuManifestBytes = [IO.File]::ReadAllBytes($bambuManifestPath)
    $bambuManifest = Get-Content -Raw -LiteralPath $bambuManifestPath | ConvertFrom-Json
    $bambuManifest.productId = 'wrong-product'
    Write-Utf8NoBom $bambuManifestPath ($bambuManifest | ConvertTo-Json -Depth 10)
    $wrongIdentity = Write-Receipt 'aiw.dev/desktop-package/v0alpha3' @('notepad-plus-plus', 'notepad-plus-plus-interactive', 'bambu-studio') $guestHash
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $wrongIdentity.hash -SourceRevision $sourceRevision } 'mismatched Bambu product identity'
    [IO.File]::WriteAllBytes($bambuManifestPath, $bambuManifestBytes)

    $bambuManifest = Get-Content -Raw -LiteralPath $bambuManifestPath | ConvertFrom-Json
    $bambuManifest.guestAgentSha256 = ('1' * 64)
    Write-Utf8NoBom $bambuManifestPath ($bambuManifest | ConvertTo-Json -Depth 10)
    $wrongGuest = Write-Receipt 'aiw.dev/desktop-package/v0alpha3' @('notepad-plus-plus', 'notepad-plus-plus-interactive', 'bambu-studio') $guestHash
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $wrongGuest.hash -SourceRevision $sourceRevision } 'mismatched Bambu guest identity'
    [IO.File]::WriteAllBytes($bambuManifestPath, $bambuManifestBytes)
    $written = Write-Receipt 'aiw.dev/desktop-package/v0alpha3' @('notepad-plus-plus', 'notepad-plus-plus-interactive', 'bambu-studio') $guestHash
    $receiptHash = $written.hash; $records = $written.records; $core = $written.core
    if (($env:OS -eq 'Windows_NT' -or $IsWindows) -and $PSVersionTable.PSVersion.Major -ge 7) {
        $powerShellCoreOutput = & (Join-Path $PSHOME 'pwsh.exe') -NoProfile -ExecutionPolicy Bypass -File $verifier -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision | Out-String
        $powerShellCoreExit = $LASTEXITCODE
        if ($powerShellCoreExit -ne 0) { throw "PowerShell Core verifier failed with native exit code $powerShellCoreExit" }
        $powerShellCoreResult = $powerShellCoreOutput | ConvertFrom-Json
        if ($powerShellCoreResult.exactInventory -ne $true -or [string]$powerShellCoreResult.receiptSha256 -cne $receiptHash) { throw 'PowerShell Core verifier result differed from the PowerShell 7 result' }
    }
    & $env:ComSpec /d /c 'exit 19' | Out-Null
    $stale = & $verifier -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision | ConvertFrom-Json
    if ($stale.exactInventory -ne $true) { throw 'Verifier output depended on stale native exit state' }

    $originalReceipt = [IO.File]::ReadAllBytes((Join-Path $root 'receipt.json'))
    $divergentCore = [ordered]@{ schemaVersion = $core.schemaVersion; sourceRevision = $core.sourceRevision; productIds = $core.productIds; cliSha256 = $core.cliSha256; desktopSha256 = $core.desktopSha256; guestAgentSha256 = ('1' * 64); files = $core.files; receiptLast = $true }
    $divergentReceiptHash = Get-LowerSha256 (Get-CanonicalJsonBytes $divergentCore)
    Write-Utf8NoBom (Join-Path $root 'receipt.json') (([ordered]@{ schemaVersion = $divergentCore.schemaVersion; sourceRevision = $divergentCore.sourceRevision; productIds = $divergentCore.productIds; cliSha256 = $divergentCore.cliSha256; desktopSha256 = $divergentCore.desktopSha256; guestAgentSha256 = $divergentCore.guestAgentSha256; files = $divergentCore.files; receiptLast = $true; receiptSha256 = $divergentReceiptHash }) | ConvertTo-Json -Depth 30)
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $divergentReceiptHash -SourceRevision $sourceRevision } 'divergent guest-agent receipt identity'
    [IO.File]::WriteAllBytes((Join-Path $root 'receipt.json'), $originalReceipt)

    Write-Utf8NoBom (Join-Path $root 'unexpected.txt') 'extra'
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision } 'an extra file'
    Remove-Item -LiteralPath (Join-Path $root 'unexpected.txt') -Force
    Remove-Item -LiteralPath $bambuRoot -Recurse -Force
    $missingProduct = Write-Receipt 'aiw.dev/desktop-package/v0alpha3' @('notepad-plus-plus', 'notepad-plus-plus-interactive', 'bambu-studio') $guestHash
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $missingProduct.hash -SourceRevision $sourceRevision } 'a missing Bambu product'
    foreach ($relative in $bambuFiles.Keys) { New-Item -ItemType Directory -Path (Split-Path -Parent (Join-Path $bambuRoot $relative)) -Force | Out-Null; [IO.File]::WriteAllBytes((Join-Path $bambuRoot $relative), $bambuFiles[$relative]) }
    $written = Write-Receipt 'aiw.dev/desktop-package/v0alpha3' @('notepad-plus-plus', 'notepad-plus-plus-interactive', 'bambu-studio') $guestHash
    $receiptHash = $written.hash
    Write-Utf8NoBom (Join-Path $root 'aiw.exe') 'drifted'
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision } 'drifted executable bytes'
    Write-Utf8NoBom (Join-Path $root 'aiw.exe') 'fixture:aiw.exe'
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 ('0' * 64) -SourceRevision $sourceRevision } 'an independently supplied receipt mismatch'
    Remove-Item -LiteralPath (Join-Path $root 'product\notepad-plus-plus\project.yaml') -Force
    Assert-Rejected { & $verifier -PackageRoot $root -ReceiptSha256 $receiptHash -SourceRevision $sourceRevision } 'a missing payload'
    Write-Host 'Desktop package verifier contract passed.' -ForegroundColor Green
}
finally {
    if (Test-Path -LiteralPath $root) {
        $resolvedRoot = (Get-Item -LiteralPath $root -Force).FullName
        $expectedParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
        if ((Split-Path -Parent $resolvedRoot) -ine $expectedParent -or
            (Split-Path -Leaf $resolvedRoot) -notmatch '^aiw-desktop-verifier-[0-9a-f]{32}$' -or
            ((Get-Item -LiteralPath $resolvedRoot -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Refusing cleanup outside the owned desktop verifier fixture'
        }
        Remove-Item -LiteralPath $resolvedRoot -Recurse -Force
    }
    if ($hadInheritedLastExitCode) { $global:LASTEXITCODE = $inheritedLastExitCode } else { Remove-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue }
}
