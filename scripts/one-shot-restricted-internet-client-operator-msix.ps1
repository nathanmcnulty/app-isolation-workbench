#Requires -Version 7.6
#Requires -PSEdition Core
# Temporary credential-free assembly of one fixed project-owned restricted Internet client GUI control; no network use.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Aiw,[Parameter(Mandatory)][string]$Output)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'powershell-runtime.ps1')
$null=Assert-AiwPowerShellRuntime
if ($env:ACTIONS_ID_TOKEN_REQUEST_URL -or $env:ACTIONS_ID_TOKEN_REQUEST_TOKEN) { throw 'Unsigned assembly must not have OIDC authority.' }
# The independently reviewed product engine is an immutable checkout in the
# uncredentialed job, never a mutable PR branch or input to the signer.
$product=Join-Path (Split-Path -Parent $PSScriptRoot) 'product'
$productRevision=(git -C $product rev-parse HEAD).Trim()
if ($LASTEXITCODE -or $productRevision -cne 'b23d3cf5c412fd29fdfbbbac01861185b6244b3b' -or (git -C $product rev-parse 'HEAD^{tree}').Trim() -cne '3c2e6c7282854f19c946b630247b6fc3384e921f') { throw 'Exact independently reviewed product source required.' }
$root=Join-Path ([IO.Path]::GetTempPath()) ('aiw-one-shot-internet-operator-msix-'+[guid]::NewGuid().ToString('N'))
$src=Join-Path $root 'source'
$null=[IO.Directory]::CreateDirectory($src)
try {
    # Fixed reviewed test-only source; no timer, automatic close, network or file access.
    $program=Join-Path $PSScriptRoot '../fixtures/msix-lifecycle/restricted-operator-control.rs'
    $sourceHash=(Get-FileHash -LiteralPath $program).Hash.ToLowerInvariant()
    if ($sourceHash -cne 'c07ed8aea48d32b89c27e43846ad44fe699075266387f3865c4088bb81800965') { throw 'Fixed GUI control source differs.' }
    & rustc +stable --edition 2024 --target x86_64-pc-windows-msvc -C panic=abort -C opt-level=s -C link-arg=/NODEFAULTLIB -C link-arg=/ENTRY:fixture_entry -C link-arg=/SUBSYSTEM:WINDOWS -C link-arg=/Brepro -o (Join-Path $root 'control.exe') $program
    if ($LASTEXITCODE) { throw 'Building the fixed restricted GUI program failed.' }
    # Never include incidental linker output (such as PDBs) in the fixed payload.
    [IO.File]::Copy((Join-Path $root 'control.exe'),(Join-Path $src 'control.exe'))
    $ms=[IO.MemoryStream]::new()
    $bw=[IO.BinaryWriter]::new($ms)
    $n='control.exe'
    $p=Join-Path $src $n
    $controlHash=(Get-FileHash -LiteralPath $p).Hash.ToLowerInvariant()
    $bw.Write([uint64]$n.Length); $bw.Write([Text.Encoding]::UTF8.GetBytes($n)); $bw.Write([byte]1)
    $bw.Write([uint64](Get-Item -LiteralPath $p).Length); $bw.Write([Convert]::FromHexString($controlHash))
    $identity=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($ms.ToArray())).ToLowerInvariant()
    $bw.Dispose(); $ms.Dispose()
    $project=@{schemaVersion='aiw.dev/v0alpha2'; kind='AppIsolationProject'; metadata=@{name='restricted-operator-control';displayName='Restricted operator control';owner='administrator'};
        application=@{type='portableDirectory';path='source';contentManifestSha256=$identity;architecture='x64';entryPoints=@(@{id='main';path='control.exe'})};
        isolationIntent=@{runtimeBoundary='windowsSandbox';network='blocked';allowClipboard=$false;allowHostFileAccess=$false;allowHostRegistryAccess=$false;requireDescendantCoverage=$false};
        candidates=@(@{id='ordinary';type='unpackagedBaseline';config=@{type='baseline'}});
        scenarios=@(@{id='workflow';description='Assembly-only GUI control; not executed in this build';steps=@(@{type='install'},@{type='launch';entrypoint='main'},@{type='expectExitCode';value=0})});
        assertions=@{requireEffectiveBackendMatch=$true;requireTargetTokenEvidence=$true;requireExpectedChildCoverage=$false;requireOfflineCanaryDenied=$false;failOnEvidenceTruncation=$true}}
    $settings=@{schemaVersion='aiw.dev/assessment-settings/v0alpha1';scenarioId='workflow';candidateId='ordinary';workingDirectory='.';
        inputs=@();assertions=@(@{id='stdout';target=@{type='stdout';launchStep=1};expectedSizeBytes=0}); totalTimeoutSeconds=60;processTimeoutSeconds=20;stdoutMaxBytes=4096;stderrMaxBytes=4096;fileMaxBytes=8192}
    $project | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $root 'project.json')
    $settings | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $root 'settings.json')
    '{}' | Set-Content -LiteralPath (Join-Path $root 'inputs.json')
    $export=& $Aiw application export-assessment-package --project "$root/project.json" --settings "$root/settings.json" --inputs "$root/inputs.json" --source $src --output-parent $root --package-id control
    if ($LASTEXITCODE) { throw 'Control replay export failed.' }
    $package=($export -join "`n" | ConvertFrom-Json).package
    $pin=(Get-FileHash -LiteralPath (Join-Path $package 'package.json')).Hash.ToLowerInvariant()
    $argsForCandidate=@{Aiw=$Aiw;Package=$package;PackageSha256=$pin; Executable='control.exe';Name='AIW.RestrictedInternetClientOperatorControl';PackageMode='AppContainerInternetClient';Publisher='CN=Nathan McNulty, O=Nathan McNulty, L=Soldotna, S=Alaska, C=US';Version='1.0.0.0'}
    $entry=Join-Path $product 'scripts/New-AiwPortableMsix.ps1'
    $argsForCandidate.Output=Join-Path $Output 'approved.msix'
    $review=& $entry @argsForCandidate
    $built=& $entry @argsForCandidate -ApprovePlanSha256 $review.planSha256
    $review | ConvertTo-Json -Depth 12 | Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $Output 'review.json')
    $built | ConvertTo-Json -Depth 12 | Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $Output 'build.json')
    if ($review.plan.schema -cne 'aiw.dev/portable-msix-candidate/v2' -or $review.plan.fullTrust -isnot [bool] -or $review.plan.fullTrust -or $review.plan.internetClient -isnot [bool] -or !$review.plan.internetClient -or $built.internetClient -isnot [bool] -or !$built.internetClient -or $built.payloadFiles -ne 1 -or $built.signed -or (Get-FileHash -LiteralPath $built.path).Hash -ine $built.sha256) { throw 'Unsigned control handoff differs.' }
    if ($env:GITHUB_OUTPUT) {
        if ($env:GITHUB_SHA -cnotmatch '^[a-f0-9]{40}$') { throw 'Expected the exact workflow source revision.' }
        $record=[ordered]@{sourceRevision=$env:GITHUB_SHA; productSourceRevision=$productRevision; controlSourceSha256=$sourceHash; controlExeSha256=$controlHash; controlExeSizeBytes=(Get-Item -LiteralPath $p).Length; unsignedSha256=$built.sha256
            reviewSha256=(Get-FileHash -LiteralPath (Join-Path $Output 'review.json')).Hash.ToLowerInvariant()
            buildSha256=(Get-FileHash -LiteralPath (Join-Path $Output 'build.json')).Hash.ToLowerInvariant()}
        $transfer=Join-Path $Output 'transfer.json'
        $record | ConvertTo-Json | Set-Content -Encoding utf8NoBOM -LiteralPath $transfer
        "transfer_sha256=$((Get-FileHash -LiteralPath $transfer).Hash.ToLowerInvariant())" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
        "package_sha256=$($built.sha256)" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
    }
} finally {
    if ([IO.Directory]::Exists($root)) {
        $expected=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
        if (-not [IO.Path]::GetFullPath($root).StartsWith($expected,[StringComparison]::OrdinalIgnoreCase) -or
            [IO.Path]::GetFileName($root) -cnotmatch '^aiw-one-shot-internet-operator-msix-[a-f0-9]{32}$') { throw 'Unexpected scratch directory.' }
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
