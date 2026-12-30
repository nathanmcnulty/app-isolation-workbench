#Requires -Version 7.6
#Requires -PSEdition Core
# Temporary, non-credentialed assembly of a fixed project-owned GUI control for measured package-local file use.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Aiw,[Parameter(Mandatory)][string]$Output)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'powershell-runtime.ps1')
$null=Assert-AiwPowerShellRuntime
if ($env:ACTIONS_ID_TOKEN_REQUEST_URL -or $env:ACTIONS_ID_TOKEN_REQUEST_TOKEN) { throw 'Unsigned assembly must not have OIDC authority.' }
$root=Join-Path ([IO.Path]::GetTempPath()) ('aiw-one-shot-measured-operator-msix-'+[guid]::NewGuid().ToString('N'))
$src=Join-Path $root 'source'
$null=[IO.Directory]::CreateDirectory($src)
try {
    # Fixed reviewed test-only source; only user-initiated package-local source.txt/result.txt file access, no timer/network.
    $program=Join-Path $PSScriptRoot '../fixtures/msix-lifecycle/packaged-file-operator-control.rs'
    $sourceHash=(Get-FileHash -LiteralPath $program).Hash.ToLowerInvariant()
    if ($sourceHash -cne '46a6537d02875713056b30d7e4bd070b62103a9ba646430bb03680f192c48a54') { throw 'Fixed GUI control source differs.' }
    & rustc +stable --edition 2024 --target x86_64-pc-windows-msvc -C panic=abort -C opt-level=z -C lto=fat -C codegen-units=1 -C debuginfo=0 -C strip=symbols -C link-arg=/NODEFAULTLIB -C link-arg=/ENTRY:fixture_entry -C link-arg=/SUBSYSTEM:WINDOWS -C link-arg=/Brepro -C link-arg=/DEBUG:NONE -o (Join-Path $root 'control.exe') $program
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
    $project=@{schemaVersion='aiw.dev/v0alpha2'; kind='AppIsolationProject'; metadata=@{name='restricted-file-operator-control';displayName='Restricted file operator control';owner='administrator'};
        application=@{type='portableDirectory';path='source';contentManifestSha256=$identity;architecture='x64';entryPoints=@(@{id='main';path='control.exe'})};
        isolationIntent=@{runtimeBoundary='windowsSandbox';network='blocked';allowClipboard=$false;allowHostFileAccess=$false;allowHostRegistryAccess=$false;requireDescendantCoverage=$false};
        candidates=@(@{id='ordinary';type='unpackagedBaseline';config=@{type='baseline'}});
        scenarios=@(@{id='workflow';description='Assembly-only measured-file GUI control; not executed in this build';steps=@(@{type='install'},@{type='launch';entrypoint='main'},@{type='expectExitCode';value=0})});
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
    $argsForCandidate=@{Aiw=$Aiw;Package=$package;PackageSha256=$pin; Executable='control.exe';Name='AIW.RestrictedFileOperatorControl';PackageMode='AppContainer';Publisher='CN=Nathan McNulty, O=Nathan McNulty, L=Soldotna, S=Alaska, C=US';Version='1.0.0.0'}
    $entry=Join-Path $PSScriptRoot 'New-AiwPortableMsix.ps1'
    $argsForCandidate.Output=Join-Path $Output 'approved.msix'
    $review=& $entry @argsForCandidate
    $built=& $entry @argsForCandidate -ApprovePlanSha256 $review.planSha256
    $review | ConvertTo-Json -Depth 12 | Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $Output 'review.json')
    $built | ConvertTo-Json -Depth 12 | Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $Output 'build.json')
    if ($review.plan.fullTrust -isnot [bool] -or $review.plan.fullTrust -or $built.payloadFiles -ne 1 -or $built.signed -or (Get-FileHash -LiteralPath $built.path).Hash -ine $built.sha256) { throw 'Unsigned control handoff differs.' }
    if ($env:GITHUB_OUTPUT) {
        if ($env:GITHUB_SHA -cnotmatch '^[a-f0-9]{40}$') { throw 'Expected the exact workflow source revision.' }
        $record=[ordered]@{sourceRevision=$env:GITHUB_SHA; controlSourceSha256=$sourceHash; controlExeSha256=$controlHash; unsignedSha256=$built.sha256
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
            [IO.Path]::GetFileName($root) -cnotmatch '^aiw-one-shot-measured-operator-msix-[a-f0-9]{32}$') { throw 'Unexpected scratch directory.' }
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
