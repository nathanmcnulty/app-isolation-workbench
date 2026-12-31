#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Aiw,[Parameter(Mandatory)][string]$ControlExe,[switch]$WorkbenchHandoff,[string]$WorkbenchNativeControl,[switch]$SignedCopyControl)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'powershell-runtime.ps1')
$null = Assert-AiwPowerShellRuntime
$root=Join-Path ([IO.Path]::GetTempPath()) ('aiw-portable-msix-test-'+[guid]::NewGuid().ToString('N'))
$src=Join-Path $root 'source'
$null=[IO.Directory]::CreateDirectory($src)
function Expect-Refusal([scriptblock]$Action,[string]$Reason) {
    try { & $Action | Out-Null } catch { if ($_.Exception.Message -notmatch $Reason) { throw }; return }
    throw "Expected refusal: $Reason"
}
try {
    . (Join-Path $PSScriptRoot 'local-directory.ps1')
    . (Join-Path $PSScriptRoot 'portable-msix-manifest.ps1')
    . (Join-Path $PSScriptRoot 'machine-sdk.ps1')
    . (Join-Path $PSScriptRoot 'portable-msix-verification.ps1')
    . (Join-Path $PSScriptRoot 'portable-msix-candidate.ps1')
    . (Join-Path $PSScriptRoot 'test-portable-msix-opc.ps1')
    Test-AiwPortableMsixArchitectures $root $ControlExe
    $wrongSdk=Join-Path $root 'sdk-fixture'
    Expect-Refusal { Get-AiwPortableMsixTool $wrongSdk } 'Pinned MakeAppx is missing'
    $wrongOld=Join-Path $wrongSdk 'bin\10.0.26100.0\x64\makeappx.exe'
    $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($wrongOld))
    [IO.File]::WriteAllText($wrongOld,'not a Microsoft SDK tool')
    Expect-Refusal { Get-AiwPortableMsixTool $wrongSdk } 'not the reviewed x64 10.0.26100.7705 binary'
    $wrongTool=Join-Path $wrongSdk 'bin\10.0.28000.0\x64\makeappx.exe'
    $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($wrongTool))
    [IO.File]::WriteAllText($wrongTool,'not a Microsoft SDK tool')
    # A present invalid latest tool must refuse, even if an older path exists.
    Expect-Refusal { Get-AiwPortableMsixTool $wrongSdk } 'not the reviewed x64 10.0.28000.3231 binary'
    [IO.File]::Delete($wrongTool)
    $null=[IO.Directory]::CreateDirectory($wrongTool)
    Expect-Refusal { Get-AiwPortableMsixTool $wrongSdk } 'cannot be a redirect or directory'
    $expectedSdk=Get-AiwPortableMsixTool
    [IO.Directory]::Delete($wrongTool)
    if ($expectedSdk.version -eq '10.0.26100.7705') {
        Copy-Item -LiteralPath $expectedSdk.path -Destination $wrongOld -Force
        [IO.File]::WriteAllText($wrongTool,'not a Microsoft SDK tool')
        Expect-Refusal { Get-AiwPortableMsixTool $wrongSdk } 'not the reviewed x64 10.0.28000.3231 binary'
        [IO.File]::Delete($wrongTool)
    } else {
        Copy-Item -LiteralPath $expectedSdk.path -Destination $wrongTool
    }
    $fixtureTool=Get-AiwPortableMsixTool $wrongSdk
    if ($fixtureTool.version -cne $expectedSdk.version -or $fixtureTool.sha256 -cne $expectedSdk.sha256) {
        throw 'SDK precedence fixture selected a different tool.'
    }
    $null=Copy-Item -LiteralPath $ControlExe -Destination (Join-Path $src 'control.exe')
    [IO.File]::WriteAllText((Join-Path $src 'data.txt'),'project-owned control')
    $ms=[IO.MemoryStream]::new()
    $bw=[IO.BinaryWriter]::new($ms)
    foreach ($n in 'control.exe','data.txt') {
        $p=Join-Path $src $n
        $bw.Write([uint64]$n.Length); $bw.Write([Text.Encoding]::UTF8.GetBytes($n)); $bw.Write([byte]1)
        $bw.Write([uint64](Get-Item -LiteralPath $p).Length); $bw.Write([Convert]::FromHexString((Get-FileHash -LiteralPath $p).Hash))
    }
    $identity=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($ms.ToArray())).ToLowerInvariant()
    $bw.Dispose(); $ms.Dispose()
    $project=@{schemaVersion='aiw.dev/v0alpha2'; kind='AppIsolationProject'; metadata=@{name='portable-control';displayName='Portable control';owner='administrator'};
        application=@{type='portableDirectory';path='source';contentManifestSha256=$identity;architecture='x64';entryPoints=@(@{id='main';path='control.exe'})};
        isolationIntent=@{runtimeBoundary='windowsSandbox';network='blocked';allowClipboard=$false;allowHostFileAccess=$false;allowHostRegistryAccess=$false;requireDescendantCoverage=$false};
        candidates=@(@{id='ordinary';type='unpackagedBaseline';config=@{type='baseline'}});
        scenarios=@(@{id='workflow';description='Assembly control';steps=@(@{type='install'},@{type='launch';entrypoint='main'},@{type='expectExitCode';value=0})});
        assertions=@{requireEffectiveBackendMatch=$true;requireTargetTokenEvidence=$true;requireExpectedChildCoverage=$false;requireOfflineCanaryDenied=$false;failOnEvidenceTruncation=$true}}
    $settings=@{schemaVersion='aiw.dev/assessment-settings/v0alpha1';scenarioId='workflow';candidateId='ordinary';workingDirectory='.';
        inputs=@();assertions=@(@{id='stdout';target=@{type='stdout';launchStep=1};expectedSizeBytes=0}); totalTimeoutSeconds=60;processTimeoutSeconds=20;stdoutMaxBytes=4096;stderrMaxBytes=4096;fileMaxBytes=8192}
    $project | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $root 'project.json')
    $settings | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $root 'settings.json')
    '{}' | Set-Content -LiteralPath (Join-Path $root 'inputs.json')
    $export=& $Aiw application export-assessment-package --project "$root/project.json" --settings "$root/settings.json" --inputs "$root/inputs.json" --source $src --output-parent $root --package-id control-replay
    if ($LASTEXITCODE) { throw 'Control replay export failed.' }
    $package=($export -join "`n" | ConvertFrom-Json).package
    $pin=(Get-FileHash -LiteralPath (Join-Path $package 'package.json')).Hash.ToLowerInvariant()
    $argsForCandidate=@{Aiw=$Aiw;Package=$package;PackageSha256=$pin; Executable='control.exe';Name='AIW.PortableControl';Publisher='CN=AIW Control';Version='1.0.0.0'}
    $entry=Join-Path $PSScriptRoot 'New-AiwPortableMsix.ps1'
    # The custom short name deliberately contains no "~". DirectoryInfo.Name
    # does not expand it, whereas the real Win32 final-handle query must.
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class AiwOwnedMsixAliasTest {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] public static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr sa,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] public static extern bool SetFileShortNameW(SafeFileHandle handle,string name);
}
'@
    function Set-OwnReplayAlias([string]$Name) {
        if ([IO.Path]::GetDirectoryName($package) -cne $root) { throw 'Unexpected alias fixture' }
        $handle=[AiwOwnedMsixAliasTest]::CreateFileW($package,0x10100,7,[IntPtr]::Zero,3,0x02200000,[IntPtr]::Zero)
        try {
            if ($handle.IsInvalid) { throw 'Could not open owned alias fixture' }
            $ok=[AiwOwnedMsixAliasTest]::SetFileShortNameW($handle,$Name)
            if (-not $ok) { return [Runtime.InteropServices.Marshal]::GetLastWin32Error() }
            return 0
        } finally { $handle.Dispose() }
    }
    $aliasStatus=Set-OwnReplayAlias 'AIWALIAS'
    if ($aliasStatus -eq 0) {
        $alias=Join-Path $root 'AIWALIAS'
        try {
            if (-not [IO.Directory]::Exists($alias) -or
                (Get-AiwExistingLocalDirectoryPath $alias) -ine (Get-AiwExistingLocalDirectoryPath $package)) {
                throw 'Custom short replay alias did not resolve to the verified long directory.'
            }
            $argsForCandidate.Output=Join-Path $alias 'inside.msix'
            Expect-Refusal { & $entry @argsForCandidate } 'outside the replay package'
            Write-Host 'Custom NTFS no-tilde replay alias resolved and output refused.'
        } finally {
            if ((Set-OwnReplayAlias '') -ne 0) { throw 'Could not clear the owned short-name fixture.' }
        }
    } elseif ($aliasStatus -in @(5,50,87,1314)) {
        Write-Host "Custom NTFS short-name fixture unsupported in this host context (Win32 $aliasStatus)."
    } else { throw "Unexpected short-name fixture failure (Win32 $aliasStatus)." }
    # A substituted drive reports DriveType.Fixed but may name the replay
    # through another drive letter. Use only an unused letter and our owned
    # replay, verify exact mapping before removing it, and probe no network.
    $used=@([IO.DriveInfo]::GetDrives() | ForEach-Object {$_.Name.Substring(0,1)})
    $letter=@('Q','R','S','T','U','V','W','X','Y','Z' | Where-Object {$_ -notin $used}) | Select-Object -First 1
    if ($letter -and $letter -notin @([IO.DriveInfo]::GetDrives() | ForEach-Object {$_.Name.Substring(0,1)})) {
        $drive=$letter+':'
        $subst=Join-Path $env:SystemRoot 'System32\subst.exe'
        & $subst $drive $package
        if ($LASTEXITCODE -eq 0) {
            try {
                $argsForCandidate.Output=$drive+'\absent\inside.msix'
                Expect-Refusal { & $entry @argsForCandidate } 'Local drive root is redirected'
                Write-Host 'Owned substituted replay root refused before missing descendant.'
            } finally {
                $mapping=(& $subst) | Where-Object {$_.StartsWith($drive+'\:')}
                if (-not $mapping -or -not $mapping.Trim().EndsWith($package,[StringComparison]::OrdinalIgnoreCase)) {
                    throw 'Owned drive mapping changed; not removing it.'
                }
                & $subst $drive '/D'
                if ($LASTEXITCODE) { throw 'Could not remove the owned substituted-drive control.' }
            }
        } else { Write-Host 'Could not create a local substituted-drive control on this host.' }
    } else { Write-Host 'No unused local drive letter for the substituted-drive control.' }
    # The controlled junction points only at an owned local directory. Refuse
    # it even when the descendant is absent, before looking below the redirect.
    $outputRedirect=Join-Path $root 'output-redirect'
    $null=New-Item -ItemType Junction -Path $outputRedirect -Target $src
    try {
        $argsForCandidate.Output=Join-Path $outputRedirect 'absent\new.msix'
        Expect-Refusal { & $entry @argsForCandidate } 'redirect or non-directory'
    } finally { Remove-Item -LiteralPath $outputRedirect -Force }
    foreach ($badOutput in @('\\server\share\no-probe.msix','\\?\UNC\server\share\no-probe.msix',(Join-Path $root 'absent\..\new.msix'),(Join-Path $root 'missing\new.msix'),(Join-Path $package 'inside.msix'))) {
        $argsForCandidate.Output=$badOutput
        Expect-Refusal { & $entry @argsForCandidate } 'ordinary absolute local DOS|ambiguous local path|existing local directory|outside the replay package'
    }
    $receipts=foreach ($n in 1,2) {
        $argsForCandidate.Output=Join-Path $root "candidate$n.msix"
        $review=& $entry @argsForCandidate
        if ($review.makeAppxVersion -cne $expectedSdk.version -or $review.plan.makeAppxSha256 -cne $expectedSdk.sha256 -or ($review.plan.Count -ne 16) -or $review.plan.Contains('makeAppxVersion')) { throw 'Review did not bind selected SDK identity.' }
        if (Test-Path -LiteralPath $argsForCandidate.Output) { throw 'Review wrote a candidate.' }
        Expect-Refusal { & $entry @argsForCandidate -ApprovePlanSha256 ('0'*64) } 'approval'
        $result=& $entry @argsForCandidate -ApprovePlanSha256 $review.planSha256
        if ((Get-FileHash -LiteralPath $result.path).Hash -ine $result.sha256 -or $result.payloadFiles -ne 2) { throw 'Bad output receipt.' }
        Expect-Refusal { & $entry @argsForCandidate -ApprovePlanSha256 $review.planSha256 } 'outside the replay package'
        if ((Get-FileHash -LiteralPath $result.path).Hash -ine $result.sha256) { throw 'Existing candidate changed.' }
        $result
    }
    if ($receipts[0].contentSha256 -cne $receipts[1].contentSha256) { throw 'Two fresh builds have different logical contents.' }
    if ($review.plan.fullTrust -ne $true -or $review.plan.manifestSha256 -cne '4fdc2802c923e71c5e2c2502ce35106154b18f1d72cfc48e27acd5b3912994a1') {
        throw 'Default must preserve the original V1 full-trust manifest bytes.'
    }
    $modeArgs=@{} + $argsForCandidate
    $modeArgs.Output=Join-Path $root 'restricted.msix'
    $desktop=& $entry @modeArgs
    $explicit=& $entry @modeArgs -PackageMode FullTrust
    if ($desktop.planSha256 -cne $explicit.planSha256) { throw 'Explicit and default desktop plans differ.' }
    $restricted=& $entry @modeArgs -PackageMode AppContainer
    if ($restricted.plan.fullTrust -ne $false -or $restricted.plan.Count -ne 16 -or $restricted.planSha256 -ceq $desktop.planSha256) { throw 'Wrong restricted plan.' }
    Expect-Refusal { & $entry @modeArgs -PackageMode AppContainer -ApprovePlanSha256 $desktop.planSha256 } 'approval'
    if (Test-Path -LiteralPath $modeArgs.Output) { throw 'Wrong-mode approval created output.' }
    $isolated=& $entry @modeArgs -PackageMode AppContainer -ApprovePlanSha256 $restricted.planSha256
    if ($isolated.contentSha256 -ceq $receipts[0].contentSha256 -or $isolated.payloadFiles -ne 2 -or $isolated.signed) { throw 'Wrong restricted package result.' }
    . (Join-Path $PSScriptRoot 'test-portable-msix-opc.ps1')
    Test-AiwPortableMsixMode $isolated.path $restricted.plan
    Test-AiwPortableMsixInternetClientMode $isolated.path $restricted.plan
    if ($SignedCopyControl -and -not $WorkbenchNativeControl) {
        . (Join-Path $PSScriptRoot 'test-signed-portable-msix.ps1')
        Test-AiwSignedPortableControl $root $review $receipts[1] $receipts[0].path
    }
    if ($WorkbenchNativeControl) {
        $nativeTarget=Join-Path $root 'native-workbench.msix'
        # Cargo may hard-link its example executable. The desktop contract uses
        # an ordinary file; reproduce that layout in this owned scratch root.
        $nativeExe=Join-Path $root 'native-control.exe'
        Copy-Item -LiteralPath $WorkbenchNativeControl -Destination $nativeExe
        $redirectTarget=Join-Path $root 'redirect-target'
        $redirect=Join-Path $root 'receipt-redirect'
        $null=New-Item -ItemType Directory -Path $redirectTarget
        $null=New-Item -ItemType Junction -Path $redirect -Target $redirectTarget
        try {
            $observed=& $nativeExe $package $pin $nativeTarget $redirect
            $nativeExit=$LASTEXITCODE
        } finally { Remove-Item -LiteralPath $redirect -Force }
        if ($nativeExit) { throw 'Native Workbench control failed.' }
        $native=$observed | ConvertFrom-Json
        if ($native.contentSha256 -cne $receipts[0].contentSha256 -or
            (Get-FileHash -LiteralPath $nativeTarget).Hash -ine $native.sha256) {
            throw "Native Workbench assembly differs from the independent CLI controls. Native content $($native.contentSha256); CLI content $($receipts[0].contentSha256)."
        }
        $nativeRestricted=Get-Content -LiteralPath (Join-Path $root 'native-restricted.json') -Raw | ConvertFrom-Json
        if ($nativeRestricted.review.plan.fullTrust -ne $false -or $nativeRestricted.buildReceipt.contentSha256 -cne $isolated.contentSha256 -or
            (Get-FileHash -LiteralPath $nativeRestricted.buildReceipt.path).Hash -ine $nativeRestricted.buildReceipt.sha256) { throw 'Native restricted candidate differs from CLI.' }
        Write-Host "Native Workbench assembly: $($native.sha256), content $($native.contentSha256)"
        if ($SignedCopyControl) {
            . (Join-Path $PSScriptRoot 'test-signed-portable-msix.ps1')
            $nativePair=Get-Content -LiteralPath (Join-Path $root 'native-receipts.json') -Raw | ConvertFrom-Json
            Test-AiwSignedPortableControl $root $nativePair.review $nativePair.buildReceipt $receipts[0].path
            & $nativeExe --verify-untrusted-signed (Join-Path $root 'native-receipts.json') (Join-Path $root 'signed-copy.msix')
            if ($LASTEXITCODE) { throw 'Native signed-copy trust control failed.' }
        }
    }
    if ($WorkbenchHandoff) {
        $target=Join-Path $root 'desktop-handoff.msix'
        $request=@{
            review=@{path=$package; manifestSha256=$pin; steps=@(@{type='launch';relativePath='control.exe';argumentCount=0})}
            inputs=@{cli=$Aiw;checkout=(Split-Path -Parent $PSScriptRoot);output=$target;executable='control.exe';name='AIW.PortableControl';publisher='CN=AIW Control';version='1.0.0.0'}
        }
        $generated = $request | ConvertTo-Json -Depth 8 | node (Join-Path $PSScriptRoot '../gui/tests/fixtures/render-msix-handoff.cjs')
        if ($LASTEXITCODE -ne 0) { throw 'Workbench handoff generation failed.' }
        $saved=Join-Path $root 'from-workbench.ps1'
        [IO.File]::WriteAllLines($saved,[string[]]$generated)
        $cancelled = & { function Read-Host { '' }; & $saved }
        if ($cancelled -or (Test-Path -LiteralPath $target)) { throw 'Cancelled review produced output.' }
        $assembled = & { function Read-Host { 'BUILD' }; & $saved }
        if ($assembled.contentSha256 -cne $receipts[0].contentSha256 -or
            $assembled.path -cne $target -or (Get-FileHash -LiteralPath $target).Hash -ine $assembled.sha256) {
            throw 'Workbench output differs from independently verified command-line package.'
        }
        Write-Host "Workbench handoff: cancel kept output absent; BUILD produced $($assembled.sha256), content $($assembled.contentSha256)"
    }
    $opcPin=Test-AiwPortableMsixOpc $root $receipts[1].path $review.plan
    $argsForCandidate.Output=Join-Path $root 'refused.msix'
    $argsForCandidate.Executable='missing.exe'
    Expect-Refusal { & $entry @argsForCandidate } 'exact executable'
    $argsForCandidate.Executable='control.exe'
    $review=& $entry @argsForCandidate
    [IO.File]::AppendAllText((Join-Path $package 'payload/data.txt'),'drift')
    Expect-Refusal { & $entry @argsForCandidate -ApprovePlanSha256 $review.planSha256 } 'verification failed'
    if (Test-Path -LiteralPath $argsForCandidate.Output) { throw 'Refusal published an output.' }
    [pscustomobject]@{archiveHashes=@($receipts.sha256); contentSha256=$receipts[0].contentSha256; opcControlContentSha256=$opcPin; restrictedContentSha256=$isolated.contentSha256; assemblyCount=3; sdkVersion=$expectedSdk.version; sdkSha256=$expectedSdk.sha256; installed=$false}
} finally {
    if ([IO.Path]::GetDirectoryName($root).TrimEnd('\') -ceq [IO.Path]::GetTempPath().TrimEnd('\') -and
        [IO.Path]::GetFileName($root) -cmatch '^aiw-portable-msix-test-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $root -Force -Recurse
    }
}
