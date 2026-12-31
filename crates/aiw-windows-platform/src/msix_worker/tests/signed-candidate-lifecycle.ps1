#Requires -Version 7.6
#Requires -PSEdition Core
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# Test entrypoint uses exact repository fragments on disk instead of an
# oversized Windows -Command argument; production embeds the same bodies.
$worker=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot '..\..\..\..\..\scripts\portable-msix-manifest.ps1')
. (Join-Path $worker 'signed-candidate-archive.ps1')
. (Join-Path $worker 'signed-candidate-functions.ps1')
function Assert-Fails([scriptblock]$Action) {
 $failed=$false
 try{& $Action}catch{$failed=$true}
 if(!$failed){throw 'Expected refusal'}
}
function HashBytes([byte[]]$Bytes){[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()}
function WritePart($Archive,[string]$Name,[byte[]]$Bytes){
 $part=$Archive.CreateEntry($Name);$stream=$part.Open()
 try{$stream.Write($Bytes,0,$Bytes.Length)}finally{$stream.Dispose()}
}
$manifest=[Text.Encoding]::UTF8.GetBytes("<Package xmlns='http://schemas.microsoft.com/appx/manifest/foundation/windows10' xmlns:rescap='http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities'><Identity Name='AIW.Test' Publisher='CN=Test' Version='1.0.0.0' ProcessorArchitecture='x64'/><Applications><Application Id='App' Executable='App\bin\tool.exe' EntryPoint='Windows.FullTrustApplication'/></Applications><Capabilities><rescap:Capability Name='runFullTrust'/></Capabilities></Package>")
# Bounded inert PE32+ metadata only; never executed by this archive test.
$image=[byte[]]::new(200)
$image[0]=0x4d;$image[1]=0x5a;$image[60]=64;$image[64]=0x50;$image[65]=0x45
$image[68]=0x64;$image[69]=0x86;$image[84]=112;$image[86]=2;$image[88]=0x0b;$image[89]=2
$logo=[byte[]](4,5)
$request=[ordered]@{packageName='AIW.Test';publisher='CN=Test';version='1.0.0.0';architecture='x64';fullTrust=$true;executable='bin/tool.exe';manifestSha256=(HashBytes $manifest);logoSha256=(HashBytes $logo);payload=@(@{destination='App/bin/tool.exe';size=$image.Length;sha256=(HashBytes $image)});contentSha256=$null}
$entries=[ordered]@{'App/bin/tool.exe'=(HashBytes $image);'AppxManifest.xml'=$request.manifestSha256;'Logo.png'=$request.logoSha256}
$names=[string[]]$entries.Keys;[Array]::Sort($names,[StringComparer]::Ordinal)
$records=foreach($name in $names){$name+':'+$entries[$name]}
$request.contentSha256=HashBytes ([Text.Encoding]::UTF8.GetBytes(($records -join "`n")))
$archivePath=Join-Path ([IO.Path]::GetTempPath()) ("aiw-signed-lifecycle-test-"+[guid]::NewGuid().ToString('N')+'.zip')
try {
 $stream=[IO.File]::Open($archivePath,'CreateNew','Write','None')
 try{$zip=[IO.Compression.ZipArchive]::new($stream,'Create',$true)
  try{WritePart $zip 'AppxManifest.xml' $manifest;WritePart $zip 'Logo.png' $logo;WritePart $zip 'App/bin/tool.exe' $image
   foreach($name in '[Content_Types].xml','AppxBlockMap.xml','AppxSignature.p7x'){WritePart $zip $name ([byte[]](8))}
  }finally{$zip.Dispose()}
 }finally{$stream.Dispose()}
 Assert-AiwReviewedSignedArchive $archivePath $request
 $request.packageName='AIW.Wrong'
 Assert-Fails {Assert-AiwReviewedSignedArchive $archivePath $request}
 $request.packageName='AIW.Test';$request.executable='other.exe'
 Assert-Fails {Assert-AiwReviewedSignedArchive $archivePath $request}
 $request.executable='bin/tool.exe';$request.contentSha256='0'*64
 Assert-Fails {Assert-AiwReviewedSignedArchive $archivePath $request}
 # Recompute all matching payload/logical hashes; only actual PE architecture
 # contradicts the exact x64 manifest and reviewed archive policy.
 $wrong=[byte[]]$image.Clone()
 $wrong[68]=0x4c;$wrong[69]=1;$wrong[84]=96;$wrong[89]=1
 $stream=[IO.File]::Open($archivePath,'Open','ReadWrite','None')
 try{$zip=[IO.Compression.ZipArchive]::new($stream,'Update',$true)
  try{$zip.GetEntry('App/bin/tool.exe').Delete();WritePart $zip 'App/bin/tool.exe' $wrong}
  finally{$zip.Dispose()}
 }finally{$stream.Dispose()}
 $request.payload[0].sha256=HashBytes $wrong
 $entries['App/bin/tool.exe']=$request.payload[0].sha256
 $records=foreach($name in $names){$name+':'+$entries[$name]}
 $request.contentSha256=HashBytes ([Text.Encoding]::UTF8.GetBytes(($records -join "`n")))
 $refused=$false
 try{Assert-AiwReviewedSignedArchive $archivePath $request}catch{if($_.Exception.Message -notmatch 'reviewed x64 PE'){throw};$refused=$true}
 if(!$refused){throw 'x86 payload with matching x64 manifest/request metadata passed'}

}finally{if([IO.File]::Exists($archivePath)){[IO.File]::Delete($archivePath)}}
$result=[ordered]@{status='passed';activation=[ordered]@{status='runtimeObserved';deadlineExceeded=$false;ownedProcessStopped=$true;exitCode=0;forcedTermination=$false;terminationOutcome=$null;error=$null}}
if(!(Test-AiwBasicActivationPassed $result $true)){throw 'Valid natural exit should pass'}
$result.activation.deadlineExceeded=$true
if(Test-AiwBasicActivationPassed $result $true){throw 'Late zero exit cannot pass'}
$result.activation.deadlineExceeded=$false;$result.activation.status='runtimeUnobserved'
if(Test-AiwBasicActivationPassed $result $true){throw 'Unobserved runtime cannot pass'}
$result.activation.status='runtimeObserved'
function New-OperatorResult {
 [ordered]@{status='failed';operatorUse=@{timeoutSeconds=30;task='Use and close normally'};
 activation=[ordered]@{status='runtimeObserved';processId=321;deadlineExceeded=$false;ownedProcessStopped=$null;exitCode=$null;forcedTermination=$false;terminationOutcome=$null;error=$null;processExitObserved=$false;closeRequested=$false;operatorWindowObserved=$false;windowOwnerProcessId=$null;windowWaitElapsedMilliseconds=$null;operatorSessionElapsedMilliseconds=$null}}
}
function New-FakeOperatorActivation([bool]$AlreadyExited,[bool]$Timeout) {
 $control=[pscustomobject]@{Pid=321;exited=$AlreadyExited;timeout=$Timeout;stops=0}
 $control|Add-Member ScriptMethod Wait {param($ms) if(!$this.timeout -and $ms -ge 30000){$this.exited=$true};$this.exited}
 $control|Add-Member ScriptMethod HasVisibleOwnedWindow {!$this.exited}
 $control|Add-Member ScriptMethod CloseOwnedWindow {throw 'Operator mode must never request WM_CLOSE'}
 $control|Add-Member ScriptMethod ExitCode {if($this.stops){1}else{0}}
 $control|Add-Member ScriptMethod TerminateOwned {$this.stops++;$this.exited=$true;'terminationRequestedAndStopped'}
 return $control
}
$operatorResult=New-OperatorResult
$control=New-FakeOperatorActivation $false $false
Wait-AiwOperatorActivation $control $operatorResult
if(!(Test-AiwOperatorActivationPassed $operatorResult $true) -or $control.stops -ne 0){throw 'Observed window and natural close did not pass'}
$operatorResult.activation.windowOwnerProcessId=322
if(Test-AiwOperatorActivationPassed $operatorResult $true){throw 'Other PID window passed'}
$operatorResult.activation.windowOwnerProcessId=321;$operatorResult.activation.closeRequested=$true
if(Test-AiwOperatorActivationPassed $operatorResult $true){throw 'Worker close passed operator mode'}
$operatorResult.activation.closeRequested=$false;$operatorResult.activation.operatorSessionElapsedMilliseconds=30001
if(Test-AiwOperatorActivationPassed $operatorResult $true){throw 'Late operator exit passed'}
$operatorResult=New-OperatorResult
$control=New-FakeOperatorActivation $true $false
Wait-AiwOperatorActivation $control $operatorResult
if((Test-AiwOperatorActivationPassed $operatorResult $true) -or $operatorResult.activation.status -cne 'operatorWindowUnobserved' -or !$operatorResult.activation.processExitObserved -or $control.stops -ne 0){throw 'No-window early exit passed or lost evidence'}
$operatorResult=New-OperatorResult
$control=New-FakeOperatorActivation $false $true
Wait-AiwOperatorActivation $control $operatorResult
if((Test-AiwOperatorActivationPassed $operatorResult $true) -or $operatorResult.activation.status -cne 'operatorTimedOut' -or !$operatorResult.activation.deadlineExceeded -or $control.stops -ne 1){throw 'Bounded operator timeout not retained as failure'}
'Operator visibility, natural close, owner PID, early exit and timeout controls passed'
$fake=[pscustomobject]@{disposed=$false;stops=0}
$fake|Add-Member ScriptMethod Wait {param($ms) throw 'synthetic wait failure'}
$fake|Add-Member ScriptMethod TerminateOwned {$this.stops++;'alreadyExited'}
$fake|Add-Member ScriptMethod Dispose {$this.disposed=$true;throw 'synthetic dispose failure'}
Complete-AiwBoundActivation $fake $result $true
if(!$fake.disposed -or $result.status -ne 'failed' -or $fake.stops -ne 0){throw 'Wait/Dispose failure escaped guarded cleanup or stopped unverified handle'}
$alreadyExited=[pscustomobject]@{}
$alreadyExited|Add-Member ScriptMethod TerminateOwned {'alreadyExited'}
$alreadyExited|Add-Member ScriptMethod Wait {param($ms) $true}
Stop-AiwBoundActivation $alreadyExited $result
if($result.activation.forcedTermination -or !$result.activation.ownedProcessStopped -or $result.activation.terminationOutcome -ne 'alreadyExited'){throw 'Already-exited process misreported as forced termination'}
'Archive mismatch, late exit, incomplete runtime and wait/dispose negative controls passed'


# An inaccessible/invalid optional install-location check must not undo
# independently verified registration absence.
$cleanupResult=[ordered]@{status='passed';cleanup=[ordered]@{status='attempted';registrationAbsent=$null;installLocationPresent=$null;installLocationProbeError=$null}}
function Test-Path {throw 'synthetic install location query error'}
Complete-AiwRegistrationReadback $cleanupResult 0 'C:\Synthetic'
if(!$cleanupResult.cleanup.registrationAbsent -or $cleanupResult.cleanup.status -ne 'registrationRemoved' -or $cleanupResult.status -ne 'passed' -or $null -ne $cleanupResult.cleanup.installLocationPresent -or !$cleanupResult.cleanup.installLocationProbeError){throw 'Optional path probe overrode verified registration removal'}
Assert-Fails {Complete-AiwRegistrationReadback $cleanupResult 1 'C:\Synthetic'}
Remove-Item Function:\Test-Path


# Manifest modes are explicitly reviewed, not inferred from the package.
$request.fullTrust=$true
$full=[xml][Text.Encoding]::UTF8.GetString($manifest)
Assert-AiwLifecycleManifest $full $request
$request.fullTrust=$false
Assert-Fails {Assert-AiwLifecycleManifest $full $request}
$restricted=[xml]([Text.Encoding]::UTF8.GetString($manifest).Replace('Windows.FullTrustApplication','windows.partialTrustApplication').Replace("<rescap:Capability Name='runFullTrust'/>",""))
Assert-AiwLifecycleManifest $restricted $request
$override=[xml]($restricted.OuterXml.Replace('EntryPoint="windows.partialTrustApplication"','EntryPoint="windows.partialTrustApplication" RuntimeBehavior="windowsApp"'))
Assert-Fails {Assert-AiwLifecycleManifest $override $request}
$extra=[xml]($restricted.OuterXml.Replace('<Capabilities />', '<Capabilities><Capability Name="internetClient" /></Capabilities>').Replace('<Capabilities></Capabilities>', '<Capabilities><Capability Name="internetClient" /></Capabilities>'))
Assert-Fails {Assert-AiwLifecycleManifest $extra $request}
$request.fullTrust=$true
Assert-Fails {Assert-AiwLifecycleManifest $restricted $request}
# Root-token proof is independent of the manifest; no missing or different
# mode/SID/IL/capability/primary-token observation can pass.
$request.fullTrust=$false
$operator=[pscustomobject]@{UserSid='S-1-5-21-1-2-3-1001'}
$expectedSid='S-1-15-2-12-34-56-78-90-12-34'
$token=[pscustomobject]@{UserSid=$operator.UserSid;TokenSessionId=3;IsElevated=$false;AdministratorsEnabled=$false;IsAppContainer=$true;IntegritySid='S-1-16-4096';TokenType=1;AppContainerSid=$expectedSid;Capabilities=@()}
if(!(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid)){throw 'Exact restricted token refused'}
$capability=[pscustomobject]@{Sid='S-1-15-3-12-34-56-78-90-12-34';Attributes=[uint32]4}
$evidence=Get-AiwRestrictedCapabilityEvidence $token $expectedSid
if(!$evidence.matches -or !$evidence.rosterObserved -or $evidence.rawCapabilityCount -ne 0 -or $evidence.additionalCapabilityCount -ne 0){throw 'Observed empty roster was not classified'}
$token.Capabilities=@($capability)
if(!(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid)){throw 'Exact intrinsic package capability refused'}
$evidence=Get-AiwRestrictedCapabilityEvidence $token $expectedSid
if(!$evidence.matches -or $evidence.rawCapabilityCount -ne 1 -or $evidence.intrinsicPackageCapabilityCount -ne 1 -or $evidence.additionalCapabilityCount -ne 0 -or $evidence.expectedPackageCapabilitySid -cne $capability.Sid -or $token.Capabilities[0].Attributes -ne 4){throw 'Intrinsic package capability evidence incorrect or raw observation changed'}
$token.Capabilities=@($capability,$capability)
$evidence=Get-AiwRestrictedCapabilityEvidence $token $expectedSid
if($evidence.matches -or $evidence.rawCapabilityCount -ne 2 -or $evidence.intrinsicPackageCapabilityCount -ne 1 -or $evidence.additionalCapabilityCount -ne 1){throw 'Duplicate intrinsic capability was not refused'}
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Duplicate intrinsic package capability passed'}
$token.Capabilities=@($capability,[pscustomobject]@{Sid='S-1-15-3-1';Attributes=[uint32]4})
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Additional capability beside intrinsic passed'}
$token.Capabilities=@([pscustomobject]@{Sid='S-1-15-3-12-34-56-78-90-12-35';Attributes=[uint32]4})
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Other package capability passed'}
$token.Capabilities=@([pscustomobject]@{Sid=$capability.Sid;Attributes=[uint32]0})
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Disabled intrinsic package capability passed'}
$token.Capabilities=@([pscustomobject]@{Sid=$capability.Sid;Attributes='4'})
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Malformed capability attributes passed'}
$token.Capabilities=@($null)
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Malformed capability entry passed'}
$token.Capabilities=$null
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Unobserved capability roster passed'}
$token.Capabilities=@()
$badSid='S-1-15-2-12-34-56'
$token.AppContainerSid=$badSid
if(Test-AiwLifecycleRootToken $request $token $operator 3 $badSid){throw 'Malformed package SID passed'}
$token.AppContainerSid=$expectedSid
if(Test-AiwLifecycleRootToken $request $null $operator 3 $expectedSid){throw 'Unobserved root token passed'}
$token.AppContainerSid='S-1-15-2-9';if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Wrong AppContainer SID passed'};$token.AppContainerSid=$expectedSid
$token.Capabilities=@([pscustomobject]@{Sid='S-1-15-3-1';Attributes=4});if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Unexpected capability passed'};$token.Capabilities=@()
$token.IntegritySid='S-1-16-8192';if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Medium integrity passed restricted intent'};$token.IntegritySid='S-1-16-4096'
$token.TokenType=2;if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Nonprimary token passed'};$token.TokenType=1
$token.IsAppContainer=$false;if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Full-trust fallback passed'};$token.IsAppContainer=$true
$token.PSObject.Properties.Remove('Capabilities');if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Missing capability observation passed'}
$request.fullTrust=$true
$token.IsAppContainer=$false;$token.IntegritySid='S-1-16-8192'
if(!(Test-AiwLifecycleRootToken $request $token $operator 3 '')){throw 'Existing full-trust token refused'}
'Both manifest modes and root-token mismatch/unobserved controls passed'

# Opt-in is the exact standard outbound declaration and actual enabled SID.
# The inert controls never perform any network call or application activation.
$request.fullTrust=$false
$request.internetClient=$true
Assert-AiwLifecycleManifest $extra $request
Assert-Fails {Assert-AiwLifecycleManifest $restricted $request}
$extraDuplicate=[xml]($extra.OuterXml.Replace('</Capabilities>','<Capability Name="internetClient"/></Capabilities>'))
Assert-Fails {Assert-AiwLifecycleManifest $extraDuplicate $request}
$wrongAttribute=[xml]($extra.OuterXml.Replace('Name="internetClient"','Name="internetClient" Extra="1"'))
Assert-Fails {Assert-AiwLifecycleManifest $wrongAttribute $request}
$wrongCapability=[xml]($extra.OuterXml.Replace('internetClient','privateNetworkClientServer'))
Assert-Fails {Assert-AiwLifecycleManifest $wrongCapability $request}
$token=[pscustomobject]@{UserSid=$operator.UserSid;TokenSessionId=3;IsElevated=$false;AdministratorsEnabled=$false;IsAppContainer=$true;IntegritySid='S-1-16-4096';TokenType=1;AppContainerSid=$expectedSid;Capabilities=@();PackageFullName='AIW.Test_1.0.0.0_x64__test'}
$internet=[pscustomobject]@{Sid='S-1-15-3-1';Attributes=[uint32]4}
foreach($roster in @(@($internet),@($capability,$internet))){
 $token.Capabilities=@($roster)
 if(!(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid)){throw 'Exact enabled Internet client token refused'}
 $e=Get-AiwRestrictedCapabilityEvidence $token $expectedSid $true
 if(!$e.matches -or $e.internetClientCapabilityCount -ne 1 -or $e.expectedInternetClientCapabilitySid -cne $internet.Sid -or $e.additionalCapabilityCount -ne 0){throw 'Incorrect Internet client capability evidence'}
}
$token.Capabilities=@($capability)
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Missing Internet client capability passed'}
$token.Capabilities=@($internet,$internet)
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Duplicate Internet client capability passed'}
$token.Capabilities=@($internet,[pscustomobject]@{Sid='S-1-15-3-2';Attributes=[uint32]4})
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Extra Internet server capability passed'}
$token.Capabilities=@([pscustomobject]@{Sid=$internet.Sid;Attributes=[uint32]0})
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Disabled Internet client capability passed'}
$token.Capabilities=@([pscustomobject]@{Sid=$internet.Sid;Attributes='4'})
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Malformed Internet client attributes passed'}
$token.Capabilities=@($internet,$capability)
$windowResult=[ordered]@{operator=[pscustomobject]@{UserSid=$operator.UserSid;TokenSessionId=3};installation=@{packageFullName=$token.PackageFullName};activation=@{expectedAppContainerSid=$expectedSid;observation=@{creationFileTime=42}}}
Confirm-AiwLifecycleInternetClientWindowToken $windowResult $request $token 42
if(!$windowResult.activation.windowRestrictedCapabilityEvidence.matches -or $windowResult.activation.windowCreationFileTime -ne 42 -or $windowResult.activation.windowToken -ne $token){throw 'Missing actual window evidence'}
Assert-Fails {Confirm-AiwLifecycleInternetClientWindowToken $windowResult $request $token 43}
$token.PackageFullName='unrelated'
Assert-Fails {Confirm-AiwLifecycleInternetClientWindowToken $windowResult $request $token 42}
$token.PackageFullName=$windowResult.installation.packageFullName
$token.TokenSessionId=4
Assert-Fails {Confirm-AiwLifecycleInternetClientWindowToken $windowResult $request $token 42}
$token.TokenSessionId=3;$token.Capabilities=@($capability)
Assert-Fails {Confirm-AiwLifecycleInternetClientWindowToken $windowResult $request $token 42}
if($windowResult.activation.windowRestrictedCapabilityEvidence.matches){throw 'Contradictory window roster evidence passed'}
$request.fullTrust=$true
Assert-Fails {Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid}
$request.fullTrust=$false
$request.Remove('internetClient')
$token.Capabilities=@($internet)
if(Test-AiwLifecycleRootToken $request $token $operator 3 $expectedSid){throw 'Internet client passed empty requested policy'}
'Exact Internet client declaration, initial token and held-window mismatch controls passed'
