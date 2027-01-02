#Requires -Version 7.6
#Requires -PSEdition Core
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
Set-StrictMode -Version Latest
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$inputData=[Console]::In.ReadToEnd() | ConvertFrom-Json -Depth 32
$request=$inputData.request
$package=$inputData.package
$internetClient=Get-AiwPortableMsixInternetClient $request
$stateRequested=$request.schema -ceq 'aiw.dev/signed-msix-lifecycle/v5'
$stateScope=if($stateRequested){$request.packageStateScope}else{$null}
$operatorUse=if($request.schema -cin @('aiw.dev/signed-msix-lifecycle/v2','aiw.dev/signed-msix-lifecycle/v3','aiw.dev/signed-msix-lifecycle/v5') -or
 ($internetClient -and $request.PSObject.Properties.Name -ccontains 'operatorUse')){$request.operatorUse}else{$null}
$operatorArtifact=if($request.schema -ceq 'aiw.dev/signed-msix-lifecycle/v3' -or
 (($internetClient -or $stateRequested) -and $request.PSObject.Properties.Name -ccontains 'operatorArtifact')){$request.operatorArtifact}else{$null}
$result=[ordered]@{
 schema=if($stateRequested){'aiw.dev/signed-msix-lifecycle-result/v5'}elseif($internetClient){'aiw.dev/signed-msix-lifecycle-result/v4'}elseif($null -ne $operatorArtifact){'aiw.dev/signed-msix-lifecycle-result/v3'}elseif($null -ne $operatorUse){'aiw.dev/signed-msix-lifecycle-result/v2'}else{'aiw.dev/signed-msix-lifecycle-result/v1'}
 requestSha256=$inputData.requestSha256
 planSha256=$request.planSha256
 signedSha256=$request.signedSha256
 workerUuid=$request.workerUuid; observedWorkerUuid=$null
 status='failed'; stage='preflight'; error=$null; operator=$null; signature=$null; archiveVerified=$false
 installation=[ordered]@{status='notAttempted';payloadVerified=$false;packageFullName=$null;packageFamilyName=$null;installLocation=$null}
 activation=[ordered]@{status='notAttempted';method='IApplicationActivationManager';aumid=$null;expectedAppContainerSid=$null;restrictedCapabilityEvidence=$null;observedRootTokenMode=$null;processId=$null;openError=$null;observation=$null;error=$null;exitCode=$null;processExitObserved=$false;closeRequested=$false;deadlineExceeded=$false;terminationOutcome=$null;forcedTermination=$false;ownedProcessStopped=$null}
 cleanup=[ordered]@{status='notAttempted';registrationAbsent=$null;installLocationPresent=$null;installLocationProbeError=$null;error=$null;registrationAfterUnboundFailure=$null;userDataDeletion='notMeasured'}
 isolationTested=$false; expectedRuntime=if($request.fullTrust){'mediumIntegrityFullTrust'}else{'lowIntegrityAppContainer'}; installationTested=$false
}
if($internetClient){$result.internetClient=$true}
if($stateRequested){
 $result.packageStateScope=$stateScope
 $result.packageStateObservation=$null
}
if($null -ne $operatorUse){
 $result.operatorUse=$operatorUse
 if($internetClient){
  $result.activation.windowToken=$null
  $result.activation.windowCreationFileTime=$null
  $result.activation.windowRestrictedCapabilityEvidence=$null
 }
 $result.activation.operatorWindowObserved=$false
 $result.activation.windowOwnerProcessId=$null
 $result.activation.windowWaitElapsedMilliseconds=$null
 $result.activation.operatorSessionElapsedMilliseconds=$null
}
if($null -ne $operatorArtifact){
 $result.operatorArtifact=$operatorArtifact
 $result.verifiedArtifact=$null
}
function Hash([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function CertHash($Certificate){[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Certificate.RawData)).ToLowerInvariant()}
function Get-Registration {
 @(Get-AppxPackage -Name $request.packageName -PackageTypeFilter Main,Framework,Resource,Bundle -ErrorAction Stop | Where-Object Name -EQ $request.packageName)
}
function Test-InstalledIdentity($Registration) {
 $Registration.Name -ieq $request.packageName -and $Registration.Publisher -ceq $request.publisher -and
 $Registration.Version.ToString() -ceq $request.version -and $Registration.Architecture.ToString() -ieq $request.architecture
}
$ownedRegistration=$null
$activation=$null
$runtimeMatched=$false
$artifactScope=$null
$artifactBytes=$null
try {
 $result.observedWorkerUuid=([string](Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop).UUID).ToLowerInvariant()
 if($result.observedWorkerUuid -cne $request.workerUuid){throw 'Wrong test PC.'}
 $current=[Diagnostics.Process]::GetCurrentProcess()
 try {
  $operator=[AiwMsixNative]::Observe($current.Handle)
  $session=$current.SessionId
  $result.operator=$operator
  if($session -eq 0 -or $operator.TokenSessionId -ne $session -or $operator.IsElevated -or $operator.AdministratorsEnabled -or $operator.IsAppContainer -or $operator.IntegritySid -cne 'S-1-16-8192'){throw 'An interactive, unelevated ordinary-user session is required.'}
 }finally{$current.Dispose()}
 if((Hash $package) -cne $request.signedSha256){throw 'Exact reviewed signed archive required.'}
 $sig=Get-AuthenticodeSignature -LiteralPath $package -ErrorAction Stop
 if($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate -or $null -eq $sig.TimeStamperCertificate -or
    $sig.SignerCertificate.Subject -cne $request.publisher -or (CertHash $sig.SignerCertificate) -cne $request.signerCertificateSha256 -or
    (CertHash $sig.TimeStamperCertificate) -cne $request.timestampCertificateSha256){throw 'Worker did not observe the approved trusted publisher and timestamp.'}
 $result.signature=[ordered]@{status=[string]$sig.Status;timestampPresent=$true}
 Assert-AiwReviewedSignedArchive $package $request
 $result.archiveVerified=$true
 if($null -ne $operatorArtifact){
  if($null -eq $operatorUse -or $inputData.PSObject.Properties.Name -cnotcontains 'operatorCandidatePath' -or $inputData.operatorCandidatePath -isnot [string] -or [string]::IsNullOrEmpty($inputData.operatorCandidatePath)){throw 'Exact reviewed file check handoff required.'}
  $hasInput=$operatorArtifact.PSObject.Properties.Name -ccontains 'input' -and $null -ne $operatorArtifact.input
  $hasInputPath=$inputData.PSObject.Properties.Name -ccontains 'operatorInputPath' -and $null -ne $inputData.operatorInputPath
  if($hasInput -ne $hasInputPath){throw 'Reviewed input handoff presence differs.'}
 }
 $prior=@(Get-Registration)
 if($prior.Count -ne 0){throw 'A registration with this package name already exists in this user session; no replacement or removal was attempted.'}
 $result.stage='install'
 $result.installation.status='attempted'
 Add-AppxPackage -Path $package -ErrorAction Stop
 $installed=@(Get-Registration)
 if($installed.Count -ne 1 -or !(Test-InstalledIdentity $installed[0])){throw 'Exact new package registration was not observed; do not remove an unbound registration.'}
 $ownedRegistration=$installed[0]
 $result.installation.packageFullName=[string]$ownedRegistration.PackageFullName
 $result.installation.packageFamilyName=[string]$ownedRegistration.PackageFamilyName
 $result.installation.installLocation=[string]$ownedRegistration.InstallLocation
 $result.installation.status='registered'
 $result.installationTested=$true
 $location=$ownedRegistration.InstallLocation
 if([string]::IsNullOrEmpty($location) -or $ownedRegistration.Status.ToString() -ne 'Ok'){throw 'Installed package location or status differs.'}
 if((Hash (Join-Path $location 'AppxManifest.xml')) -cne $request.manifestSha256 -or (Hash (Join-Path $location 'Logo.png')) -cne $request.logoSha256){throw 'Installed manifest or logo differs.'}
 foreach($file in $request.payload){
  $path=Join-Path $location $file.destination.Replace('/','\')
  $entry=Get-Item -LiteralPath $path -ErrorAction Stop
  if($entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $entry.Length -ne $file.size -or (Hash $path) -cne $file.sha256){throw 'Installed payload differs from approved bytes.'}
 }
 $result.installation.payloadVerified=$true
 $manifest=Get-AppxPackageManifest -Package $ownedRegistration.PackageFullName -ErrorAction Stop
 Assert-AiwLifecycleManifest $manifest $request
 if($null -ne $operatorArtifact){
  $result.stage='prepareOperatorArtifact'
  $inputPath=if($hasInput){[string]$inputData.operatorInputPath}else{$null}
  $inputLeaf=if($hasInput){[string]$operatorArtifact.input.leaf}else{$null}
  $inputSize=if($hasInput){[long]$operatorArtifact.input.sizeBytes}else{0L}
  $inputSha=if($hasInput){[string]$operatorArtifact.input.sha256}else{$null}
  $artifactScope=[AiwPackageLocalArtifact]::Prepare([string]$ownedRegistration.PackageFamilyName,$inputPath,$inputLeaf,$inputSize,$inputSha,[string]$operatorArtifact.output.leaf,[long]$operatorArtifact.output.sizeBytes,[string]$operatorArtifact.output.sha256)
  $artifactScope.VerifyInitial()
 }
 if($stateRequested){
  # Baseline after the reviewed artifact is staged, so that the staged input
  # cannot be attributed to use of the packaged application.
  $result.packageStateObservation=[ordered]@{
   packageFamilyName=[string]$ownedRegistration.PackageFamilyName
   userSid=[string]$operator.UserSid
   before=[AiwPackageLocalArtifact]::ObserveState([string]$ownedRegistration.PackageFamilyName,[string]$stateScope.relativePath)
   after=$null
  }
 }
 $expectedExe='App\'+$request.executable.Replace('/','\')
 $expectedImage=Join-Path $location $expectedExe
 $entryFile=@($request.payload|Where-Object source -CEQ $request.executable)[0]
 $aumid=$ownedRegistration.PackageFamilyName+'!App'
 $result.stage='activation'
 $result.activation.aumid=$aumid
 if(!$request.fullTrust){$result.activation.expectedAppContainerSid=[AiwMsixNative]::DerivePackageAppContainerSid($ownedRegistration.PackageFamilyName)}
 $result.activation.status='attempted'
 $activation=[AiwPackagedActivation]::Activate($aumid)
 $result.activation.processId=$activation.Pid
 $result.activation.openError=$activation.OpenError
 $result.activation.status='returned'
 if($activation.Handle -ne [IntPtr]::Zero){
  try {
   $observation=[ordered]@{creationFileTime=$null;imagePath=$null;imageSha256=$null;applicationUserModelId=$null;applicationIdError=$null;token=$null}
   $result.activation.observation=$observation
   $created=$activation.CreationTime();$observation.creationFileTime=$created
   $image=[AiwMsixNative]::ImagePath($activation.Handle);$observation.imagePath=$image
   $observed=if($request.fullTrust){[AiwMsixNative]::Observe($activation.Handle)}else{[AiwMsixNative]::ObserveRuntime($activation.Handle)}
   $observation.token=$observed
   if(!$request.fullTrust){$result.activation.restrictedCapabilityEvidence=Get-AiwRestrictedCapabilityEvidence $observed $result.activation.expectedAppContainerSid $internetClient}
   $result.activation.observedRootTokenMode=if($observed.IsAppContainer){'appContainer'}else{'nonAppContainer'}
   try{$observation.applicationUserModelId=[AiwMsixNative]::ApplicationId($activation.Handle)}catch{$observation.applicationIdError=$_.Exception.Message}
   $imageHash=Hash $image;$observation.imageSha256=$imageHash
   $architectureMatches=$true
   if($request.architecture -ceq 'x86'){
    $observation.wow64Architecture=Get-AiwLifecycleWow64 $activation
    $architectureMatches=Test-AiwLifecycleX86 $observation.wow64Architecture
    if(!$architectureMatches){$result.activation.status='runtimeMismatch';throw 'Actual activated root is not the reviewed I386 process on native AMD64.'}
   }
   # The OS activation returns this PID for the reviewed AUMID. Native process
   # package, image and token remain required; process AUMID may be unavailable
   # for a full-trust process, but a contradictory observed AUMID fails.
   $runtimeMatched=$architectureMatches -and $created -ge $activation.ActivationStarted -and $image -ieq $expectedImage -and
       $imageHash -ceq $entryFile.sha256 -and $observed.PackageFullName -ceq $ownedRegistration.PackageFullName -and
       ($null -eq $observation.applicationUserModelId -or $observation.applicationUserModelId -ceq $aumid) -and
       (Test-AiwLifecycleRootToken $request $observed $operator $session $result.activation.expectedAppContainerSid)
   if(!$runtimeMatched){$result.activation.status='runtimeMismatch';throw 'Actual activated process does not match the reviewed package and requested root-token runtime.'}
   $result.activation.status='runtimeObserved'
  }catch {
   $result.activation.error=$_.Exception.Message
   if($result.activation.status -ne 'runtimeMismatch'){$result.activation.status='runtimeUnobserved'}
  }
  if($runtimeMatched -and $null -ne $operatorUse){
   if($internetClient){
    Wait-AiwOperatorActivation $activation $result {param($a,$r) Confirm-AiwLifecycleInternetClientWindow $a $r $request}
   }elseif($request.architecture -ceq 'x86'){
    # Keep the original activation handle; never infer architecture from the
    # archive or reopen a PID. Check the held lifetime and pair at its window.
    Wait-AiwOperatorActivation $activation $result ${function:Confirm-AiwLifecycleX86Window}
   }else{Wait-AiwOperatorActivation $activation $result}
  }elseif($activation.Wait(0)){$result.activation.exitCode=$activation.ExitCode();$result.activation.processExitObserved=$true;if($runtimeMatched){$result.activation.ownedProcessStopped=$true}}
  elseif($runtimeMatched){
   if(!$activation.Wait(10000)){
    $result.activation.closeRequested=$activation.CloseOwnedWindow()
    if(!$activation.Wait(10000)){
     $result.activation.deadlineExceeded=$true
     $result.activation.status='boundedExitFailed'
     Stop-AiwBoundActivation $activation $result
    }
   }
   $result.activation.ownedProcessStopped=$activation.Wait(0)
   if($result.activation.ownedProcessStopped){$result.activation.exitCode=$activation.ExitCode();$result.activation.processExitObserved=$true}
  }
 }else{$result.activation.status='runtimeUnobserved'}
 $passed=if($null -ne $operatorUse){Test-AiwOperatorActivationPassed $result $runtimeMatched}else{Test-AiwBasicActivationPassed $result $runtimeMatched}
 if($passed){
  if($stateRequested){
   # Natural held root exit, before unregistering. Other package processes
   # are not measured; the scoped observation is not a lifecycle verdict.
   $result.packageStateObservation.after=[AiwPackageLocalArtifact]::ObserveState([string]$ownedRegistration.PackageFamilyName,[string]$stateScope.relativePath)
  }
  if($null -ne $artifactScope){
   # Read the exact declared file after the verified root's natural exit,
   # before unregistering. This does not measure descendants or other files.
   $result.stage='observeOperatorArtifact'
   $artifactBytes=$artifactScope.ObserveOutput()
  }
  $result.status='passed'
 }elseif($result.activation.status -eq 'runtimeUnobserved'){$result.status='inconclusive'}
 else{$result.status='failed'}
} catch {
 $result.error=$_.Exception.Message
} finally {
 # Wait/termination/dispose errors do not prevent exact registration cleanup.
 Complete-AiwBoundActivation $activation $result $runtimeMatched
 # The namespace lease cannot remain open during registration removal. Keep
 # only the already measured bounded bytes; no arbitrary guest path is reopened.
 if($null -ne $artifactScope){
  try{$artifactScope.Dispose()}catch{$result.error=$_.Exception.Message;$result.status='failed'}
 }
 if($null -ne $ownedRegistration){
  $result.cleanup.status='attempted'
  try {
   $remainingBefore=@(Get-Registration)
   # The AppX object is live; freeze identity/location into the receipt before
   # removal, since Windows can clear those properties after unregistering.
   $fullName=$result.installation.packageFullName
   $installedPath=$result.installation.installLocation
   if($remainingBefore.Count -ne 1 -or $remainingBefore[0].PackageFullName -cne $fullName -or !(Test-InstalledIdentity $remainingBefore[0])){throw 'Registration changed before uninstall; no unrelated package was removed.'}
   Remove-AppxPackage -Package $fullName -ErrorAction Stop
   $remaining=@(Get-Registration)
   Complete-AiwRegistrationReadback $result $remaining.Count $installedPath
  }catch {$result.cleanup.status='unverified';$result.cleanup.error=$_.Exception.Message;$result.status='failed'}
 }elseif($result.installation.status -eq 'attempted'){
  $result.cleanup.status='unverified'
  try{$result.cleanup.registrationAfterUnboundFailure=@(Get-Registration | Select-Object Name,PackageFullName,PackageFamilyName,Publisher,Version)}catch{$result.cleanup.error=$_.Exception.Message}
 }
}
if($result.status -eq 'passed' -and $result.cleanup.status -ne 'registrationRemoved'){$result.status='failed'}
if($null -ne $operatorArtifact -and $result.status -eq 'passed'){
 try {
  $result.stage='publishOperatorArtifact'
  [AiwPackageLocalArtifact]::PublishCandidate([string]$inputData.operatorCandidatePath,$artifactBytes,[long]$operatorArtifact.output.sizeBytes,[string]$operatorArtifact.output.sha256)
  $result.verifiedArtifact=$operatorArtifact
 }catch {$result.error=$_.Exception.Message;$result.status='failed'}
}
$result.completed=$true
$result|ConvertTo-Json -Depth 16 -Compress
