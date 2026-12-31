#Requires -Version 7.6
#Requires -PSEdition Core
# Pure acceptance and owned-handle cleanup, also exercised by inert tests.
function Test-AiwBasicActivationPassed($Result,[bool]$RuntimeMatched){
 $RuntimeMatched -and $Result.activation.status -ceq 'runtimeObserved' -and
 !$Result.activation.deadlineExceeded -and $Result.activation.ownedProcessStopped -eq $true -and
 $Result.activation.exitCode -eq 0 -and !$Result.activation.forcedTermination
}
# The operator's task is a statement, not an independently measured assertion.
function Test-AiwOperatorActivationPassed($Result,[bool]$RuntimeMatched) {
 (Test-AiwBasicActivationPassed $Result $RuntimeMatched) -and
 $Result.activation.operatorWindowObserved -eq $true -and
 $Result.activation.windowOwnerProcessId -eq $Result.activation.processId -and
 $null -ne $Result.activation.windowWaitElapsedMilliseconds -and
 $Result.activation.windowWaitElapsedMilliseconds -ge 0 -and
 $Result.activation.windowWaitElapsedMilliseconds -le 30000 -and
 $null -ne $Result.activation.operatorSessionElapsedMilliseconds -and
 $Result.activation.operatorSessionElapsedMilliseconds -ge 0 -and
 $Result.activation.operatorSessionElapsedMilliseconds -le ([long]$Result.operatorUse.timeoutSeconds * 1000) -and
 $Result.activation.processExitObserved -eq $true -and
 $Result.activation.closeRequested -eq $false
}

# The held, already runtime-verified activation owns the only eligible window.
# Use monotonic time: operator time begins strictly when a visible owned
# window has been observed, never at install or activation request.
# Architecture evidence comes only from the same held packaged activation root.
# The pair stays raw in the receipt even when it contradicts the reviewed x86.
function Get-AiwLifecycleWow64($Activation) {
 $pair=$Activation.Wow64Machines()
 if($pair.Count -ne 2){throw 'Actual activated process architecture is unavailable.'}
 [ordered]@{processMachine=[uint32]$pair[0];nativeMachine=[uint32]$pair[1]}
}
function Test-AiwLifecycleX86($Pair) {
 $null -ne $Pair -and $Pair.processMachine -eq 0x014c -and $Pair.nativeMachine -eq 0x8664
}
function Confirm-AiwLifecycleX86Window($Activation,$Result) {
 $Result.activation.windowWow64Architecture=Get-AiwLifecycleWow64 $Activation
 if($Activation.CreationTime() -ne $Result.activation.observation.creationFileTime -or
    !(Test-AiwLifecycleX86 $Result.activation.windowWow64Architecture)){
  throw 'Actual held x86 root or WOW64 architecture differs at its visible window.'
 }
}
function Wait-AiwOperatorActivation($Activation,$Result,[scriptblock]$VerifyWindow=$null) {
 $clock=[Diagnostics.Stopwatch]::StartNew()
 while($clock.ElapsedMilliseconds -le 30000 -and !$Activation.Wait(0)){
  if($Activation.HasVisibleOwnedWindow()){
   $elapsed=$clock.ElapsedMilliseconds
   if($elapsed -le 30000 -and $null -ne $VerifyWindow){
    try{$null=& $VerifyWindow $Activation $Result}
    catch{$Result.activation.status='runtimeMismatch';$Result.activation.error=$_.Exception.Message;return}
    $elapsed=$clock.ElapsedMilliseconds
   }
   if($elapsed -le 30000){
    $Result.activation.operatorWindowObserved=$true
    $Result.activation.windowOwnerProcessId=$Activation.Pid
    $Result.activation.windowWaitElapsedMilliseconds=$elapsed
   }
   break
  }
  $remaining=[Math]::Max(0,30000-$clock.ElapsedMilliseconds)
  if($remaining -eq 0){break}
  $null=$Activation.Wait([uint32][Math]::Min(100,$remaining))
 }
 if($null -eq $Result.activation.windowWaitElapsedMilliseconds){
  $Result.activation.windowWaitElapsedMilliseconds=$clock.ElapsedMilliseconds
 }
 if($Result.activation.operatorWindowObserved){
  $limit=[uint32]($Result.operatorUse.timeoutSeconds * 1000)
  $clock.Restart()
  $exited=$Activation.Wait($limit)
  $Result.activation.operatorSessionElapsedMilliseconds=$clock.ElapsedMilliseconds
  if(!$exited -or $Result.activation.operatorSessionElapsedMilliseconds -gt $limit){
   $Result.activation.deadlineExceeded=$true
   $Result.activation.status='operatorTimedOut'
   $Result.activation.error='The reviewed operator time limit elapsed before a qualifying natural exit.'
   if(!$Activation.Wait(0)){Stop-AiwBoundActivation $Activation $Result}
  }
 }else{
  $Result.activation.status='operatorWindowUnobserved'
  $Result.activation.deadlineExceeded=$clock.ElapsedMilliseconds -ge 30000
  $Result.activation.error='No visible window belonging to the measured packaged process was observed before exit or the window-readiness limit.'
  if(!$Activation.Wait(0)){Stop-AiwBoundActivation $Activation $Result}
 }
 $Result.activation.ownedProcessStopped=$Activation.Wait(0)
 if($Result.activation.ownedProcessStopped){
  $Result.activation.exitCode=$Activation.ExitCode()
  $Result.activation.processExitObserved=$true
 }
}

function Stop-AiwBoundActivation($Activation,$Result) {
 $Result.activation.terminationOutcome=$Activation.TerminateOwned()
 $Result.activation.forcedTermination=$Result.activation.terminationOutcome -ceq 'terminationRequestedAndStopped'
 $Result.activation.ownedProcessStopped=$Activation.Wait(0)
}
function Complete-AiwBoundActivation($Activation,$Result,[bool]$RuntimeMatched) {
 if($null -eq $Activation){return}
 try {
  # Never stop an unbound or mismatched process.
  if($RuntimeMatched -and !$Activation.Wait(0)){
   $Result.status='failed'
   Stop-AiwBoundActivation $Activation $Result
  }
 }catch {
  $Result.activation.error=$_.Exception.Message
  $Result.status='failed'
 }finally {
  try{$Activation.Dispose()}catch{$Result.activation.error=$_.Exception.Message;$Result.status='failed'}
 }
}


function Complete-AiwRegistrationReadback($Result,[int]$RemainingCount,[string]$InstalledPath){
 $Result.cleanup.registrationAbsent=$RemainingCount -eq 0
 if(!$Result.cleanup.registrationAbsent){throw 'Exact registration still present after uninstall.'}
 $Result.cleanup.status='registrationRemoved'
 # Optional path probe is not registration ownership or full residue proof.
 try {
  if($InstalledPath){$Result.cleanup.installLocationPresent=Test-Path -LiteralPath $InstalledPath -ErrorAction Stop}
 }catch{$Result.cleanup.installLocationProbeError=$_.Exception.Message}
}

# Windows may include the package capability SID as intrinsic package identity,
# even when the reviewed manifest requests no capabilities. Derive it only
# from the independently Windows-derived package-family SID (base RID 2 -> 3,
# same seven hash subauthorities). Retain raw token entries in the observation.
function Get-AiwRestrictedCapabilityEvidence($Observed,[string]$ExpectedAppContainerSid,[bool]$InternetClient=$false){
 $evidence=[ordered]@{rosterObserved=$false;expectedPackageCapabilitySid=$null;rawCapabilityCount=$null;intrinsicPackageCapabilityCount=$null;additionalCapabilityCount=$null;matches=$false}
 if($InternetClient){
  $evidence.expectedInternetClientCapabilitySid='S-1-15-3-1'
  $evidence.internetClientCapabilityCount=$null
 }
 if($ExpectedAppContainerSid -cnotmatch '\AS-1-15-2-(?:[0-9]+-){6}[0-9]+\z'){return $evidence}
 try{
  $packageSid=[Security.Principal.SecurityIdentifier]::new($ExpectedAppContainerSid)
  if($packageSid.Value -cne $ExpectedAppContainerSid -or $packageSid.BinaryLength -ne 40){return $evidence}
  $evidence.expectedPackageCapabilitySid='S-1-15-3-'+$packageSid.Value.Substring('S-1-15-2-'.Length)
 }catch{return $evidence}
 if($null -eq $Observed -or $Observed.PSObject.Properties.Name -cnotcontains 'Capabilities' -or
    $Observed.Capabilities -isnot [array]){return $evidence}
 $evidence.rosterObserved=$true
 $evidence.rawCapabilityCount=$Observed.Capabilities.Count
 $evidence.intrinsicPackageCapabilityCount=0
 $evidence.additionalCapabilityCount=0
 if($InternetClient){$evidence.internetClientCapabilityCount=0}
 foreach($capability in $Observed.Capabilities){
  # Only exact enabled entries count. Duplicate, malformed, differently
  # attributed or undeclared capabilities are additional and refuse a pass.
  $enabled=$null -ne $capability -and $capability.PSObject.Properties.Name -ccontains 'Sid' -and
     $capability.PSObject.Properties.Name -ccontains 'Attributes' -and
     $capability.Sid -is [string] -and $capability.Attributes -is [uint32] -and $capability.Attributes -eq 4
  if($enabled -and $capability.Sid -ceq $evidence.expectedPackageCapabilitySid -and $evidence.intrinsicPackageCapabilityCount -eq 0){
   $evidence.intrinsicPackageCapabilityCount++
  }elseif($enabled -and $InternetClient -and $capability.Sid -ceq $evidence.expectedInternetClientCapabilitySid -and $evidence.internetClientCapabilityCount -eq 0){
   $evidence.internetClientCapabilityCount++
  }else{$evidence.additionalCapabilityCount++}
 }
 $evidence.matches=$evidence.additionalCapabilityCount -eq 0 -and (!$InternetClient -or $evidence.internetClientCapabilityCount -eq 1)
 return $evidence
}

# Modes are a requested manifest choice, never inferred from package presence.
function Test-AiwLifecycleRootToken($Request,$Observed,$Operator,[int]$Session,[string]$ExpectedAppContainerSid){
 if($null -eq $Observed -or $Observed.UserSid -cne $Operator.UserSid -or $Observed.TokenSessionId -ne $Session -or
    $Observed.IsElevated -isnot [bool] -or $Observed.IsElevated -or
    $Observed.AdministratorsEnabled -isnot [bool] -or $Observed.AdministratorsEnabled -or
    $Observed.IsAppContainer -isnot [bool]){return $false}
 $internetClient=Get-AiwPortableMsixInternetClient $Request
 if($Request.fullTrust){return !$Observed.IsAppContainer -and $Observed.IntegritySid -ceq 'S-1-16-8192'}
 # Default permits only the optional intrinsic package capability. Opted-in
 # Internet client additionally requires its exact enabled well-known SID.
 # This measures a token capability, not any actual network reachability.
 if($Observed.PSObject.Properties.Name -cnotcontains 'TokenType' -or
    $Observed.PSObject.Properties.Name -cnotcontains 'AppContainerSid' -or
    $Observed.PSObject.Properties.Name -cnotcontains 'Capabilities'){return $false}
 return $Observed.TokenType -eq 1 -and $Observed.IsAppContainer -and
    $Observed.IntegritySid -ceq 'S-1-16-4096' -and
    ![string]::IsNullOrEmpty($ExpectedAppContainerSid) -and $Observed.AppContainerSid -ceq $ExpectedAppContainerSid -and
    (Get-AiwRestrictedCapabilityEvidence $Observed $ExpectedAppContainerSid $internetClient).matches
}

# Reobserve the same held root at its own visible window. Keep actual token
# and classified roster separately, even when the new observation refuses.
function Confirm-AiwLifecycleInternetClientWindowToken($Result,$Request,$Observed,$CreationTime) {
 $Result.activation.windowToken=$Observed
 $Result.activation.windowCreationFileTime=$CreationTime
 $Result.activation.windowRestrictedCapabilityEvidence=Get-AiwRestrictedCapabilityEvidence $Observed $Result.activation.expectedAppContainerSid $true
 if($CreationTime -ne $Result.activation.observation.creationFileTime -or
    $null -eq $Observed -or $Observed.PackageFullName -cne $Result.installation.packageFullName -or
    !(Test-AiwLifecycleRootToken $Request $Observed $Result.operator $Result.operator.TokenSessionId $Result.activation.expectedAppContainerSid)){
  throw 'Actual held Internet client root or capability roster differs at its visible window.'
 }
}
function Confirm-AiwLifecycleInternetClientWindow($Activation,$Result,$Request) {
 if($Request.architecture -ceq 'x86'){Confirm-AiwLifecycleX86Window $Activation $Result}
 $created=$Activation.CreationTime()
 $observed=[AiwMsixNative]::ObserveRuntime($Activation.Handle)
 Confirm-AiwLifecycleInternetClientWindowToken $Result $Request $observed $created
}
