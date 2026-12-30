#Requires -Version 7.6
#Requires -PSEdition Core
# Pure acceptance and owned-handle cleanup, also exercised by inert tests.
function Test-AiwBasicActivationPassed($Result,[bool]$RuntimeMatched){
 $RuntimeMatched -and $Result.activation.status -ceq 'runtimeObserved' -and
 !$Result.activation.deadlineExceeded -and $Result.activation.ownedProcessStopped -eq $true -and
 $Result.activation.exitCode -eq 0 -and !$Result.activation.forcedTermination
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
function Get-AiwRestrictedCapabilityEvidence($Observed,[string]$ExpectedAppContainerSid){
 $evidence=[ordered]@{rosterObserved=$false;expectedPackageCapabilitySid=$null;rawCapabilityCount=$null;intrinsicPackageCapabilityCount=$null;additionalCapabilityCount=$null;matches=$false}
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
 foreach($capability in $Observed.Capabilities){
  # An enabled package capability is the only permitted intrinsic entry.
  # Duplicate, malformed, differently attributed or unrelated entries fail.
  if($null -ne $capability -and $capability.PSObject.Properties.Name -ccontains 'Sid' -and
     $capability.PSObject.Properties.Name -ccontains 'Attributes' -and
     $capability.Sid -is [string] -and $capability.Sid -ceq $evidence.expectedPackageCapabilitySid -and
     $capability.Attributes -is [uint32] -and $capability.Attributes -eq 4 -and
     $evidence.intrinsicPackageCapabilityCount -eq 0){
   $evidence.intrinsicPackageCapabilityCount++
  }else{$evidence.additionalCapabilityCount++}
 }
 $evidence.matches=$evidence.additionalCapabilityCount -eq 0
 return $evidence
}

# Modes are a requested manifest choice, never inferred from package presence.
function Test-AiwLifecycleRootToken($Request,$Observed,$Operator,[int]$Session,[string]$ExpectedAppContainerSid){
 if($null -eq $Observed -or $Observed.UserSid -cne $Operator.UserSid -or $Observed.TokenSessionId -ne $Session -or
    $Observed.IsElevated -isnot [bool] -or $Observed.IsElevated -or
    $Observed.AdministratorsEnabled -isnot [bool] -or $Observed.AdministratorsEnabled -or
    $Observed.IsAppContainer -isnot [bool]){return $false}
 if($Request.fullTrust){return !$Observed.IsAppContainer -and $Observed.IntegritySid -ceq 'S-1-16-8192'}
 # No declared capabilities permit only an observed empty roster or the
 # exact intrinsic package capability. Missing roster, another capability,
 # SID, IL or primary-token mismatch is not success.
 if($Observed.PSObject.Properties.Name -cnotcontains 'TokenType' -or
    $Observed.PSObject.Properties.Name -cnotcontains 'AppContainerSid' -or
    $Observed.PSObject.Properties.Name -cnotcontains 'Capabilities'){return $false}
 return $Observed.TokenType -eq 1 -and $Observed.IsAppContainer -and
    $Observed.IntegritySid -ceq 'S-1-16-4096' -and
    ![string]::IsNullOrEmpty($ExpectedAppContainerSid) -and $Observed.AppContainerSid -ceq $ExpectedAppContainerSid -and
    (Get-AiwRestrictedCapabilityEvidence $Observed $ExpectedAppContainerSid).matches
}
