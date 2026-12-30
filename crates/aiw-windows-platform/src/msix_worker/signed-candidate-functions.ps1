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

# Modes are a requested manifest choice, never inferred from package presence.
function Test-AiwLifecycleRootToken($Request,$Observed,$Operator,[int]$Session,[string]$ExpectedAppContainerSid){
 if($null -eq $Observed -or $Observed.UserSid -cne $Operator.UserSid -or $Observed.TokenSessionId -ne $Session -or
    $Observed.IsElevated -isnot [bool] -or $Observed.IsElevated -or
    $Observed.AdministratorsEnabled -isnot [bool] -or $Observed.AdministratorsEnabled -or
    $Observed.IsAppContainer -isnot [bool]){return $false}
 if($Request.fullTrust){return !$Observed.IsAppContainer -and $Observed.IntegritySid -ceq 'S-1-16-8192'}
 # Empty requested capabilities require an actual empty token roster. A
 # missing roster, unexpected capability, SID, IL or primary-token type is
 # not success. Never infer the AppContainer from the manifest alone.
 if($Observed.PSObject.Properties.Name -cnotcontains 'TokenType' -or
    $Observed.PSObject.Properties.Name -cnotcontains 'AppContainerSid' -or
    $Observed.PSObject.Properties.Name -cnotcontains 'Capabilities'){return $false}
 return $Observed.TokenType -eq 1 -and $Observed.IsAppContainer -and
    $Observed.IntegritySid -ceq 'S-1-16-4096' -and
    ![string]::IsNullOrEmpty($ExpectedAppContainerSid) -and $Observed.AppContainerSid -ceq $ExpectedAppContainerSid -and
    $Observed.Capabilities -is [array] -and $Observed.Capabilities.Count -eq 0
}
