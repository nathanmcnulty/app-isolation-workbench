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
