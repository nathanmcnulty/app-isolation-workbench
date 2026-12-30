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
