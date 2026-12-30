#Requires -Version 7.6
#Requires -PSEdition Core
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'signed-candidate-functions.ps1')

# Inert held-activation shape: no process, installation, window or package is
# created. Use the exact production callbacks and retain the measured values.
function New-Activation([ushort[]]$Machines,[long]$Birth) {
 $root=[pscustomobject]@{Pid=321;machines=$Machines;birth=$Birth;exited=$false;queries=0}
 $root|Add-Member ScriptMethod Wow64Machines {$this.queries++;$this.machines}
 $root|Add-Member ScriptMethod CreationTime {$this.birth}
 $root|Add-Member ScriptMethod Wait {param($ms) if($ms -ge 30000){$this.exited=$true};$this.exited}
 $root|Add-Member ScriptMethod HasVisibleOwnedWindow {!$this.exited}
 $root|Add-Member ScriptMethod ExitCode {0}
 $root|Add-Member ScriptMethod CloseOwnedWindow {throw 'Operator mode must not request close'}
 $root|Add-Member ScriptMethod TerminateOwned {throw 'Inert callback must not terminate any root'}
 return $root
}
function New-Result($Initial) {
 [ordered]@{status='failed';operatorUse=@{timeoutSeconds=30;task='Use and close normally'};
 activation=[ordered]@{status='runtimeObserved';processId=321;observation=@{creationFileTime=42;wow64Architecture=$Initial};deadlineExceeded=$false;ownedProcessStopped=$null;exitCode=$null;forcedTermination=$false;terminationOutcome=$null;error=$null;processExitObserved=$false;closeRequested=$false;operatorWindowObserved=$false;windowOwnerProcessId=$null;windowWaitElapsedMilliseconds=$null;operatorSessionElapsedMilliseconds=$null}}
}
$root=New-Activation ([ushort[]](0x014c,0x8664)) 42
$initial=Get-AiwLifecycleWow64 $root
if(!(Test-AiwLifecycleX86 $initial) -or $root.queries -ne 1){throw 'Exact held x86 pair refused'}
$result=New-Result $initial
Wait-AiwOperatorActivation $root $result ${function:Confirm-AiwLifecycleX86Window}
if(!(Test-AiwOperatorActivationPassed $result $true) -or $root.queries -ne 2 -or !(Test-AiwLifecycleX86 $result.activation.windowWow64Architecture)){
 throw 'Held x86 pair was not re-observed at the owned window before natural exit'
}
foreach($wrong in @(@{pair=[ushort[]](0,0x8664);birth=42},@{pair=[ushort[]](0x014c,0xaa64);birth=42},@{pair=[ushort[]](0x014c,0x8664);birth=43})) {
 $root=New-Activation $wrong.pair $wrong.birth
 $result=New-Result $initial
 Wait-AiwOperatorActivation $root $result ${function:Confirm-AiwLifecycleX86Window}
 if($result.activation.status -cne 'runtimeMismatch' -or $result.activation.operatorWindowObserved -or !$result.activation.error -or
    (Test-AiwOperatorActivationPassed $result $true) -or $root.queries -ne 1 -or
    $result.activation.windowWow64Architecture.processMachine -ne $wrong.pair[0] -or
    $result.activation.windowWow64Architecture.nativeMachine -ne $wrong.pair[1]){
  throw 'Mismatched architecture or held lifetime earned a visible-window pass or lost raw evidence'
 }
}
$root=New-Activation ([ushort[]](0x014c,0x8664)) 42
$root|Add-Member -Force ScriptMethod Wow64Machines {throw 'synthetic observation unavailable'}
$result=New-Result $initial
Wait-AiwOperatorActivation $root $result ${function:Confirm-AiwLifecycleX86Window}
if($result.activation.status -cne 'runtimeMismatch' -or $result.activation.operatorWindowObserved -or !(Test-AiwLifecycleX86 $initial) -or (Test-AiwOperatorActivationPassed $result $true)){
 throw 'Unavailable at-window architecture earned a pass'
}
'Exact held WOW64 pair and at-window lifetime/architecture refusal controls passed'
