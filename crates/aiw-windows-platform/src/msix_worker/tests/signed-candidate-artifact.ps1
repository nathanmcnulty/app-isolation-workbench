#Requires -Version 7.6
#Requires -PSEdition Core
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest

# Compile exactly the production fixed native helper, with a test-only
# facade for an owned scratch LocalState. No package registration/activation.
$worker=Split-Path -Parent $PSScriptRoot
$native=(Get-Content -LiteralPath (Join-Path (Split-Path -Parent $worker) 'research_msix_native.cs') -Raw).Split('// Research-only fixed launch')[0]
$activation=(Get-Content -LiteralPath (Join-Path $worker 'packaged-activation.cs') | Where-Object { $_ -cnotmatch '^using ' }) -join "`n"
$facade=@'
public static class AiwArtifactScratchTest {
 public static AiwPackageLocalArtifact Prepare(string local,string inputPath,string inputLeaf,long inputSize,string inputHash,string outputLeaf,long outputSize,string outputHash) {
  return AiwPackageLocalArtifact.PrepareInLocalState(local,inputPath,inputLeaf,inputSize,inputHash,outputLeaf,outputSize,outputHash);
 }
 public static AiwPackageLocalArtifact.StateSnapshot ObserveState(string local,string scope) {
  return AiwPackageLocalArtifact.ObserveStateInLocalState(local,scope);
 }

}
'@
Add-Type -TypeDefinition ($native+"`n"+$activation+"`n"+$facade)
function HashBytes([byte[]]$Bytes){[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()}
function Assert-Fails([scriptblock]$Action){
 $failed=$false
 try{& $Action}catch{$failed=$true}
 if(!$failed){throw 'Expected artifact refusal'}
}
$temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$root=Join-Path $temp ('aiw-signed-artifact-native-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($root)
$inputPath=Join-Path $root 'operator-input.bin'
$candidatePath=Join-Path $root 'operator-output-candidate.bin'
$sourceBytes=[byte[]](65,73,87,0)
$expected=[byte[]](1,2,3,4,5)
$inputHash=HashBytes $sourceBytes
$outputHash=HashBytes $expected
[IO.File]::WriteAllBytes($inputPath,$sourceBytes)
function New-LocalState([string]$Name){$path=Join-Path $root $Name;$null=[IO.Directory]::CreateDirectory($path);$path}
function Prepare($Local,[string]$Leaf='result.bin',[long]$Size=$expected.Length,[string]$Hash=$outputHash){
 [AiwArtifactScratchTest]::Prepare($Local,$inputPath,'source.bin',$sourceBytes.Length,$inputHash,$Leaf,$Size,$Hash)
}

try {
 $local=New-LocalState 'LocalState'
 $scope=Prepare $local
 try {
  if($scope.Path -cne (Join-Path $local 'AIW\Scenario') -or (HashBytes ([IO.File]::ReadAllBytes((Join-Path $scope.Path 'source.bin')))) -cne $inputHash){throw 'Reviewed input was not staged exactly'}
  $scope.VerifyInitial()
  Assert-Fails {$null=$scope.ObserveOutput()}
  $output=Join-Path $scope.Path 'result.bin'
  [IO.File]::WriteAllBytes($output,[byte[]](1,2))
  Assert-Fails {$null=$scope.ObserveOutput()}
  Assert-Fails {$scope.VerifyInitial()}
  [IO.File]::WriteAllBytes($output,[byte[]](1,2,3,4,6))
  Assert-Fails {$null=$scope.ObserveOutput()}
  [IO.File]::WriteAllBytes($output,$expected)
  [IO.File]::WriteAllText($output+':unexpected','named stream')
  Assert-Fails {$null=$scope.ObserveOutput()}
  Remove-Item -LiteralPath $output -Stream unexpected
  $outside=Join-Path $root 'linked.bin'
  [IO.File]::WriteAllBytes($outside,$expected)
  [IO.File]::Delete($output)
  $null=New-Item -ItemType HardLink -Path $output -Value $outside
  Assert-Fails {$null=$scope.ObserveOutput()}
  [IO.File]::Delete($output)
  [IO.File]::WriteAllBytes($output,$expected)
  Assert-Fails {[IO.Directory]::Move($scope.Path,(Join-Path $local 'renamed'))}
  $bytes=$scope.ObserveOutput()
  if((HashBytes $bytes) -cne $outputHash){throw 'Matching output was not observed'}
 }finally{$scope.Dispose()}
 Assert-Fails {$null=Prepare $local}
 # A matching reference is never written to the handoff candidate until
 # the caller has explicitly observed success; the Rust reservation must exist.
 Assert-Fails {[AiwPackageLocalArtifact]::PublishCandidate($candidatePath,$bytes,$bytes.Length,$outputHash)}
 [IO.File]::WriteAllBytes($candidatePath,[byte[]]@())
 $lease=[IO.File]::Open($candidatePath,'Open','ReadWrite','ReadWrite')
 try {
  Assert-Fails {[AiwPackageLocalArtifact]::PublishCandidate($candidatePath,[byte[]](4,3,2,1,0),$bytes.Length,$outputHash)}
  if($lease.Length -ne 0){throw 'Mismatching output changed the empty reserved candidate'}
  [AiwPackageLocalArtifact]::PublishCandidate($candidatePath,$bytes,$bytes.Length,$outputHash)
  $actual=[byte[]]::new($bytes.Length);$lease.Position=0;$lease.ReadExactly($actual)
  if($lease.Length -ne $bytes.Length -or (HashBytes $actual) -cne $outputHash){throw 'Existing held candidate was not written exactly'}
  Assert-Fails {[AiwPackageLocalArtifact]::PublishCandidate($candidatePath,$bytes,$bytes.Length,$outputHash)}
 }finally{$lease.Dispose()}
 $none=New-LocalState 'LocalState-none'
 $empty=[byte[]]@();$emptyHash=HashBytes $empty
 $scope=[AiwArtifactScratchTest]::Prepare($none,$null,$null,0,$null,'empty.bin',0,$emptyHash)
 try {
  $scope.VerifyInitial()
  [IO.File]::WriteAllBytes((Join-Path $scope.Path 'empty.bin'),$empty)
  if($scope.ObserveOutput().Length -ne 0){throw 'Exact empty output differs'}
 }finally{$scope.Dispose()}
 Assert-Fails {$null=Prepare (New-LocalState 'LocalState-over') 'result.bin' 16777216}
 Assert-Fails {$null=Prepare (New-LocalState 'LocalState-unsafe') 'outside:stream'}
 $badLocal=New-LocalState 'LocalState-wrong-input'
 [IO.File]::WriteAllBytes($inputPath,[byte[]](0,1,2,3))
 Assert-Fails {$null=Prepare $badLocal}
 [IO.File]::WriteAllBytes($inputPath,$sourceBytes)
 $junction=Join-Path $root 'LocalState-junction'
 $target=New-LocalState 'LocalState-target'
 $null=New-Item -ItemType Junction -Path $junction -Value $target
 try {
  Assert-Fails {$null=Prepare $junction}
  if([IO.Directory]::Exists((Join-Path $target 'AIW'))){throw 'Junction target was mutated'}
 }finally{[IO.Directory]::Delete($junction)}
 # Snapshot tests use a test-only facade rooted in the owned scratch LocalState.
 # No package registration, arbitrary production path, or app launch is needed.
 $stateRoot=New-LocalState 'LocalState-observation'
 function Observe([string]$Path='settings'){[AiwArtifactScratchTest]::ObserveState($stateRoot,$Path)}
 function Assert-State([string]$Expected,$Actual,[int]$Count=0){
  if($Actual.status -cne $Expected -or $null -eq $Actual.files -or $Actual.files.Length -ne $Count){throw "Unexpected bounded state: $($Actual.status), $($Actual.files.Length) files"}
 }
 Assert-State 'absent' (Observe)
 Assert-State 'absent' (Observe 'settings/nested')
 foreach($invalid in @('../outside','settings\outside','settings//nested',' settings','settings/CON','settings/','C:/temp','settings./nested','a/b/c/d/e/f/g/h/i')){
  Assert-State 'unavailable' (Observe $invalid)
 }
 if([IO.Directory]::Exists((Join-Path $stateRoot 'settings'))){throw 'Read-only observation created an absent scope'}
 $stateDir=Join-Path $stateRoot 'settings'
 $null=[IO.Directory]::CreateDirectory($stateDir)
 Assert-State 'complete' (Observe)
 $nested=Join-Path $stateDir 'nested'
 $null=[IO.Directory]::CreateDirectory($nested)
 $config=Join-Path $nested 'config.bin'
 [IO.File]::WriteAllBytes($config,$expected)
 $zero=Join-Path $stateDir 'zero.bin'
 [IO.File]::WriteAllBytes($zero,[byte[]]@())
 $first=Observe
 Assert-State 'complete' $first 2
 if($first.files[0].relativePath -cne 'nested/config.bin' -or $first.files[0].sizeBytes -ne $expected.Length -or $first.files[0].sha256 -cne $outputHash -or $first.files[1].relativePath -cne 'zero.bin' -or $first.files[1].sizeBytes -ne 0 -or $first.files[1].sha256 -cne $emptyHash){throw 'Scoped state identity differs'}
 [IO.File]::WriteAllText($config+':extra','named stream')
 Assert-State 'unavailable' (Observe)
 Remove-Item -LiteralPath $config -Stream extra
 $link=Join-Path $nested 'alias.bin'
 $null=New-Item -ItemType HardLink -Path $link -Value $config
 try{Assert-State 'unavailable' (Observe)}finally{[IO.File]::Delete($link)}
 $junction=Join-Path $stateDir 'unsafe'
 $null=New-Item -ItemType Junction -Path $junction -Value $target
 try{Assert-State 'unavailable' (Observe); Assert-State 'unavailable' (Observe 'settings/unsafe')}finally{[IO.Directory]::Delete($junction)}
 $oversize=Join-Path $stateDir 'oversize.bin'
 $stream=[IO.File]::Open($oversize,[IO.FileMode]::CreateNew)
 try{$stream.SetLength(16MB+1)}finally{$stream.Dispose()}
 try{Assert-State 'unavailable' (Observe)}finally{[IO.File]::Delete($oversize)}
 $many=Join-Path $stateRoot 'many'
 $null=[IO.Directory]::CreateDirectory($many)
 foreach($i in 1..65){[IO.File]::WriteAllBytes((Join-Path $many "$i.bin"),[byte[]]@())}
 Assert-State 'unavailable' (Observe 'many')
 Assert-State 'complete' (Observe) 2
 'Signed MSIX read-only package-local bounded state snapshots passed'

 'Signed MSIX package-local held path, exact input/absence/missing/mismatch/stream/link/rename/empty/limit/alias controls and reserved candidate passed'
}finally{
 $full=[IO.Path]::GetFullPath($root)
 if(!$full.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase) -or (Split-Path -Leaf $full) -cnotmatch '^aiw-signed-artifact-native-[0-9a-f]{32}$'){throw 'Unexpected owned scratch root'}
 [IO.Directory]::Delete($full,$true)
}
