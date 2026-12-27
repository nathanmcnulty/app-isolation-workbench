#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$true
$parent=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporary=Join-Path $parent ('aiw-pair-test-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $temporary
try {
    $runId='assessment-123'
    $hash='a'*64
    $job=Join-Path $temporary job
    $lane=Join-Path $job ordinary
    $workspace=Join-Path $lane 'runs\assessment-123'
    $null=New-Item -ItemType Directory -Path $workspace -Force
    $review=@{
        run=@{runId=$runId;planSha256=$hash;agentSha256=$hash;workspace=$workspace;projectPath=(Join-Path $workspace 'project.yaml')}
        proposedApproval=@{planHash=$hash;runId=$runId}
    }
    $review | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $lane 'review.json')
    $stub=Join-Path $temporary 'aiw.cmd'
    @'
@echo off
"%~dp0pwsh-path.cmd" %*
'@ | Set-Content -LiteralPath $stub -Encoding ascii
    # Use the same PowerShell executable, regardless of which copy is on PATH.
    $shell=(Get-Process -Id $PID).Path
    ('@"{0}" -NoProfile -File "%~dp0fake.ps1" %*' -f $shell) | Set-Content -LiteralPath (Join-Path $temporary 'pwsh-path.cmd')
    @'
$stateFile=Join-Path $PSScriptRoot started
Add-Content -LiteralPath (Join-Path $PSScriptRoot calls) -Value "$($args[0]) $($args[1])"
$run='assessment-123'
$hash='a'*64
switch ("$($args[0]) $($args[1])"){
  'run status' {
    $state=if(Test-Path -LiteralPath $stateFile){'completed'}else{'ready'}
    @{runId=$run;core=@{status=$state;approval=@{planHash=$hash;runId=$run}};windowsSandbox=@{status='none'}} | ConvertTo-Json -Depth 5 -Compress
    exit 0
  }
  'run start' {
    Add-Content -LiteralPath $stateFile -Value invoked
    exit 17
  }
  'application report-assessment' {
    $trusted=!(Test-Path -LiteralPath (Join-Path $PSScriptRoot untrusted))
    $evidenceStatus=if($trusted){'authenticatedLocalStart'}else{'unavailable'}
    @{evidenceStatus=$evidenceStatus;recordedCleanupVerified=$trusted;receiptSha256=$hash;evidence=@{
        workflowStatus='failed'
        steps=@(@{index=9;kind='expectExitCode';status='failed'},@{index=1;kind='launch';status='passed';exitCode=2},@{index=3;kind='expectExitCode';status='failed';output='DO-NOT-EXPOSE'})
        assertions=@(@{index=4;status='failed'},@{index=0;status='failed'})
    }} | ConvertTo-Json -Depth 7 -Compress
    exit 0
  }
  default { exit 99 }
}
'@ | Set-Content -LiteralPath (Join-Path $temporary 'fake.ps1')
    $runner=Join-Path $PSScriptRoot 'Invoke-AiwPair.ps1'
    $arguments=@{Aiw=$stub;JobDirectory=$job;Lane='Ordinary';GuestAgentSha256=$hash}
    foreach($savedName in @('ordinary','candidate')){
        $mixedJob=Join-Path $temporary "saved-$savedName"
        $saved=Join-Path $mixedJob $savedName
        $missing=if($savedName -eq 'ordinary'){'candidate'}else{'ordinary'}
        $null=New-Item -ItemType Directory -Path $saved -Force
        $savedWorkspace=Join-Path $saved 'runs\assessment-123'
        $null=New-Item -ItemType Directory -Path $savedWorkspace -Force
        @{
            run=@{runId=$runId;planSha256=$hash;agentSha256=$hash;workspace=$savedWorkspace;projectPath=(Join-Path $savedWorkspace 'project.yaml')}
            proposedApproval=@{planHash=$hash;runId=$runId}
        } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $saved 'review.json')
        $newInputs=@{Project=$stub;Settings=(Join-Path $saved 'review.json');Source=$stub;Inputs=$temporary;GuestAgent=$stub;GuestAgentSha256=$hash}
        foreach($action in @('Prepare','Test')){
            # A single lane must not mix new work into its old sibling's job either.
            foreach($requested in @('Both',$missing)){
                $problem=$null
                try {
                    & $runner -Aiw $stub -JobDirectory $mixedJob -Lane $requested -Action $action @newInputs | Out-Null
                } catch { $problem=$_.Exception.Message }
                if($problem -notlike '*Use a new JobDirectory for new inputs*' -or
                   (Test-Path -LiteralPath (Join-Path $mixedJob $missing)) -or
                   (Test-Path -LiteralPath (Join-Path $temporary calls))){
                    throw "Mixed-lane $action ($requested; saved $savedName) acted before refusing new inputs."
                }
            }
        }
    }
    $start=& $runner @arguments -Action Start | ConvertFrom-Json
    $run=$start.lanes[0]
    if($run.problem -or $run.startExit -ne 17 -or $run.state -ne 'completed' -or $run.workflow -ne 'failed' -or $run.receiptSha256 -cne $hash -or !$run.cleanup){
        throw 'A failed Start did not retain exit code and authenticated evidence.'
    }
    if($run.failure.step.index -ne 3 -or $run.failure.step.kind -cne 'expectExitCode' -or $run.failure.assertionIndex -ne 0 -or $run.failure.exitCode -ne 2){
        throw 'The recorded workflow failure was not summarized accurately.'
    }
    $raw=& $runner @arguments -Action Report
    $report=$raw | ConvertFrom-Json
    if($raw -match 'DO-NOT-EXPOSE' -or $report.lanes[0].failure.step.index -ne 3 -or @(Get-Content -LiteralPath (Join-Path $temporary started)).Count -ne 1){
        throw 'Read-only reopen lost evidence, leaked output, or launched again.'
    }
    $null=New-Item -ItemType File -Path (Join-Path $temporary untrusted)
    $report=& $runner @arguments -Action Report | ConvertFrom-Json
    if($null -ne $report.lanes[0].failure){throw 'Unauthenticated evidence produced a failure summary.'}
    'AIW pair runner: mixed-lane preflight, strict Start, retained failure, and reopen passed.'
} finally {
    $checked=(Resolve-Path -LiteralPath $temporary).ProviderPath
    if($checked -cne $temporary -or [IO.Path]::GetDirectoryName($checked) -cne $parent.TrimEnd('\') -or ((Get-Item -LiteralPath $checked).Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Unexpected test scratch path; leave it untouched.'
    }
    Remove-Item -LiteralPath $checked -Recurse -Force
}
