#Requires -Version 7.6
#Requires -PSEdition Core
<#
.SYNOPSIS
Prepare, run, or reopen a generic Ordinary/AppContainer development pair.
.DESCRIPTION
Run on the Sandbox host under the usual interactive operator account. Use one
job folder per scenario. Report reopens completed work without starting a guest.
Test uses AIW's native review prompt for new approvals; Start only runs a
previously approved lane. A failed application is a result, not a runner error.
Authenticated failed lanes include a failure summary with zero-based indexes.
Use ordinary/candidate IDs from the project (override the defaults if needed).
Use a new job folder for new preparation inputs. For saved work, use Report
or Start without preparation inputs, or Test without inputs to resume.
.EXAMPLE
./Invoke-AiwPair.ps1 -Action Test @job
In a local terminal, supply a splat with JobDirectory, Aiw, Project, Settings,
Source, Inputs, GuestAgent and GuestAgentSha256. Review and approve using AIW's
printed plan hash before each Start. The two modes use the same scenario.
.EXAMPLE
./Invoke-AiwPair.ps1 -Action Report -JobDirectory ./my-run -Aiw ./aiw.exe
Reopen without launching, even if only one lane has a retained result.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$JobDirectory,
    [Parameter(Mandatory)][string]$Aiw,
    [ValidateSet('Prepare','Test','Start','Report')][string]$Action='Prepare',
    [ValidateSet('Both','Ordinary','Candidate')][string]$Lane='Both',
    [string]$Project,
    [string]$Settings,
    [string]$OrdinaryId='ordinary',
    [string]$CandidateId='candidate',
    [string]$Source,
    [string]$Inputs,
    [string]$GuestAgent,
    [string]$GuestAgentSha256,
    [string]$Operator=([Security.Principal.WindowsIdentity]::GetCurrent().Name),
    [ValidateRange(1,3600)][int]$TimeoutSeconds=300
)
$ErrorActionPreference='Stop'
$job=[IO.Path]::GetFullPath($JobDirectory)
$lanes=if($Lane -eq 'Both'){@('ordinary','candidate')}else{@($Lane.ToLowerInvariant())}

# Reject new preparation inputs before either lane can prepare or Start.
# A saved lane also reserves the job when only its other lane was requested.
if($Action -in 'Prepare','Test'){
    $hasNewInputs=$false
    foreach($name in @('Project','Settings','Source','Inputs','GuestAgent','OrdinaryId','CandidateId','Operator')){
        if($PSBoundParameters.ContainsKey($name)){$hasNewInputs=$true;break}
    }
    if($hasNewInputs){
        foreach($name in @('ordinary','candidate')){
            if(Test-Path -LiteralPath (Join-Path $job "$name/review.json")){
                throw 'This job already has a saved lane. Use a new JobDirectory for new inputs, or omit preparation inputs to resume the saved run.'
            }
        }
    }
}
$script:Cli=(Get-Item -LiteralPath $Aiw).FullName

function Invoke-AiwJson([string[]]$Arguments) {
    $json=& $script:Cli @Arguments
    if($LASTEXITCODE -ne 0){throw "aiw $($Arguments[0]) $($Arguments[1]) exited $LASTEXITCODE."}
    ($json -join [Environment]::NewLine) | ConvertFrom-Json -ErrorAction Stop
}

function Write-NewJson([string]$Path,$Value) {
    # Keep the locator readable across a dropped terminal. Never replace an
    # existing locator. An interrupted preparation may need a new job folder.
    $temp="$Path.$([Guid]::NewGuid().ToString('N')).tmp"
    [IO.File]::WriteAllText($temp,($Value | ConvertTo-Json -Depth 40))
    [IO.File]::Move($temp,$Path)
}

function Get-Run([string]$Name,[bool]$PrepareIfMissing) {
    $folder=Join-Path $job $Name
    $reviewPath=Join-Path $folder review.json
    if(Test-Path -LiteralPath $reviewPath -PathType Leaf) {
        $review=Get-Content -LiteralPath $reviewPath -Raw | ConvertFrom-Json
    } elseif($PrepareIfMissing) {
        foreach($value in @($Project,$Settings,$Source,$Inputs,$GuestAgent)){
            if([string]::IsNullOrWhiteSpace($value)){throw 'New work needs Project, Settings, Source, Inputs and GuestAgent.'}
        }
        if($GuestAgentSha256 -cnotmatch '^[0-9a-f]{64}$'){throw 'New work needs the enrolled GuestAgentSha256.'}
        if(Test-Path -LiteralPath $folder){throw 'This lane has no saved review. Inspect its runs before retrying in a new job folder.'}
        $null=[IO.Directory]::CreateDirectory($folder)
        $runs=[IO.Directory]::CreateDirectory((Join-Path $folder runs)).FullName
        $laneSettings=Get-Content -LiteralPath $Settings -Raw | ConvertFrom-Json -AsHashtable
        $laneSettings['candidateId']=if($Name -eq 'ordinary'){$OrdinaryId}else{$CandidateId}
        $laneSettingsPath=Join-Path $folder settings.json
        Write-NewJson $laneSettingsPath $laneSettings
        $review=Invoke-AiwJson @('application','prepare-assessment','--project',(Get-Item -LiteralPath $Project).FullName,'--settings',$laneSettingsPath,'--source',(Get-Item -LiteralPath $Source).FullName,'--inputs',(Get-Item -LiteralPath $Inputs).FullName,'--guest-agent',(Get-Item -LiteralPath $GuestAgent).FullName,'--guest-agent-sha256',$GuestAgentSha256,'--evidence-parent',$runs,'--operator',$Operator)
        Write-NewJson $reviewPath $review
    } else { return }
    $run=$review.run
    if($run.planSha256 -cnotmatch '^[0-9a-f]{64}$' -or $run.runId -notmatch '^assessment-[0-9]+$' -or $review.proposedApproval.planHash -cne $run.planSha256 -or $review.proposedApproval.runId -cne $run.runId){
        throw 'Saved run and review do not agree.'
    }
    $prefix=[IO.Path]::GetFullPath((Join-Path $folder runs))+[IO.Path]::DirectorySeparatorChar
    foreach($path in @($run.workspace,$run.projectPath)){
        if(![IO.Path]::IsPathFullyQualified($path) -or ![IO.Path]::GetFullPath($path).StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){
            throw 'Saved run points outside this job lane.'
        }
    }
    $review
}

function Add-ReportFacts($Row,$Report) {
    $Row.evidence=$Report.evidenceStatus
    $Row.workflow=$Report.evidence.workflowStatus
    $Row.cleanup=$Report.recordedCleanupVerified
    $Row.receiptSha256=$Report.receiptSha256
    $Row.exitCodes=@($Report.evidence.steps|Where-Object {$null -ne $_.exitCode}|ForEach-Object exitCode)
    if($Row.evidence -ceq 'authenticatedLocalStart' -and $Row.workflow -ceq 'failed'){
        # Describe the same recorded failure as the desktop, without exporting
        # command output, paths or guessing a cause from the runner exit code.
        $step=$Report.evidence.steps | Where-Object status -CEQ 'failed' | Sort-Object index | Select-Object -First 1
        $assertion=$Report.evidence.assertions | Where-Object status -CEQ 'failed' | Sort-Object index | Select-Object -First 1
        $launches=@($Report.evidence.steps | Where-Object kind -CEQ 'launch')
        $failure=[ordered]@{}
        if($step){$failure.step=[ordered]@{index=$step.index;kind=$step.kind}}
        if($assertion){$failure.assertionIndex=$assertion.index}
        if($launches.Count -eq 1){
            if($launches[0].timedOut -eq $true){$failure.timedOut=$true}
            if($null -ne $launches[0].exitCode){$failure.exitCode=$launches[0].exitCode}
        }
        if($failure.Count){$Row.failure=$failure}
    }
}
function Compare-Runs($Baseline,$Candidate) {
    Invoke-AiwJson @('application','compare-assessments','--baseline-workspace',$Baseline.workspace,'--baseline-run-id',$Baseline.runId,'--candidate-workspace',$Candidate.workspace,'--candidate-run-id',$Candidate.runId)
}

$comparisonProblem=$null
if($Action -eq 'Report' -and $Lane -eq 'Both'){
    try {
        $b=(Get-Run 'ordinary' $false).run
        $c=(Get-Run 'candidate' $false).run
        if($b -and $c){
            $cmp=Compare-Runs $b $c
            $pairRows=@(
                $row=[ordered]@{lane='ordinary';runId=$b.runId;planSha256=$b.planSha256}
                Add-ReportFacts $row $cmp.baseline
                $row
                $row=[ordered]@{lane='candidate';runId=$c.runId;planSha256=$c.planSha256}
                Add-ReportFacts $row $cmp.candidate
                $row
            )
            [ordered]@{action=$Action;job=$job;lanes=$pairRows;comparable=$cmp.comparable;comparisonNotes=$cmp.gaps} | ConvertTo-Json -Depth 8
            return
        }
    } catch {
        # Still try each lane independently; a broken candidate must not hide
        # useful baseline results.
        $comparisonProblem=$_.Exception.Message
    }
}

$rows=[Collections.Generic.List[object]]::new()
$finished=@{}
foreach($name in $lanes) {
    $row=[ordered]@{lane=$name;state='notPrepared'}
    $rows.Add($row)
    try {
        $review=Get-Run $name ($Action -in 'Prepare','Test')
        if(!$review){continue}
        $run=$review.run
        $row.runId=$run.runId
        $row.planSha256=$run.planSha256
        $common=@('--root',$run.workspace,'--run-id',$run.runId)
        $state=Invoke-AiwJson (@('run','status')+$common)
        $row.state=$state.core.status
        if($state.runId -cne $run.runId -or ($row.state -eq 'pendingApproval' -and $state.core.planHash -cne $run.planSha256)){
            throw 'Persisted run differs from saved review.'
        }
        if($Action -eq 'Prepare'){continue}
        if($Action -eq 'Test' -and $row.state -eq 'pendingApproval'){
            if([Console]::IsInputRedirected -or [Console]::IsOutputRedirected){
                throw 'Native review needs a terminal. Prepare and review the plan before using Start.'
            }
            # Native AIW shows the plan and requires the typed plan hash.
            & $script:Cli run review-approval @common --approved-by $review.proposedApproval.approvedBy --approved-at ([DateTimeOffset]::UtcNow.ToString('o'))
            if($LASTEXITCODE -ne 0){throw 'Native review did not approve this plan.'}
            $state=Invoke-AiwJson (@('run','status')+$common)
            $row.state=$state.core.status
        }
        if($Action -in 'Start','Test' -and $row.state -eq 'ready'){
            if($state.core.approval.planHash -cne $run.planSha256 -or $state.core.approval.runId -cne $run.runId -or $state.windowsSandbox.status -cne 'none'){throw 'Not a fresh approved Sandbox run.'}
            if($GuestAgentSha256 -cnotmatch '^[0-9a-f]{64}$' -or $GuestAgentSha256 -cne $run.agentSha256){throw 'Start needs the independently enrolled GuestAgentSha256.'}
            $row.startExit=& {
                # A caller's strict native-error preference must not skip a
                # verified report when AIW returns a nonzero Start result.
                $PSNativeCommandUseErrorActionPreference=$false
                & $script:Cli run start @common --project $run.projectPath --guest-agent-sha256 $GuestAgentSha256 --timeout-seconds $TimeoutSeconds | Out-Host
                $LASTEXITCODE
            }
            # Even a nonzero Start may have useful persisted evidence.
            $state=Invoke-AiwJson (@('run','status')+$common)
            $row.state=$state.core.status
        } elseif($Action -eq 'Start' -and $row.state -eq 'pendingApproval'){
            $row.next='Approve this plan with native AIW before Start.'
        }
        $report=Invoke-AiwJson @('application','report-assessment','--workspace',$run.workspace,'--run-id',$run.runId)
        Add-ReportFacts $row $report
        if($report.evidenceStatus -eq 'authenticatedLocalStart'){$finished[$name]=$run}
    } catch {
        $row.problem=$_.Exception.Message
    }
}
$result=[ordered]@{action=$Action;job=$job;lanes=@($rows.ToArray())}
if($finished.ContainsKey('ordinary') -and $finished.ContainsKey('candidate')){
    try {
        $b=$finished.ordinary; $c=$finished.candidate
        $cmp=Compare-Runs $b $c
        $result.comparable=$cmp.comparable
        $result.comparisonNotes=$cmp.gaps
    } catch { $result.comparisonProblem=$_.Exception.Message }
}
if($comparisonProblem -and !$result.Contains('comparable')){$result.comparisonProblem=$comparisonProblem}
$result | ConvertTo-Json -Depth 8
if($rows.Where({$_.Contains('problem')}).Count -or $result.Contains('comparisonProblem')){exit 1}
