#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$research = Split-Path -Parent $PSScriptRoot
$observer = Join-Path $research 'observe-intake-acceptance.ps1'
$correlator = Join-Path $research 'correlate-intake-processes.ps1'
$tokens = $null
$errors = $null
$captureAst = [Management.Automation.Language.Parser]::ParseFile($observer, [ref]$tokens, [ref]$errors)
if ($errors) { throw ($errors | Out-String) }
$parameters = $captureAst.ParamBlock.Parameters.Name.VariablePath.UserPath
if (($parameters -join '|') -cne 'DurationSeconds') { throw 'The privileged observer accepts only a duration' }
$fileCommands = $captureAst.FindAll({
    param($node)
    $node -is [Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -match '^(Get-Content|Set-Content|Out-File|Get-Item|New-Item|Copy-Item|Remove-Item)$'
}, $true)
$fileTypes = $captureAst.FindAll({
    param($node)
    $node -is [Management.Automation.Language.TypeExpressionAst] -and
        $node.TypeName.FullName -match '^(System\.)?IO\.(File|Directory|FileStream|StreamWriter)$'
}, $true)
if ($fileCommands.Count -or $fileTypes.Count) { throw 'The privileged observer accesses an evidence path' }

$readAst = [Management.Automation.Language.Parser]::ParseFile($correlator, [ref]$tokens, [ref]$errors)
if ($errors) { throw ($errors | Out-String) }
foreach ($helper in 'Read-EvidenceText', 'Get-IntakeProcessWindow', 'Confirm-ObserverControl') {
    $node = $readAst.Find({
        param($candidate)
        $candidate -is [Management.Automation.Language.FunctionDefinitionAst] -and $candidate.Name -ceq $helper
    }, $false)
    . ([scriptblock]::Create($node.Extent.Text))
}

$scratch = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "aiw-observer-boundary-$([guid]::NewGuid())")).FullName
$sentinel = Join-Path $scratch 'separate-observer-result.json'
$records = Join-Path $scratch 'trusted.stdout.jsonl'
try {
    [IO.File]::WriteAllText($sentinel, 'operator-owned inert file')
    try {
        & $observer -EvidenceParent $scratch
        throw 'The observer accepted an operator-controlled destination'
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NamedParameterNotFound*') { throw }
    }
    if ([IO.File]::ReadAllText($sentinel) -cne 'operator-owned inert file' -or
        @(Get-ChildItem -LiteralPath $scratch -Force).Count -ne 1) {
        throw 'The observer changed the operator directory'
    }

    $observerSid = 'S-1-5-18'
    $operatorSid = 'S-1-5-21-11-22-33-1001'
    $schema = 'aiw.dev/intake-process-observation/v0alpha1'
    $control = @{ pid = 101; parentPid = 100; image = 'pwsh.exe'; userSid = $observerSid; session = 0; fileTimeUtc = 1000 }
    $context = @{ pid = 100; userSid = $observerSid; sessionId = 0; control = @{ pid = 101 }; controlEvent = $control }
    $ready = @{ schemaVersion = $schema; recordType = 'ready'; durationSeconds = 30; observer = $context }
    $finished = $context.Clone()
    $finished.subscriptionStopped = $true
    $events = @($control) + @(200..216 | ForEach-Object {
        @{ pid = $_; parentPid = 150; image = 'aiw.exe'; userSid = $operatorSid; session = 1; fileTimeUtc = 2000 + $_ }
    })
    $capture = @{ schemaVersion = $schema; recordType = 'capture'; durationSeconds = 30; complete = $true
        processEventLoss = 'unmeasured'; observer = $finished; events = $events }
    $driver = @{ intakeChecksPassed = $true; complete = $false; processObservation = 'requiresSeparateObserver'
        observer = @{ processId = 150; userSid = $operatorSid; administratorRoleEnabled = $false }
        cliToken = @{ userSid = $operatorSid; isElevated = $false; tokenType = 'primary'; integrity = @{ level = 'medium' } }
        processControls = @{ firstPid = 200; lastPid = 216 }; cliCommandPids = @(201..215) }

    $json = ($ready | ConvertTo-Json -Depth 12 -Compress) + [Environment]::NewLine +
        ($capture | ConvertTo-Json -Depth 12 -Compress)
    [IO.File]::WriteAllText($records, $json)
    $hash = (Get-FileHash -LiteralPath $records).Hash
    if ((Read-EvidenceText $records 8MB $hash) -cne $json -or
        (Confirm-ObserverControl $ready $capture).pid -ne $control.pid) {
        throw 'The inert trusted capture failed admission'
    }
    $window = Get-IntakeProcessWindow $events $driver $operatorSid 1
    if ($window.observedCliRoots.Count -ne 17 -or $window.unexpectedStarts.Count) { throw 'The inert window failed correlation' }

    $withoutSentinel = @($events | Where-Object pid -NE 216)
    try {
        $null = Get-IntakeProcessWindow $withoutSentinel $driver $operatorSid 1
        throw 'The correlator accepted a missing closing sentinel'
    } catch {
        if ($_.Exception.Message -notlike 'Missing or ambiguous CLI start for PID *') { throw }
    }
    $child = @{ pid = 300; parentPid = 201; image = 'unexpected.exe'; fileTimeUtc = 2202 }
    $unexpected = Get-IntakeProcessWindow ($events + @($child)) $driver $operatorSid 1
    if ($unexpected.unexpectedStarts.Count -ne 1 -or $unexpected.unexpectedStarts[0].pid -ne 300) {
        throw 'The correlator did not detect the unexpected child'
    }
    [IO.File]::AppendAllText($records, [Environment]::NewLine)
    try {
        $null = Read-EvidenceText $records 8MB $hash
        throw 'The correlator accepted changed trusted stdout'
    } catch {
        if ($_.Exception.Message -cne 'Observer evidence does not match the independent digest') { throw }
    }
    '{"passed":true,"operatorDestinationRejected":true,"operatorFileUntouched":true,"correlatedRoots":17,"missingSentinelRejected":true,"unexpectedChildDetected":true,"changedCaptureDigestRejected":true}'
} finally {
    foreach ($path in $sentinel, $records) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    }
    [IO.Directory]::Delete($scratch)
}
