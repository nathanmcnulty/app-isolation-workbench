#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ObserverRecords,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ObserverSha256,
    [Parameter(Mandatory)][string]$OperatorResult,
    [Parameter(Mandatory)][ValidatePattern('^S-1-[0-9]+(?:-[0-9]+)+$')][string]$OperatorSid,
    [Parameter(Mandatory)][ValidateRange(1, 2147483647)][int]$OperatorSessionId,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$CliSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$DriverSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceRevision
)

$ErrorActionPreference = 'Stop'

function Read-EvidenceText([string]$Path, [int]$MaxBytes, [string]$ExpectedHash) {
    $item = Get-Item -LiteralPath $Path
    if ($item -isnot [IO.FileInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected an ordinary evidence file'
    }
    $stream = [IO.File]::Open($item.FullName, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -eq 0 -or $stream.Length -gt $MaxBytes) { throw 'Evidence is outside its byte bound' }
        $bytes = [byte[]]::new([int]$stream.Length)
        $stream.ReadExactly($bytes, 0, $bytes.Length)
        if ($ExpectedHash -and [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -ine $ExpectedHash) {
            throw 'Observer evidence does not match the independent digest'
        }
        [Text.UTF8Encoding]::new($false, $true).GetString($bytes).TrimStart([char]0xfeff)
    } finally {
        $stream.Dispose()
    }
}

function Get-IntakeProcessWindow($Events, $Driver, [string]$UserSid, [int]$SessionId) {
    if ($Driver.intakeChecksPassed -ne $true -or $Driver.complete -ne $false -or
        $Driver.processObservation -cne 'requiresSeparateObserver' -or
        $Driver.observer.userSid -cne $UserSid -or $Driver.observer.administratorRoleEnabled -ne $false -or
        $Driver.cliToken.userSid -cne $UserSid -or $Driver.cliToken.isElevated -ne $false -or
        $Driver.cliToken.integrity.level -cne 'medium' -or $Driver.cliToken.tokenType -cne 'primary') {
        throw 'The retained driver result does not identify the expected limited operator context'
    }
    $roots = @($Driver.processControls.firstPid) + @($Driver.cliCommandPids) + @($Driver.processControls.lastPid)
    if ($roots.Count -ne 17 -or @($roots | Sort-Object -Unique).Count -ne 17 -or $roots -contains $null) {
        throw 'Expected 15 distinct intake roots bracketed by two distinct controls'
    }
    $observed = foreach ($rootPid in $roots) {
        $matches = @($Events | Where-Object {
            $_.pid -eq $rootPid -and $_.parentPid -eq $Driver.observer.processId -and
                $_.image -ieq 'aiw.exe' -and $_.userSid -ceq $UserSid -and $_.session -eq $SessionId
        })
        if ($matches.Count -ne 1) { throw "Missing or ambiguous CLI start for PID $rootPid" }
        $matches[0]
    }
    $first = $observed[0].fileTimeUtc
    $last = $observed[-1].fileTimeUtc
    if ($first -ge $last -or @($observed | Where-Object { $_.fileTimeUtc -lt $first -or $_.fileTimeUtc -gt $last }).Count) {
        throw 'Intake process starts fall outside their control window'
    }
    $window = @($Events | Where-Object { $_.fileTimeUtc -ge $first -and $_.fileTimeUtc -le $last })
    $forbidden = @('msiexec.exe', 'tool.exe', 'payload.exe', 'wsb.exe', 'vmwp.exe')
    $unexpected = @($window | Where-Object {
        $_.parentPid -in $roots -or $_.image -in $forbidden -or $_.image -like 'WindowsSandbox*'
    })
    [ordered]@{
        observedCliRoots = @($observed); windowEventCount = $window.Count; unexpectedStarts = $unexpected
    }
}

function Confirm-ObserverControl($Ready, $Capture) {
    $actual = $Capture.observer
    $prepared = $Ready.observer
    if ($Ready.schemaVersion -cne 'aiw.dev/intake-process-observation/v0alpha1' -or
        $Capture.schemaVersion -cne $Ready.schemaVersion -or $Ready.recordType -cne 'ready' -or
        $Capture.recordType -cne 'capture' -or $Capture.complete -ne $true -or
        $actual.subscriptionStopped -ne $true -or $Capture.processEventLoss -cne 'unmeasured' -or
        $Ready.durationSeconds -ne $Capture.durationSeconds -or
        $actual.pid -ne $prepared.pid -or $actual.userSid -cne $prepared.userSid -or
        $actual.sessionId -ne $prepared.sessionId -or $actual.control.pid -ne $prepared.control.pid -or
        $actual.controlEvent.fileTimeUtc -ne $prepared.controlEvent.fileTimeUtc -or
        @($Capture.events).Count -gt 10000) {
        throw 'Observer readiness and terminal capture disagree'
    }
    $matches = @($Capture.events | Where-Object {
        $_.pid -eq $actual.control.pid -and $_.parentPid -eq $actual.pid -and $_.image -ieq 'pwsh.exe' -and
            $_.userSid -ceq $actual.userSid -and $_.session -eq $actual.sessionId -and
            $_.fileTimeUtc -eq $actual.controlEvent.fileTimeUtc
    })
    if ($matches.Count -ne 1) { throw 'Missing or ambiguous inert control event in retained capture' }
    $matches[0]
}

if (!$IsWindows) { throw 'Intake correlation requires Windows' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )) { throw 'Run correlation in the limited review context' }
} finally {
    $identity.Dispose()
}

$lines = @((Read-EvidenceText $ObserverRecords 8MB $ObserverSha256) -split '\r?\n' | Where-Object { $_.Trim() })
if ($lines.Count -ne 2) { throw 'Expected a readiness record and a terminal capture record' }
$ready = $lines[0] | ConvertFrom-Json
$capture = $lines[1] | ConvertFrom-Json
$startup = Confirm-ObserverControl $ready $capture
$driver = Read-EvidenceText $OperatorResult 128KB | ConvertFrom-Json
if ($driver.cliSha256 -cne $CliSha256 -or $driver.driverSha256 -cne $DriverSha256 -or
    $driver.sourceRevision -cne $SourceRevision) { throw 'Operator result pins differ from the independent pins' }
$window = Get-IntakeProcessWindow $capture.events $driver $OperatorSid $OperatorSessionId
if ($window.observedCliRoots[0].fileTimeUtc -le $startup.fileTimeUtc) {
    throw 'The operator started before the inert observer control'
}
if ($window.unexpectedStarts.Count) { throw 'Unexpected process start in the intake window' }

[ordered]@{
    complete = $true; sourceRevision = $SourceRevision; cliSha256 = $CliSha256; driverSha256 = $DriverSha256
    observerSha256 = $ObserverSha256; processEventLoss = $capture.processEventLoss; observer = $capture.observer
    window = $window
} | ConvertTo-Json -Depth 16
