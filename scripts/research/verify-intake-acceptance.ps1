#Requires -Version 7.6
#Requires -PSEdition Core
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Cli,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$CliSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceRevision,
    [Parameter(Mandatory)][string]$Msi,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$MsiSha256,
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExeSha256,
    [Parameter(Mandatory)][string]$EvidenceParent,
    [switch]$SeparateObserver
)

$ErrorActionPreference = 'Stop'

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Get-PinnedFile([string]$Path, [string]$Hash, [string]$Leaf) {
    $item = Get-Item -LiteralPath $Path
    if ($item -isnot [IO.FileInfo] -or $item.Name -ine $Leaf -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-Sha256 $item.FullName) -ine $Hash) {
        throw "File identity does not match the pin for $Leaf"
    }
    $item.FullName
}

function Write-Evidence([string]$Name, $Value) {
    ConvertTo-Json -InputObject $Value -Depth 32 |
        Set-Content -LiteralPath (Join-Path $root "$Name.json") -Encoding utf8NoBOM
}

function Test-JsonEquality($Left, $Right) {
    $null -ne $Left -and $null -ne $Right -and
        (ConvertTo-Json -InputObject $Left -Depth 32 -Compress) -ceq
        (ConvertTo-Json -InputObject $Right -Depth 32 -Compress)
}

function Stop-OwnedCli([Diagnostics.Process]$Process) {
    $result = [ordered]@{ joined = $false; killRequested = $true }
    try {
        $Process.Kill()
    } catch {
        $result.killError = $_.Exception.Message
    }
    try {
        $result.joined = $Process.WaitForExit(5000)
        if ($result.joined) { $result.exitCode = $Process.ExitCode }
    } catch {
        $result.joinError = $_.Exception.Message
    }
    $result
}

function Invoke-IntakeCli([string]$Name, [string[]]$Arguments) {
    $start = [Diagnostics.ProcessStartInfo]::new($cliPath)
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $start.WorkingDirectory = $root
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }

    $image = [IO.File]::Open($cliPath, 'Open', 'Read', 'Read')
    $process = $null
    try {
        $heldHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($image))
        if ($heldHash -ine $CliSha256) { throw 'AIW image changed before command start' }
        $process = [Diagnostics.Process]::Start($start)
        # Keep the original process handle attached to the Process until its final join.
        $null = $process.SafeHandle
        $invocation = [ordered]@{ pid = $process.Id; arguments = $Arguments; exitCode = $null }
        Write-Evidence "$Name-command" $invocation
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(30000)) {
            throw "$Name timed out"
        }
        $invocation.exitCode = $process.ExitCode
        Write-Evidence "$Name-command" $invocation
        if (![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), 5000)) {
            throw "$Name output did not close"
        }
        $outputExtension = if ($Arguments[0] -eq '--version') { 'txt' } else { 'json' }
        $outputPath = Join-Path $root "$Name.stdout.$outputExtension"
        [IO.File]::WriteAllText($outputPath, $stdout.Result)
        [IO.File]::WriteAllText((Join-Path $root "$Name.stderr"), $stderr.Result)
        if ($process.ExitCode -ne 0 -or $stderr.Result.Length -ne 0) { throw "$Name failed; see $root" }
        [pscustomobject]@{ Pid = $process.Id; Path = $outputPath; Text = $stdout.Result }
    } catch {
        $failure = $_
        if ($null -ne $process) {
            $cleanup = Stop-OwnedCli $process
            $failure.Exception.Data['AiwOwnedCliCleanup'] = $cleanup
            try {
                Write-Evidence "$Name-cleanup" $cleanup
            } catch {
                $failure.Exception.Data['AiwOwnedCliCleanupEvidenceError'] = $_.Exception.Message
            }
        }
        throw $failure
    } finally {
        if ($null -ne $process) { $process.Dispose() }
        $image.Dispose()
    }
}

function Read-StartEvents {
    foreach ($event in @(Get-Event -SourceIdentifier $subscription -ErrorAction SilentlyContinue)) {
        $record = $event.SourceEventArgs.NewEvent
        if ($starts.Count -ge 10000) { throw 'Process start observation exceeded its event bound' }
        $sid = if ($record.Sid.Length -gt 0) {
            [Security.Principal.SecurityIdentifier]::new([byte[]]$record.Sid, 0).Value
        }
        $starts.Add([ordered]@{
            pid = [int]$record.ProcessID
            parentPid = [int]$record.ParentProcessID
            image = [string]$record.ProcessName
            sessionId = [int]$record.SessionID
            fileTimeUtc = [long]$record.TIME_CREATED
            userSid = $sid
        })
        Remove-Event -EventIdentifier $event.EventIdentifier
    }
}

function Wait-RootStart([int]$ProcessId) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        Read-StartEvents
        $matches = @($starts | Where-Object { $_.pid -eq $ProcessId -and $_.parentPid -eq $PID })
        if ($matches.Count -eq 1 -and $matches[0].image -ieq 'aiw.exe' -and
            $matches[0].userSid -ceq $ownerSid) { return $matches[0] }
        Start-Sleep -Milliseconds 100
    } while ($timer.ElapsedMilliseconds -lt 5000)
    throw "Missing or ambiguous AIW root process start for PID $ProcessId"
}

function Invoke-ObservedJson([string]$Name, [string[]]$Arguments) {
    $result = Invoke-IntakeCli $Name $Arguments
    if (!$SeparateObserver) { $null = Wait-RootStart $result.Pid }
    $trialRoots.Add($result.Pid)
    $result
}

function Read-EmptyProvider([string]$Name) {
    $result = (Invoke-IntakeCli $Name @('host', 'assess')).Text | ConvertFrom-Json
    if (!$result.supported -or $result.currentSessions -cne 'available' -or
        $null -eq $result.currentSessionIds -or @($result.currentSessionIds).Count -ne 0 -or
        !$result.providerBinary.sha256 -or !$result.cliProtocol -or !$result.catalogTrust) {
        throw 'The catalog-bound Windows Sandbox session list is unavailable or nonempty'
    }
    $result
}

if (!$IsWindows -or $PSVersionTable.PSVersion.PreReleaseLabel -or
    [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'Intake acceptance requires stable PowerShell Core 7.6 or later on x64 Windows'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $ownerSid = $identity.User.Value
    $observerAdministrator = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
} finally {
    $identity.Dispose()
}
$cliPath = Get-PinnedFile $Cli $CliSha256 'aiw.exe'
$msiPath = Get-PinnedFile $Msi $MsiSha256 'AiwLaunchControlReady.msi'
$exePath = Get-PinnedFile $Exe $ExeSha256 'Tool.exe'
$parent = Get-Item -LiteralPath $EvidenceParent
if ($parent -isnot [IO.DirectoryInfo] -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Evidence parent must be an existing ordinary directory'
}
$root = (New-Item -ItemType Directory -Path (Join-Path $parent.FullName "intake-51-$([guid]::NewGuid())")).FullName
$intakes = (New-Item -ItemType Directory -Path (Join-Path $root 'intakes')).FullName
$portable = (New-Item -ItemType Directory -Path (Join-Path $root 'portable-control')).FullName
$null = New-Item -ItemType Directory -Path (Join-Path $portable 'bin')
$null = New-Item -ItemType Directory -Path (Join-Path $portable 'empty')
$portableExe = Join-Path $portable 'bin\tool.exe'
[IO.File]::Copy($exePath, $portableExe)
[IO.File]::WriteAllText((Join-Path $portable 'readme.txt'), "AIW intake control`n")
if ((Get-Sha256 $portableExe) -ine $ExeSha256) { throw 'Portable control image does not match the EXE pin' }

$subscription = "aiw-intake-$([guid]::NewGuid())"
$traceActive = $false
$starts = [Collections.Generic.List[object]]::new()
$trialRoots = [Collections.Generic.List[int]]::new()
$summary = [ordered]@{
    evidenceRoot = $root; sourceRevision = $SourceRevision
    driverSha256 = Get-Sha256 $PSCommandPath
    cliSha256 = $CliSha256; msiSha256 = $MsiSha256; exeSha256 = $ExeSha256
    complete = $false; stage = 'cli-token'
    intakeChecksPassed = $false
    processObservation = if ($SeparateObserver) { 'requiresSeparateObserver' } else { 'local' }
    observer = @{
        processId = $PID; userSid = $ownerSid; administratorRoleEnabled = $observerAdministrator
        uacRequested = $false; processSubscriptionObserved = $false; subscriptionStopped = $false
    }
    processObserverLoss = 'unmeasured'
    kinds = [ordered]@{}
}
try {
    Write-Evidence 'result' $summary
    $tokenProbe = Invoke-IntakeCli 'cli-token' @('probe', 'token')
    $token = $tokenProbe.Text | ConvertFrom-Json
    $summary.cliToken = $token
    if ($observerAdministrator -or $token.processId -ne $tokenProbe.Pid -or $token.userSid -cne $ownerSid -or
        $token.isElevated -ne $false -or $token.integrity.level -cne 'medium' -or $token.tokenType -cne 'primary') {
        throw 'The CLI and observer must run under the same non-elevated Medium Windows user'
    }
    $summary.stage = 'provider-before'
    Write-Evidence 'result' $summary
    $before = Read-EmptyProvider 'provider-before'
    $summary.stage = 'process-control-before'
    Write-Evidence 'result' $summary
    if (!$SeparateObserver) {
        $null = Register-CimIndicationEvent -Namespace root/cimv2 -ClassName Win32_ProcessStartTrace -SourceIdentifier $subscription
        $traceActive = $true
    }
    $openingPid = (Invoke-IntakeCli 'control-before' @('--version')).Pid
    if (!$SeparateObserver) {
        $opening = Wait-RootStart $openingPid
        $summary.observer.processSubscriptionObserved = $true
    }

    foreach ($case in @(
        @{ Kind = 'msi'; Source = $msiPath; Sha256 = $MsiSha256 },
        @{ Kind = 'exe'; Source = $exePath; Sha256 = $ExeSha256 },
        @{ Kind = 'portable-directory'; Source = $portable; Sha256 = $null }
    )) {
        $kind = $case.Kind
        $summary.stage = "intake-$kind"
        Write-Evidence 'result' $summary
        $inspection = (Invoke-ObservedJson "$kind-inspect" @('application', 'inspect', '--source', $case.Source, '--kind', $kind)).Text | ConvertFrom-Json
        $isPortable = $kind -eq 'portable-directory'
        $expectedKind = if ($isPortable) { 'portableDirectory' } else { $kind }
        if ($inspection.kind -cne $expectedKind) { throw "Inspection kind mismatch for $kind" }
        $contentHash = if ($isPortable) { $inspection.portableManifest.manifestSha256 } else { $case.Sha256 }
        if ($isPortable) {
            $entries = @($inspection.portableManifest.entries)
            $exeSize = (Get-Item -LiteralPath $portableExe).Length
            $readme = Join-Path $portable 'readme.txt'
            $readmeSize = (Get-Item -LiteralPath $readme).Length
            if (!$contentHash -or ($entries.relativePath -join '|') -cne 'bin|bin/tool.exe|empty|readme.txt' -or
                ($entries.kind -join '|') -cne 'directory|file|directory|file' -or
                $entries[0].sizeBytes -ne 0 -or $entries[2].sizeBytes -ne 0 -or
                $entries[1].sizeBytes -ne $exeSize -or $entries[3].sizeBytes -ne $readmeSize -or
                $inspection.sizeBytes -ne ($exeSize + $readmeSize) -or
                $entries[1].sha256 -ine $ExeSha256 -or
                $entries[3].sha256 -cne (Get-Sha256 $readme)) {
                throw 'Portable inspection did not bind the expected fixture tree'
            }
        } elseif ($inspection.sha256 -ine $contentHash -or $inspection.sizeBytes -ne (Get-Item -LiteralPath $case.Source).Length) {
            throw "$kind inspection disagrees with the pinned source"
        }
        $expectedArchitecture = if ($kind -eq 'exe') { 'x64' } else { 'unknown' }
        if ($inspection.architecture -cne $expectedArchitecture -or
            $inspection.signatureStatus -cnotin @('available', 'missing', 'unknown') -or
            ($isPortable -and $inspection.signatureStatus -cne 'unknown')) {
            throw "$kind inspection did not retain the expected architecture and signature observation states"
        }

        $verifiedIntakes = foreach ($number in 1, 2) {
            $id = "$kind-$number"
            $command = if ($isPortable) { 'import-portable' } else { 'import' }
            $arguments = @('application', $command, '--source', $case.Source, '--intake-parent', $intakes, '--intake-id', $id)
            if (!$isPortable) { $arguments += @('--kind', $kind) }
            $imported = Invoke-ObservedJson "$id-import" $arguments
            $receipt = $imported.Text | ConvertFrom-Json
            $committed = Join-Path $intakes "$id\intake.json"
            $owner = (Get-Acl -LiteralPath (Split-Path -Parent $committed)).GetOwner([Security.Principal.SecurityIdentifier]).Value
            if ($receipt.intakeId -cne $id -or $owner -cne $ownerSid) { throw "$id root owner or intake ID mismatch" }
            $digest = if ($isPortable) { $receipt.manifestSha256 } else { $receipt.sha256 }
            $size = if ($isPortable) { $receipt.totalSizeBytes } else { $receipt.sizeBytes }
            if ($receipt.sourceKind -cne $expectedKind -or $digest -ine $contentHash -or $size -ne $inspection.sizeBytes) {
                throw "$id receipt identity mismatch"
            }
            $sourceMatches = if ($isPortable) {
                (Test-JsonEquality $receipt.sourceManifest $inspection.portableManifest) -and
                    (Test-JsonEquality $receipt.sourceAuthority $inspection.portableDirectoryAuthority)
            } else {
                Test-JsonEquality $receipt.source $inspection.fileAuthority
            }
            if (!$sourceMatches) { throw "$id receipt does not bind the inspected source authority" }
            if (!(Test-JsonEquality $receipt (Get-Content -LiteralPath $committed -Raw | ConvertFrom-Json))) {
                throw "$id retained import output differs from its committed receipt"
            }
            $committedHash = Get-Sha256 $committed
            $command = if ($isPortable) { 'verify-portable-import' } else { 'verify-import' }
            $verified = (Invoke-ObservedJson "$id-verify" @('application', $command, '--receipt', $imported.Path)).Text | ConvertFrom-Json
            $identityMatches = if ($isPortable) {
                Test-JsonEquality $receipt.payloadDirectory $verified.payloadDirectory
            } else {
                Test-JsonEquality $receipt.payload $verified.payload
            }
            if (!$verified.verified -or $verified.receiptSha256 -cne $committedHash -or
                (Get-Sha256 $committed) -cne $committedHash -or
                !(Test-JsonEquality $receipt.intakeRoot $verified.intakeRoot) -or !$identityMatches -or
                ($isPortable -and ($verified.entryCount -ne 4 -or $verified.verifiedEntries -ne 4 -or
                    $verified.manifestSha256 -cne $contentHash))) {
                throw "$id committed receipt verification mismatch"
            }
            @{ intakeId = $id; receiptSha256 = $verified.receiptSha256; ownerSid = $owner }
        }
        if ($verifiedIntakes[0].receiptSha256 -ceq $verifiedIntakes[1].receiptSha256) {
            throw "$kind imports unexpectedly share a workspace receipt digest"
        }
        $summary.kinds[$kind] = @{
            sourceKind = $expectedKind; stableContentSha256 = $contentHash; intakes = @($verifiedIntakes)
            inspectedArchitecture = $inspection.architecture; inspectedSignatureStatus = $inspection.signatureStatus
            productVersion = 'unmeasured'; signerIdentity = 'unmeasured'; signerTimestamp = 'unmeasured'
        }
    }

    $summary.stage = 'process-control-after'
    Write-Evidence 'result' $summary
    $closingPid = (Invoke-IntakeCli 'control-after' @('--version')).Pid
    $summary.processControls = @{ firstPid = $openingPid; lastPid = $closingPid }
    $summary.cliCommandPids = $trialRoots.ToArray()
    if (!$SeparateObserver) {
        $closing = Wait-RootStart $closingPid
        # Allow delivery of events queued before the closing control.
        Start-Sleep -Seconds 2
        Read-StartEvents
        Unregister-Event -SourceIdentifier $subscription
        $traceActive = $false
        Read-StartEvents
        $summary.observer.subscriptionStopped = $true
        $window = @($starts | Where-Object {
            $_.fileTimeUtc -ge $opening.fileTimeUtc -and $_.fileTimeUtc -le $closing.fileTimeUtc
        })
        $forbiddenImages = @('msiexec.exe', 'Tool.exe', 'payload.exe', 'wsb.exe', 'vmwp.exe')
        if (@($window | Where-Object {
            $_.image -in $forbiddenImages -or $_.image -like 'WindowsSandbox*' -or $_.parentPid -in $trialRoots
        }).Count -ne 0) {
            throw 'Unexpected child, installer, application or provider process start in the intake window'
        }
        $summary.tracedCliRoots = $trialRoots.ToArray()
        $summary.observationWindow = @{ first = $opening; last = $closing; eventCount = $window.Count }
    }
    $summary.stage = 'provider-after'
    Write-Evidence 'result' $summary
    $after = Read-EmptyProvider 'provider-after'
    if ($after.providerBinary.sha256 -cne $before.providerBinary.sha256 -or
        $after.providerPackage.fullName -cne $before.providerPackage.fullName -or
        $after.cliProtocol.cliVersion -cne $before.cliProtocol.cliVersion) {
        throw 'Provider identity changed between the two session lists'
    }
    $null = Get-PinnedFile $Cli $CliSha256 'aiw.exe'
    $null = Get-PinnedFile $Msi $MsiSha256 'AiwLaunchControlReady.msi'
    $null = Get-PinnedFile $Exe $ExeSha256 'Tool.exe'
    $summary.intakeChecksPassed = $true
    $summary.stage = if ($SeparateObserver) { 'awaiting-separate-process-observation' } else { 'complete' }
    $summary.complete = !$SeparateObserver
} catch {
    $summary.error = $_.Exception.Message
    $summary.commandCleanup = $_.Exception.Data['AiwOwnedCliCleanup']
    $summary.commandCleanupEvidenceError = $_.Exception.Data['AiwOwnedCliCleanupEvidenceError']
    throw
} finally {
    try {
        if ($traceActive) {
            Unregister-Event -SourceIdentifier $subscription
            $summary.observer.subscriptionStopped = $true
            Read-StartEvents
        }
    } finally {
        if (!$SeparateObserver) { Write-Evidence 'process-starts' $starts.ToArray() }
        Write-Evidence 'result' $summary
    }
}
$summary | ConvertTo-Json -Depth 8
