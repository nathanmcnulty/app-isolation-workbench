#Requires -Version 7.6
#Requires -PSEdition Core

# Classify only the optional measured native-tool artifact. Normal CI always runs.
function Get-AiwMeasuredToolDiffDisposition {
    param([string[]]$RawChanges)

    if ($RawChanges.Count -eq 0) {
        return @{ required = $true; reason = 'No nonempty tracked change set was established.' }
    }
    foreach ($change in $RawChanges) {
        # No creation, removal, rename, mode change, symlink, submodule, or quoted path.
        if ($change -cnotmatch '\A:100644 100644 [0-9a-f]{40} [0-9a-f]{40} M\t([A-Za-z0-9._/-]+)\z') {
            return @{ required = $true; reason = 'A change was not an ordinary tracked-file modification.' }
        }
        $path = $Matches[1]
        # Only the existing web UI/test file shapes and Markdown docs. In particular
        # gui/icons, other GUI resources, Rust, scripts and workflow files are NOT exempt.
        if ($path -cnotmatch '\A(?:gui/ui/[A-Za-z0-9_-]+\.(?:js|html|css)|gui/tests/[A-Za-z0-9_-]+\.cjs|gui/tests/fixtures/[A-Za-z0-9_-]+\.(?:cjs|json)|docs/[A-Za-z0-9_-]+\.md|README\.md)\z') {
            return @{ required = $true; reason = 'A tracked path was outside the frontend/Markdown scope.' }
        }
    }
    return @{ required = $false; reason = "All $($RawChanges.Count) changes are ordinary frontend/test/Markdown modifications; native-tool inputs unchanged." }
}

function Get-AiwMeasuredToolDisposition {
    param(
        [string]$EventName,
        [string]$Revision,
        [string]$Ref,
        [string]$EventPath
    )

    $ErrorActionPreference = 'Stop'
    $PSNativeCommandUseErrorActionPreference = $false
    try {
        if ($EventName -ceq 'workflow_dispatch') {
            return @{ required = $true; reason = 'Manual CI always retains measured tools.' }
        }
        if ($EventName -cnotin @('pull_request', 'push')) {
            return @{ required = $true; reason = 'Event is not a supported automatic comparison.' }
        }
        if ($Revision -cnotmatch '\A[0-9a-f]{40}\z') { throw 'Invalid expected revision' }

        $identity = @(git rev-list --parents --max-count=1 HEAD)
        if ($LASTEXITCODE -ne 0 -or $identity.Count -ne 1 -or $identity[0] -cnotmatch '\A[0-9a-f]{40}(?: [0-9a-f]{40}){1,2}\z') {
            throw 'Unproved checkout ancestry'
        }
        $commits = $identity[0].Split(' ')
        if ($commits[0] -cne $Revision) { throw 'Checkout revision differs from event' }
        $event = Get-Content -LiteralPath $EventPath -Raw | ConvertFrom-Json -AsHashtable -NoEnumerate
        if ($event -isnot [System.Collections.IDictionary]) { throw 'Unproved event payload' }
        $base = $commits[1]
        if ($EventName -ceq 'pull_request') {
            if ($Ref -cnotmatch '\Arefs/pull/[1-9][0-9]*/merge\z' -or
                $commits.Count -ne 3 -or $event.pull_request.base.ref -isnot [string] -or $event.pull_request.base.ref -cne 'main' -or
                $event.pull_request.base.sha -isnot [string] -or $event.pull_request.base.sha -cne $base -or
                $event.pull_request.head.sha -isnot [string] -or $event.pull_request.head.sha -cne $commits[2]) {
                throw 'Unproved pull request merge ancestry'
            }
        } else {
            if ($Ref -cne 'refs/heads/main' -or $event.ref -isnot [string] -or $event.ref -cne $Ref -or
                $commits.Count -ne 2 -or $event.before -isnot [string] -or $event.before -cne $base -or
                $event.after -isnot [string] -or $event.after -cne $Revision -or
                $event.created -isnot [bool] -or $event.created -or
                $event.deleted -isnot [bool] -or $event.deleted -or
                $event.forced -isnot [bool] -or $event.forced) {
                throw 'Unproved single-commit main push ancestry'
            }
        }

        $status = @(git status --porcelain=v1 --untracked-files=normal)
        if ($LASTEXITCODE -ne 0 -or $status.Count -ne 0) { throw 'Checkout is not clean' }
        $changes = @(git -c core.quotePath=true diff --raw --no-abbrev --no-renames --no-ext-diff --no-textconv --ignore-submodules=none $base $Revision --)
        if ($LASTEXITCODE -ne 0) { throw 'Git tree comparison failed' }
        return Get-AiwMeasuredToolDiffDisposition -RawChanges $changes
    } catch {
        # A missing shallow parent, corrupt event, failed Git query, or any
        # unexpected representation cannot justify omitting the measured tools.
        return @{ required = $true; reason = 'Exact event, clean checkout, and tree comparison could not be established.' }
    }
}
