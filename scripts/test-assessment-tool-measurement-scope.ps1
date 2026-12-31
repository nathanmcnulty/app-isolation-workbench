#Requires -Version 7.6
#Requires -PSEdition Core
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. (Join-Path $PSScriptRoot 'assessment-tool-measurement-scope.ps1')
$cases = 0
function Assert-Disposition([object]$Decision, [bool]$Expected, [string]$Case) {
    if ($Decision.required -isnot [bool] -or $Decision.required -ne $Expected -or -not $Decision.reason) {
        throw "Unexpected measured-tool decision for $Case : $($Decision | ConvertTo-Json -Compress)"
    }
    $script:cases++
}
$a = '1' * 40
$b = '2' * 40
$mod = ":100644 100644 $a $b M"
$tab = [char]9
$frontEndChanges = @('docs/APPLICATION-ASSESSMENT.md','gui/tests/workflow-controls.cjs','gui/ui/app.js','gui/ui/index.html','gui/ui/replay-review.js')
Assert-Disposition (Get-AiwMeasuredToolDiffDisposition @($frontEndChanges | ForEach-Object { "$mod$tab$_" })) $false 'five-file frontend/docs change'
foreach ($path in @('README.md','gui/ui/styles.css','gui/tests/fixtures/results-synthetic-report.json','gui/tests/fixtures/render-msix-handoff.cjs')) {
    Assert-Disposition (Get-AiwMeasuredToolDiffDisposition @("$mod$tab$path")) $false $path
}
foreach ($path in @('crates/aiw-cli/src/main.rs','gui/src/main.rs','gui/icons/icon.png','gui/Cargo.toml','Cargo.lock','scripts/verify.ps1','.github/workflows/ci.yml','fixtures/control.rs','gui/ui/unknown.bin','gui/ui/nested/app.js','gui/ui/APP.JS','gui/UI/app.js','gui/tests/fixtures/unknown.exe','docs/unknown.json','unknown.md','gui/ui/../app.js','gui/ui/app.js"')) {
    Assert-Disposition (Get-AiwMeasuredToolDiffDisposition @(("$mod$tab"+'gui/ui/app.js'),"$mod$tab$path")) $true $path
}
foreach ($record in @(
    (":000000 100644 $('0'*40) $b A"+$tab+'gui/ui/new.js'),
    (":100644 000000 $a $('0'*40) D"+$tab+'gui/ui/app.js'),
    (":100644 100644 $a $b R100"+$tab+'gui/ui/app.js'+$tab+'gui/ui/new.js'),
    (":100644 100755 $a $b M"+$tab+'gui/ui/app.js'),
    (":100644 120000 $a $b T"+$tab+'gui/ui/app.js'),
    (":160000 160000 $a $b M"+$tab+'gui/ui/app.js'),
    ("$mod$tab"+'"gui/ui/app.js"'),
    'unexpected diff format'
)) {
    Assert-Disposition (Get-AiwMeasuredToolDiffDisposition @($record)) $true $record
}
Assert-Disposition (Get-AiwMeasuredToolDiffDisposition @()) $true 'empty diff'

# Tiny disposable Git data fixture: exercise actual shallow ancestry and raw changes.
# No network, build, provider or application.
$parent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/')
$root = Join-Path $parent ('aiw-measurement-scope-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $root
function Invoke-TestGit {
    param([Parameter(ValueFromRemainingArguments)][string[]]$Arguments)
    $output = @(git @Arguments)
    if ($LASTEXITCODE -ne 0) { throw "Git fixture command failed: $($Arguments[0])" }
    return $output
}
try {
    $repo = Join-Path $root 'repo'
    $eventFile = Join-Path $root 'event.json'
    $null = Invoke-TestGit init --quiet --template= --initial-branch=main $repo
    Push-Location -LiteralPath $repo
    try {
        $null = Invoke-TestGit config user.name 'AIW inert test'
        $null = Invoke-TestGit config user.email 'aiw-test@example.invalid'
        $null = Invoke-TestGit config core.autocrlf false
        foreach ($path in $frontEndChanges) {
            $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path)
            [IO.File]::WriteAllText((Join-Path $repo $path), 'base')
        }
        $null = Invoke-TestGit add -- .
        $null = Invoke-TestGit commit --quiet --no-gpg-sign -m base
        $base = Invoke-TestGit rev-parse HEAD
        $null = Invoke-TestGit checkout --quiet -b frontend
        foreach ($path in $frontEndChanges) { [IO.File]::WriteAllText((Join-Path $repo $path), 'modified') }
        $null = Invoke-TestGit commit --quiet --no-gpg-sign -am frontend
        $branch = Invoke-TestGit rev-parse HEAD
        $pushEvent = [ordered]@{ref='refs/heads/main';before=$base;after=$branch;created=$false;deleted=$false;forced=$false}
        function Write-Event($Data) { $Data | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $eventFile -Encoding utf8NoBOM }
        Write-Event $pushEvent
        Assert-Disposition (Get-AiwMeasuredToolDisposition push $branch 'refs/heads/main' $eventFile) $false 'exact single main push'
        Assert-Disposition (Get-AiwMeasuredToolDisposition workflow_dispatch $branch 'refs/heads/main' $eventFile) $true 'manual'
        Assert-Disposition (Get-AiwMeasuredToolDisposition schedule $branch 'refs/heads/main' $eventFile) $true 'unknown event'
        Assert-Disposition (Get-AiwMeasuredToolDisposition push $base 'refs/heads/main' $eventFile) $true 'wrong checkout'
        Assert-Disposition (Get-AiwMeasuredToolDisposition push 'not-a-sha' 'refs/heads/main' $eventFile) $true 'invalid SHA'
        Assert-Disposition (Get-AiwMeasuredToolDisposition push $branch 'refs/heads/other' $eventFile) $true 'wrong ref'
        foreach ($key in @('forced','created','deleted')) {
            $pushEvent[$key] = $true
            Write-Event $pushEvent
            Assert-Disposition (Get-AiwMeasuredToolDisposition push $branch 'refs/heads/main' $eventFile) $true "nonordinary push $key"
            $pushEvent[$key] = $false
        }
        $pushEvent.before = @($base)
        Write-Event $pushEvent
        Assert-Disposition (Get-AiwMeasuredToolDisposition push $branch 'refs/heads/main' $eventFile) $true 'malformed array SHA'
        $pushEvent.before = $base
        $pushEvent.forced = 'false'
        Write-Event $pushEvent
        Assert-Disposition (Get-AiwMeasuredToolDisposition push $branch 'refs/heads/main' $eventFile) $true 'malformed force flag'
        $pushEvent.forced = $false
        '[' | Set-Content -LiteralPath $eventFile
        Assert-Disposition (Get-AiwMeasuredToolDisposition push $branch 'refs/heads/main' $eventFile) $true 'malformed event JSON'
        $pushEvent.before = $a
        Write-Event $pushEvent
        Assert-Disposition (Get-AiwMeasuredToolDisposition push $branch 'refs/heads/main' $eventFile) $true 'nonparent/multicommit push'
        $pushEvent.before = $base
        Write-Event $pushEvent
        [IO.File]::WriteAllText((Join-Path $repo 'README.md'), 'untracked')
        Assert-Disposition (Get-AiwMeasuredToolDisposition push $branch 'refs/heads/main' $eventFile) $true 'dirty checkout'
        Remove-Item -LiteralPath (Join-Path $repo 'README.md')
        Assert-Disposition (Get-AiwMeasuredToolDisposition push $branch 'refs/heads/main' "$eventFile.absent") $true 'missing event'
        $null = Invoke-TestGit checkout --quiet main
        $null = Invoke-TestGit merge --quiet --no-ff --no-gpg-sign -m merge frontend
        $merge = Invoke-TestGit rev-parse HEAD
        $prEvent = @{pull_request=@{base=@{ref='main';sha=$base};head=@{sha=$branch}}}
        Write-Event $prEvent
        Assert-Disposition (Get-AiwMeasuredToolDisposition pull_request $merge 'refs/pull/1/merge' $eventFile) $false 'exact PR merge'
        $prEvent.pull_request.head.sha = $a
        Write-Event $prEvent
        Assert-Disposition (Get-AiwMeasuredToolDisposition pull_request $merge 'refs/pull/1/merge' $eventFile) $true 'wrong PR head'
        $prEvent.pull_request.head.sha = $branch
        $prEvent.pull_request.base.sha = $b
        Write-Event $prEvent
        Assert-Disposition (Get-AiwMeasuredToolDisposition pull_request $merge 'refs/pull/1/merge' $eventFile) $true 'wrong PR base'
        $prEvent.pull_request.base.sha = $base
        Write-Event $prEvent
        Assert-Disposition (Get-AiwMeasuredToolDisposition pull_request $merge 'refs/pull/1/head' $eventFile) $true 'wrong merge ref'
    } finally { Pop-Location }
    $shallow = Join-Path $root 'shallow'
    $null = Invoke-TestGit clone --quiet --no-local --depth 2 --branch main $repo $shallow
    Push-Location -LiteralPath $shallow
    try {
        Assert-Disposition (Get-AiwMeasuredToolDisposition pull_request $merge 'refs/pull/1/merge' $eventFile) $false 'depth-two PR proof'
        $null = Invoke-TestGit fetch --quiet --depth 1 origin main
        Assert-Disposition (Get-AiwMeasuredToolDisposition pull_request $merge 'refs/pull/1/merge' $eventFile) $true 'missing shallow ancestry'
    } finally { Pop-Location }
    Assert-Disposition (Get-AiwMeasuredToolDisposition pull_request $merge 'refs/pull/1/merge' 'missing.json') $true 'unproved checkout/query'
} finally {
    $resolved = [IO.Path]::GetFullPath($root)
    if ((Split-Path -Parent $resolved) -ine $parent -or (Split-Path -Leaf $resolved) -notmatch '^aiw-measurement-scope-[0-9a-f]{32}$' -or (Get-Item -LiteralPath $resolved -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected fixture cleanup target' }
    if (Get-ChildItem -LiteralPath $resolved -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }) { throw 'Refusing linked fixture cleanup target' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
@{passed=$true;cases=$cases;nativeToolsBuilt=$false}|ConvertTo-Json -Compress
