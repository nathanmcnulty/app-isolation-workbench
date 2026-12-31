#Requires -Version 7.6
#Requires -PSEdition Core
# Pester-free, inert policy tests. No Cargo, cache cleanup or compiler calls.
# Small fixtures created by this invocation are removed after environment restore.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'build-storage.ps1')
$root = Join-Path ([IO.Path]::GetTempPath()) ('aiw-build-policy-' + [guid]::NewGuid().ToString('N'))
$repo = Join-Path $root 'repo'; $cargoHome = Join-Path $root 'cargo-home'
[void][IO.Directory]::CreateDirectory($repo); [void][IO.Directory]::CreateDirectory($cargoHome)
$saved = @{}
$pattern = '^(CARGO_(PROFILE|INCREMENTAL|BUILD|TARGET|ENCODED|HOME)|RUSTFLAGS$|RUSTDOCFLAGS$|RUSTC($|_)|AIW_BUILD_CACHE_MAX_GIB$)'
foreach ($item in Get-ChildItem Env: | Where-Object Name -Match $pattern) { $saved[$item.Name] = $item.Value }
$originalFree = ${function:Get-AiwBuildAvailableBytes}
$originalCache = ${function:Get-AiwBuildCacheBytes}
$script:freeBytes = 12GB; $script:passed = 0
function Get-AiwBuildAvailableBytes([string]$Target) { return $script:freeBytes }
function Assert-Case([bool]$Value) { if (-not $Value) { throw 'Build policy assertion failed' }; $script:passed++ }
function Refuses([scriptblock]$Operation) {
    try { & $Operation | Out-Null } catch {
        if ($_.Exception.Message.Contains('DO_NOT_LOG')) { throw 'Policy exposed override contents' }
        $script:passed++; return
    }
    throw ('Policy unexpectedly accepted an unsafe case at line '+$Operation.Ast.Extent.StartLineNumber)
}
try {
    foreach ($item in Get-ChildItem Env: | Where-Object Name -Match $pattern) { Remove-Item -LiteralPath ('Env:'+$item.Name) }
    $env:CARGO_HOME = $cargoHome
    Refuses { Assert-AiwBuildStoragePolicy -RepositoryRoot $repo }
    Assert-Case (-not (Test-Path -LiteralPath (Join-Path $repo 'target')))
    $env:CARGO_TARGET_DIR = ' '
    Refuses { Assert-AiwBuildStoragePolicy -RepositoryRoot $repo }
    $env:CARGO_TARGET_DIR = 'cache'
    $policy = Assert-AiwBuildStoragePolicy -RepositoryRoot $repo -WorkingDirectory $repo
    Assert-Case ($policy.targetDirectory -ceq (Join-Path $repo 'cache'))
    Assert-Case ($policy.maximumCacheBytes -eq 8GB -and $policy.minimumFreeBytes -eq 10GB)
    Assert-Case (-not (Test-Path -LiteralPath $policy.targetDirectory))
    [void][IO.Directory]::CreateDirectory($policy.targetDirectory)
    [IO.File]::WriteAllBytes((Join-Path $policy.targetDirectory 'inert.bin'), [byte[]]@(1,2,3))
    Assert-Case ((Assert-AiwBuildStoragePolicy -RepositoryRoot $repo).cacheBytes -eq 3)
    $script:freeBytes = 10GB - 1
    Refuses { Assert-AiwBuildStoragePolicy -RepositoryRoot $repo }
    $script:freeBytes = 10GB
    Assert-Case ((Assert-AiwBuildStoragePolicy -RepositoryRoot $repo).availableBytes -eq 10GB)
    # The actual bounded scan stops before visiting arbitrary additional files.
    Assert-Case ((Get-AiwBuildCacheBytes $policy.targetDirectory 3) -eq 3)
    Refuses { Get-AiwBuildCacheBytes $policy.targetDirectory 2 }
    function Get-AiwBuildCacheBytes([string]$Target, [long]$MaximumBytes) {
        $script:observedMaximum = $MaximumBytes
        return $script:stubbedCache
    }
    # The public policy must enforce the same resolved budget, not rely only on
    # the traversal helper throwing early; no multi-GiB fixture is allocated.
    $script:stubbedCache = 8GB + 1
    Refuses { Assert-AiwBuildStoragePolicy -RepositoryRoot $repo }
    Assert-Case ($script:observedMaximum -eq 8GB)
    $env:AIW_BUILD_CACHE_MAX_GIB='12'
    $expandedPolicy = Assert-AiwBuildStoragePolicy -RepositoryRoot $repo
    Assert-Case ($expandedPolicy.maximumCacheBytes -eq 12GB -and $script:observedMaximum -eq 12GB -and $expandedPolicy.cacheBytes -eq $script:stubbedCache -and $expandedPolicy.minimumFreeBytes -eq 10GB)
    $script:stubbedCache = 12GB + 1
    Refuses { Assert-AiwBuildStoragePolicy -RepositoryRoot $repo }
    $script:stubbedCache = 12GB
    Assert-Case ((Assert-AiwBuildStoragePolicy -RepositoryRoot $repo).cacheBytes -eq 12GB)
    $script:freeBytes = 10GB - 1
    Refuses { Assert-AiwBuildStoragePolicy -RepositoryRoot $repo }
    $script:freeBytes = 10GB
    foreach ($badCap in @('0','7','13','12.0','012','12 ','DO_NOT_LOG')) {
        $env:AIW_BUILD_CACHE_MAX_GIB=$badCap
        Refuses { Assert-AiwBuildStoragePolicy -RepositoryRoot $repo }
    }
    Remove-Item -LiteralPath Env:AIW_BUILD_CACHE_MAX_GIB
    Set-Item Function:Get-AiwBuildCacheBytes $originalCache
    Assert-Case ((Assert-AiwBuildStoragePolicy -RepositoryRoot $repo).maximumCacheBytes -eq 8GB)
    foreach ($case in @(
        @('CARGO_INCREMENTAL','1'), @('CARGO_PROFILE_DEV_DEBUG','2'),
        @('CARGO_PROFILE_TEST_INCREMENTAL','true'), @('CARGO_PROFILE_RELEASE_DEBUG','1'),
        @('CARGO_PROFILE_DEV_OPT_LEVEL','3'), @('RUSTFLAGS','-C debuginfo=2'),
        @('RUSTFLAGS','-C target-feature=+crt-static'),
        @('CARGO_BUILD_RUSTFLAGS','-C target-feature=+crt-static'),
        @('CARGO_ENCODED_RUSTFLAGS',('-C'+[char]31+'incremental=DO_NOT_LOG')),
        @('CARGO_ENCODED_RUSTFLAGS',('-C'+[char]31+'target-feature=+crt-static')),
        @('CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS','-C target-feature=+crt-static -Cdebuginfo=2'),
        @('CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS','-C target-feature=+crt-static -C target-feature=+crt-static'),
        @('RUSTC_WRAPPER','C:\DO_NOT_LOG.exe'), @('RUSTC_WORKSPACE_WRAPPER','C:\DO_NOT_LOG.exe'),
        @('CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER','C:\DO_NOT_LOG.exe'),
        @('CARGO_BUILD_TARGET_DIR','C:\DO_NOT_LOG'), @('CARGO_BUILD_BUILD_DIR',(Join-Path $root 'outside'))
    )) {
        Set-Item -LiteralPath ('Env:'+$case[0]) -Value $case[1]
        Refuses { Assert-AiwBuildStoragePolicy -RepositoryRoot $repo }
        Remove-Item -LiteralPath ('Env:'+$case[0])
    }
    $env:CARGO_INCREMENTAL='0'; $env:CARGO_PROFILE_DEV_DEBUG='0'; $env:CARGO_PROFILE_TEST_INCREMENTAL='false'
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS='-C target-feature=+crt-static'
    $env:CARGO_BUILD_BUILD_DIR=Join-Path $policy.targetDirectory 'intermediate'
    Assert-Case ((Assert-AiwBuildStoragePolicy -RepositoryRoot $repo).cacheBytes -eq 3)
    foreach ($name in @('CARGO_INCREMENTAL','CARGO_PROFILE_DEV_DEBUG','CARGO_PROFILE_TEST_INCREMENTAL','CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS','CARGO_BUILD_BUILD_DIR')) { Remove-Item -LiteralPath ('Env:'+$name) }
    $configRoot=Join-Path $repo '.cargo'; [void][IO.Directory]::CreateDirectory($configRoot)
    $config=Join-Path $configRoot 'config.toml'
    [IO.File]::WriteAllText($config, "[profile.dev]`ndebug=0`nincremental=false`n")
    Assert-Case ((Assert-AiwBuildStoragePolicy -RepositoryRoot $repo).cacheBytes -eq 3)
    foreach ($text in @("[profile.dev]`ndebug=2", "[build]`nincremental=true", "[build]`ntarget-dir='DO_NOT_LOG'", "[registries.private]`ntoken='DO_NOT_LOG'")) {
        [IO.File]::WriteAllText($config,$text)
        Refuses { Assert-AiwBuildStoragePolicy -RepositoryRoot $repo }
    }
    [IO.File]::WriteAllText($config,'# inert configuration')
    Refuses { Assert-AiwBuildLocalDirectory '\\server\share\cache' }
    Refuses { Assert-AiwBuildLocalDirectory 'C:\cache:stream' }
    $env:CARGO_TARGET_DIR=$repo
    Refuses { Assert-AiwBuildStoragePolicy -RepositoryRoot $repo }
    $env:CARGO_TARGET_DIR=Join-Path $repo 'cache'
    $owned = Join-Path $root 'aiwt-0123456789ab'
    [void][IO.Directory]::CreateDirectory($owned)
    [IO.File]::WriteAllBytes((Join-Path $owned 'fixture.bin'), [byte[]]@(1,2,3))
    Refuses { Remove-AiwOwnedTestDirectory -Path $owned -Parent $repo }
    Refuses { Remove-AiwOwnedTestDirectory -Path $policy.targetDirectory -Parent $repo }
    [IO.File]::WriteAllBytes((Join-Path $owned 'second.bin'), [byte[]]@(4))
    Refuses { Remove-AiwOwnedTestDirectory -Path $owned -Parent $root -MaximumEntries 1 }
    [void][IO.Directory]::CreateDirectory((Join-Path $owned 'child\grandchild'))
    Refuses { Remove-AiwOwnedTestDirectory -Path $owned -Parent $root -MaximumDepth 1 }
    Remove-AiwOwnedTestDirectory -Path $owned -Parent $root
    Assert-Case (-not (Test-Path -LiteralPath $owned))
    [void][IO.Directory]::CreateDirectory($owned)
    $ownedRedirect = Join-Path $owned 'redirect'
    New-Item -ItemType Junction -Path $ownedRedirect -Target $repo | Out-Null
    Refuses { Remove-AiwOwnedTestDirectory -Path $owned -Parent $root }
    Assert-Case (Test-Path -LiteralPath $repo)
    Remove-Item -LiteralPath $ownedRedirect -Force
    Remove-AiwOwnedTestDirectory -Path $owned -Parent $root
    # Synthetic local generated-library pruning only; never point the helper
    # at the computer's real active build cache. Mock active compiler detection
    # because another independent local build may legitimately be running.
    $env:CARGO_TARGET_DIR=$policy.targetDirectory
    $debug=Join-Path $policy.targetDirectory 'debug'; $deps=Join-Path $debug 'deps'
    $release=Join-Path $policy.targetDirectory 'release'; $nested=Join-Path $deps 'nested'
    [void][IO.Directory]::CreateDirectory($deps); [void][IO.Directory]::CreateDirectory($nested)
    [void][IO.Directory]::CreateDirectory($release)
    $lockPath=Join-Path $debug '.cargo-lock'
    $originalIdle = ${function:Assert-AiwBuildIdle}
    $script:compilerActive=$false
    function Assert-AiwBuildIdle { if($script:compilerActive){throw 'Synthetic compiler active'} }
    try {
        Refuses { Invoke-AiwBuildLibraryPrune -RepositoryRoot $repo }
        [IO.File]::WriteAllText($lockPath,'')
        $base=[datetime]::UtcNow.AddDays(-1)
        foreach($group in @(@('core','rlib',5),@('core','rmeta',4),@('runner','rlib',3))) {
            for($i=1;$i -le $group[2];$i++) {
                $name='libaiw_'+$group[0]+'-'+$i.ToString('x16')+'.'+$group[1]
                $path=Join-Path $deps $name
                [IO.File]::WriteAllBytes($path,[byte[]]::new($i))
                [IO.File]::SetLastWriteTimeUtc($path,$base.AddSeconds($i))
            }
        }
        $preserve=@(
            (Join-Path $deps 'libother-0000000000000001.rlib'),
            (Join-Path $deps 'libaiw_unknown-0000000000000001.rlib'),
            (Join-Path $deps 'libaiw_core-0000000000000001.pdb'),
            (Join-Path $deps 'aiw-cli.exe'),
            (Join-Path $deps 'libaiw_core-abc.rlib'),
            (Join-Path $nested 'libaiw_core-0000000000000001.rlib'),
            (Join-Path $release 'libaiw_core-0000000000000001.rlib')
        )
        foreach($path in $preserve){[IO.File]::WriteAllBytes($path,[byte[]]@(7,8,9))}
        $dry=Invoke-AiwBuildLibraryPrune -RepositoryRoot $repo
        Assert-Case (-not $dry.applied -and $dry.eligibleBeforeCount -eq 12 -and $dry.eligibleBeforeBytes -eq 31)
        Assert-Case ($dry.plannedCount -eq 3 -and $dry.plannedBytes -eq 4 -and $dry.removedCount -eq 0 -and $dry.eligibleAfterBytes -eq 31)
        Assert-Case (($dry.candidates.name | Sort-Object) -join ',' -ceq 'libaiw_core-0000000000000001.rlib,libaiw_core-0000000000000001.rmeta,libaiw_core-0000000000000002.rlib')
        # The no-delete directory handle prevents a rename-and-junction swap.
        $depsHold=[AiwBuildPruneNative]::HoldDirectory($deps)
        $swap=Join-Path $debug 'deps-swapped'
        try { Refuses { [IO.Directory]::Move($deps,$swap) } } finally { $depsHold.Dispose() }
        Assert-Case ((Test-Path -LiteralPath $deps) -and -not (Test-Path -LiteralPath $swap))
        # A same-size/same-time replacement must not be removed through the
        # stale plan: stable file identity, not path metadata, controls deletion.
        $leaf=Join-Path $deps 'libaiw_core-0000000000000001.rlib'
        $old=Join-Path $deps 'synthetic-retained-original.bin'
        $expected=[AiwBuildPruneNative]::InspectLibrary($leaf)
        [IO.File]::Move($leaf,$old)
        [IO.File]::WriteAllBytes($leaf,[byte[]]@(0))
        [IO.File]::SetLastWriteTimeUtc($leaf,[datetime]::new($expected.Ticks,[DateTimeKind]::Utc))
        try {
            $replacement=[AiwBuildPruneNative]::InspectLibrary($leaf)
            Assert-Case ($replacement.Bytes-eq $expected.Bytes -and $replacement.Ticks-eq $expected.Ticks -and $replacement.Identity-cne $expected.Identity)
            Refuses { [AiwBuildPruneNative]::DeleteMatchingLibrary($leaf,$expected.Identity,$expected.Bytes,$expected.Ticks) }
            Assert-Case ((Test-Path -LiteralPath $leaf) -and (Test-Path -LiteralPath $old))
        } finally {
            [IO.File]::Delete($leaf)
            [IO.File]::Move($old,$leaf)
        }
        $script:compilerActive=$true
        Refuses { Invoke-AiwBuildLibraryPrune -RepositoryRoot $repo -Apply }
        $script:compilerActive=$false
        $held=[IO.File]::Open($lockPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
        try { Refuses { Invoke-AiwBuildLibraryPrune -RepositoryRoot $repo -Apply } } finally { $held.Dispose() }
        $redirect=Join-Path $deps 'libaiw_core-00000000000000ff.rlib'
        New-Item -ItemType Junction -Path $redirect -Target $release | Out-Null
        try { Refuses { Invoke-AiwBuildLibraryPrune -RepositoryRoot $repo -Apply } } finally { Remove-Item -LiteralPath $redirect -Force }
        Assert-Case (Test-Path -LiteralPath $release)
        $dryAgain=Invoke-AiwBuildLibraryPrune -RepositoryRoot $repo
        Assert-Case ($dryAgain.eligibleBeforeCount -eq 12 -and $dryAgain.eligibleBeforeBytes -eq 31)
        $applied=Invoke-AiwBuildLibraryPrune -RepositoryRoot $repo -Apply
        Assert-Case ($applied.applied -and $applied.removedCount -eq 3 -and $applied.removedBytes -eq 4 -and $applied.eligibleAfterCount -eq 9 -and $applied.eligibleAfterBytes -eq 27)
        foreach($path in $preserve){Assert-Case (([IO.File]::ReadAllBytes($path) -join ',') -ceq '7,8,9')}
        Assert-Case ((Invoke-AiwBuildLibraryPrune -RepositoryRoot $repo).plannedCount -eq 0)
        $env:CARGO_TARGET_DIR=$repo
        Refuses { Invoke-AiwBuildLibraryPrune -RepositoryRoot $repo -Apply }
        $env:CARGO_TARGET_DIR=$policy.targetDirectory
    } finally {
        Set-Item Function:Assert-AiwBuildIdle $originalIdle
    }
    $outside=Join-Path $root 'owned-link-target'; [void][IO.Directory]::CreateDirectory($outside)
    $link=Join-Path $policy.targetDirectory 'redirect'
    New-Item -ItemType Junction -Path $link -Target $outside | Out-Null
    Refuses { Assert-AiwBuildStoragePolicy -RepositoryRoot $repo }
    $result=[ordered]@{passed=$script:passed;fixtureRoot=$root;cargoInvocations=0;builds=0;freeSpaceStubbed=$true;largeCacheFixtureAllocated=$false;scope='Inert owned temporary files, config/environment cases and owned junction'}
} finally {
    foreach ($item in Get-ChildItem Env: | Where-Object Name -Match $pattern) { Remove-Item -LiteralPath ('Env:'+$item.Name) }
    foreach ($name in $saved.Keys) { Set-Item -LiteralPath ('Env:'+$name) -Value $saved[$name] }
    Set-Item Function:Get-AiwBuildAvailableBytes $originalFree
    Set-Item Function:Get-AiwBuildCacheBytes $originalCache
    # Only this freshly created fixture tree is disposable. Never clean a cache.
    if([IO.Path]::GetDirectoryName($root).TrimEnd('\') -cne ([IO.Path]::GetFullPath([IO.Path]::GetTempPath())).TrimEnd('\') -or [IO.Path]::GetFileName($root) -cnotmatch '^aiw-build-policy-[0-9a-f]{32}$'){throw 'Unexpected test fixture root'}
    foreach ($relative in @('repo\cache\redirect','aiwt-0123456789ab\redirect')) {
        $ownedLink=Join-Path $root $relative
        if(Test-Path -LiteralPath $ownedLink){Remove-Item -LiteralPath $ownedLink -Force}
    }
    if(@(Get-ChildItem -LiteralPath $root -Force -Recurse -Attributes ReparsePoint).Count){throw 'Unexpected redirect in owned test fixture'}
    Remove-Item -LiteralPath $root -Recurse -Force
}
$result.fixturesRemoved=-not (Test-Path -LiteralPath $root)
$result|ConvertTo-Json -Compress
