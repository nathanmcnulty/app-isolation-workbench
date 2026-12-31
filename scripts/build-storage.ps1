#Requires -Version 7.6
#Requires -PSEdition Core
# Read-only preflight for normal Windows builds. Callers set/restore the returned
# CARGO_TARGET_DIR themselves. Pruning is a separate explicitly invoked action.
. (Join-Path $PSScriptRoot 'local-directory.ps1')

function Test-AiwBuildPathWithin([string]$Path, [string]$Root) {
    $rootPath = $Root.TrimEnd('\')
    return $Path.Equals($rootPath, [StringComparison]::OrdinalIgnoreCase) -or
        $Path.StartsWith($rootPath+'\', [StringComparison]::OrdinalIgnoreCase)
}

function Assert-AiwBuildFlags([string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { return }
    # Permit only the canonical target-specific static-CRT setting.
    # Arbitrary compiler flags cannot be proven harmless by substring matching.
    if ($Value -cne '-C target-feature=+crt-static') {
        throw 'Unreviewed Rust flags override the bounded build policy (values omitted)'
    }
}

function Assert-AiwBuildOverrides([string]$Target, [string]$WorkingDirectory) {
    foreach ($entry in Get-ChildItem Env:) {
        if ([string]::IsNullOrEmpty($entry.Value)) { continue }
        switch -Regex ($entry.Name) {
            '^CARGO_PROFILE_.+_DEBUG$' {
                if ($entry.Value -notin @('0','false','none')) { throw 'Cargo profile debug override is enabled (value omitted)' }
                continue
            }
            '^CARGO_PROFILE_.+_INCREMENTAL$' {
                if ($entry.Value -cne 'false') { throw 'Cargo profile incremental override is enabled (value omitted)' }
                continue
            }
            '^CARGO_PROFILE_' { throw 'Unreviewed Cargo profile override (value omitted)' }
            '^CARGO_INCREMENTAL$' {
                if ($entry.Value -cne '0') { throw 'CARGO_INCREMENTAL must be zero for normal builds' }
                continue
            }
            '^CARGO_BUILD_INCREMENTAL$' {
                if ($entry.Value -cne 'false') { throw 'Cargo build incremental override is enabled (value omitted)' }
                continue
            }
            '^(RUSTFLAGS|RUSTDOCFLAGS|CARGO_ENCODED_RUSTFLAGS|CARGO_ENCODED_RUSTDOCFLAGS|CARGO_BUILD_RUSTFLAGS|CARGO_BUILD_RUSTDOCFLAGS|CARGO_TARGET_.+_RUSTFLAGS|CARGO_TARGET_.+_RUSTDOCFLAGS)$' {
                if ($entry.Name -cne 'CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS') {
                    throw 'Global, encoded or unreviewed-target Rust flags are not allowed (values omitted)'
                }
                Assert-AiwBuildFlags $entry.Value
                continue
            }
            '^(RUSTC|RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|CARGO_BUILD_RUSTC|CARGO_BUILD_RUSTC_WRAPPER|CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER)$' {
                throw 'Unexpected compiler or wrapper override (value omitted)'
            }
            '^CARGO_TARGET_.+_LINKER$' { throw 'Unexpected linker override (value omitted)' }
            '^CARGO_BUILD_TARGET_DIR$' { throw 'Use only CARGO_TARGET_DIR for the single build cache' }
            '^CARGO_BUILD_BUILD_DIR$' {
                if ($entry.Value.Contains('{')) { throw 'Unreviewed intermediate-directory template' }
                $intermediate = [IO.Path]::GetFullPath($entry.Value, $WorkingDirectory)
                Assert-AiwBuildLocalDirectory $intermediate
                if (-not (Test-AiwBuildPathWithin $intermediate $Target)) {
                    throw 'Intermediate build directory escapes the single build cache'
                }
                continue
            }
        }
    }
}

function Assert-AiwBuildCargoConfigs([string]$WorkingDirectory) {
    $paths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $directory = $WorkingDirectory
    while ($directory) {
        foreach ($leaf in @('config','config.toml')) { [void]$paths.Add((Join-Path $directory ('.cargo\'+$leaf))) }
        $directory = [IO.Path]::GetDirectoryName($directory.TrimEnd('\'))
    }
    $cargoHome = if ($env:CARGO_HOME) { [IO.Path]::GetFullPath($env:CARGO_HOME, $WorkingDirectory) } else { Join-Path $env:USERPROFILE '.cargo' }
    Assert-AiwBuildLocalDirectory $cargoHome
    foreach ($leaf in @('config','config.toml')) { [void]$paths.Add((Join-Path $cargoHome $leaf)) }
    foreach ($path in $paths) {
        try { $attributes = [IO.File]::GetAttributes($path) }
        catch [IO.FileNotFoundException] { continue } catch [IO.DirectoryNotFoundException] { continue }
        Assert-AiwBuildLocalDirectory ([IO.Path]::GetDirectoryName($path))
        if (($attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)) -ne 0 -or
            [IO.FileInfo]::new($path).Length -gt 65536) { throw 'Cargo configuration is redirected, non-ordinary or oversized' }
        $section = ''
        foreach ($line in [IO.File]::ReadAllLines($path, [Text.UTF8Encoding]::new($false,$true))) {
            $text = $line.Trim()
            if (-not $text -or $text.StartsWith('#')) { continue }
            if ($text -cmatch '^\[(profile\.(dev|test|release|bench)|build)\]$') { $section = $Matches[1]; continue }
            if (($section -clike 'profile.*' -and $text -cmatch '^(debug\s*=\s*(0|false|"none")|incremental\s*=\s*false)\s*(#.*)?$') -or
                ($section -ceq 'build' -and $text -cmatch '^incremental\s*=\s*false\s*(#.*)?$')) { continue }
            # A deliberately closed subset, not a partial general TOML parser.
            # Unknown registry/auth or build settings require separate review;
            # never include configuration contents or credentials in the error.
            throw 'Cargo configuration is outside the reviewed bounded subset (contents omitted)'
        }
        [pscustomobject]@{path=$path;sha256=(Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()}
    }
}

# A larger local cache is an explicit, bounded maintainer choice, not a second
# target or permission to drop the independent free-space floor. CI keeps its
# historical 8 GiB default unless an operator deliberately selects another cap.
function Get-AiwBuildMaximumCacheBytes {
    $value = [Environment]::GetEnvironmentVariable('AIW_BUILD_CACHE_MAX_GIB', 'Process')
    if ($null -eq $value) { return 8GB }
    if ($value -cnotmatch '\A(?:8|9|10|11|12)\z') {
        throw 'AIW_BUILD_CACHE_MAX_GIB must be an integer from 8 through 12 (value omitted)'
    }
    return [long]$value * 1GB
}

function Get-AiwBuildCacheBytes([string]$Target, [long]$MaximumBytes) {
    $total = 0L
    $queue = [Collections.Generic.Queue[string]]::new(); $queue.Enqueue($Target)
    while ($queue.Count) {
        $directory = $queue.Dequeue()
        try { $attributes = [IO.File]::GetAttributes($directory) }
        catch [IO.FileNotFoundException] { continue } catch [IO.DirectoryNotFoundException] { continue }
        if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Build cache contains a redirect' }
        foreach ($path in [IO.Directory]::EnumerateFileSystemEntries($directory)) {
            $attributes = [IO.File]::GetAttributes($path)
            if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Build cache contains a redirect' }
            if (($attributes -band [IO.FileAttributes]::Directory) -ne 0) { $queue.Enqueue($path) }
            else { $total += [IO.FileInfo]::new($path).Length }
            if ($total -gt $MaximumBytes) { throw "Build not started: cache exceeds the $($MaximumBytes / 1GB) GiB pre-build budget; no automatic cleanup. When the shared cache is idle, run scripts/prune-build-cache.ps1 for a dry run." }
        }
    }
    return $total
}

function Get-AiwBuildAvailableBytes([string]$Target) {
    return [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Target)).AvailableFreeSpace
}

# Only the fresh per-check fixture directory, after its foreground test exits.
# Never use this for a cache, retained run, or historical temporary directory.
function Remove-AiwOwnedTestDirectory {
    param([string]$Path, [string]$Parent,
        [ValidateRange(1,100000)][int]$MaximumEntries=100000,
        [ValidateRange(1,64)][int]$MaximumDepth=64)
    $resolved = [IO.Path]::GetFullPath($Path)
    $expectedParent = [IO.Path]::GetFullPath($Parent).TrimEnd('\')
    if ([IO.Path]::GetDirectoryName($resolved).TrimEnd('\') -cne $expectedParent -or
        [IO.Path]::GetFileName($resolved) -cnotmatch '^aiwt-[0-9a-f]{12}$') {
        throw 'Unexpected owned test directory; cleanup refused'
    }
    Assert-AiwBuildLocalDirectory $resolved
    # Audit the entire tree without following redirects before recursive removal.
    # Oversized or redirected leftovers require investigation, never a bypass.
    $entries=0; $bytes=0L
    $queue=[Collections.Generic.Queue[string]]::new(); $queue.Enqueue($resolved)
    while ($queue.Count) {
        $directory=$queue.Dequeue()
        if (-not (Test-Path -LiteralPath $directory)) { continue }
        foreach ($entry in [IO.DirectoryInfo]::new($directory).EnumerateFileSystemInfos()) {
            $entries++
            if ($entries -gt $MaximumEntries -or
                [IO.Path]::GetRelativePath($resolved,$entry.FullName).Split('\').Count -gt $MaximumDepth) {
                throw 'Owned test directory exceeds cleanup entry/depth bounds'
            }
            if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Owned test directory contains a redirect' }
            if (($entry.Attributes -band [IO.FileAttributes]::Directory) -ne 0) { $queue.Enqueue($entry.FullName) }
            else { $bytes+=$entry.Length; if ($bytes -gt 8GB) { throw 'Owned test directory exceeds cleanup byte bound' } }
        }
    }
    if (Test-Path -LiteralPath $resolved) { Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Stop }
}

function Assert-AiwBuildStoragePolicy {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RepositoryRoot, [string]$WorkingDirectory = $RepositoryRoot)
    $repo = [IO.Path]::GetFullPath($RepositoryRoot)
    $working = [IO.Path]::GetFullPath($WorkingDirectory)
    Assert-AiwBuildLocalDirectory $repo; Assert-AiwBuildLocalDirectory $working
    if ([string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
        throw 'Select one reusable CARGO_TARGET_DIR before building; no per-checkout cache is chosen automatically'
    }
    $target = [IO.Path]::GetFullPath($env:CARGO_TARGET_DIR, $working)
    Assert-AiwBuildLocalDirectory $target
    if (Test-AiwBuildPathWithin $repo $target) { throw 'Build cache cannot be a repository ancestor or the repository itself' }
    Assert-AiwBuildOverrides $target $working
    $configFiles=@(Assert-AiwBuildCargoConfigs $working)
    $available = Get-AiwBuildAvailableBytes $target
    if ($available -lt 10GB) { throw 'Build not started: 10 GiB free required; no cleanup or retry is performed' }
    $maximumCacheBytes = Get-AiwBuildMaximumCacheBytes
    $cacheBytes = Get-AiwBuildCacheBytes $target $maximumCacheBytes
    if ($cacheBytes -lt 0 -or $cacheBytes -gt $maximumCacheBytes) {
        throw "Build not started: cache exceeds the $($maximumCacheBytes / 1GB) GiB pre-build budget; no automatic cleanup. When the shared cache is idle, run scripts/prune-build-cache.ps1 for a dry run."
    }
    [pscustomobject]@{targetDirectory=$target;cacheBytes=$cacheBytes;availableBytes=$available;maximumCacheBytes=$maximumCacheBytes;minimumFreeBytes=10GB;configFiles=$configFiles}
}

# Explicit maintainer-only cleanup. Never called by preflight or normal builds.
function Assert-AiwBuildIdle {
    # Conservative across the machine: we cannot infer which target a process
    # uses from its name or safely stop someone else's build.
    if (@(Get-Process | Where-Object ProcessName -Match '^(cargo(?:-.+)?|rustc|rustdoc|clippy-driver|rust-analyzer|cl|link|msbuild)$').Count) {
        throw 'Build cache cleanup refused while a compiler or build process is active'
    }
}

function Get-AiwLocalLibraryInventory([string]$Deps) {
    Assert-AiwBuildLocalDirectory $Deps -Existing
    # Exact local crate allowlist, not arbitrary libaiw_* or third-party files.
    $pattern = '^lib(aiw_(?:admin_workflow|cli|control_appcontainer|control_fixture|core|desktop|evidence|golden_probe|guest_agent|msix_worker|orchestrator|probe|provider_mxc|provider_wsb|runner|schema|token|windows_command_line|windows_platform))-[0-9a-f]{16}\.(rlib|rmeta)$'
    foreach ($entry in [IO.DirectoryInfo]::new($Deps).EnumerateFileSystemInfos()) {
        if ($entry.Name -cnotmatch $pattern) { continue }
        $match = [regex]::Match($entry.Name,$pattern)
        if (($entry.Attributes -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) -ne 0) {
            throw 'A matching generated library is a redirect or not an ordinary file; cleanup refused'
        }
        $measured=[AiwBuildPruneNative]::InspectLibrary($entry.FullName)
        [pscustomobject]@{
            name=$entry.Name
            group=($match.Groups[1].Value + '.' + $match.Groups[2].Value)
            bytes=$measured.Bytes
            ticks=$measured.Ticks
            identity=$measured.Identity
        }
    }
}

function Assert-AiwLocalLibraryUnchanged([string]$Deps, $Entry) {
    Assert-AiwBuildLocalDirectory $Deps -Existing
    $path = [IO.Path]::Combine($Deps,$Entry.name)
    if ([IO.Path]::GetDirectoryName($path) -cne $Deps) { throw 'Generated library escaped the exact deps directory' }
    $file = [AiwBuildPruneNative]::InspectLibrary($path)
    if ($file.Identity -cne $Entry.identity -or $file.Bytes -ne $Entry.bytes -or $file.Ticks -ne $Entry.ticks) {
        throw 'A selected generated library changed after inspection; cleanup stopped'
    }
    return $path
}

function Invoke-AiwBuildLibraryPrune {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RepositoryRoot, [switch]$Apply)
    $repo = [IO.Path]::GetFullPath($RepositoryRoot)
    Assert-AiwBuildLocalDirectory $repo -Existing
    if ([string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
        throw 'Explicitly select the dedicated reusable CARGO_TARGET_DIR before cleanup'
    }
    $target = [IO.Path]::GetFullPath($env:CARGO_TARGET_DIR,$repo).TrimEnd('\')
    Assert-AiwBuildLocalDirectory $target -Existing
    if (Test-AiwBuildPathWithin $repo $target) { throw 'Build cache cannot be a repository ancestor or the repository itself' }
    $debug = Join-Path $target 'debug'
    $deps = Join-Path $debug 'deps'
    Assert-AiwBuildLocalDirectory $deps -Existing
    Assert-AiwBuildIdle
    # The real Cargo debug lock must already exist. Never create a marker in
    # an arbitrary directory. Holding it exclusively avoids concurrent Cargo
    # output writers while we inspect and remove the stale entries.
    . (Join-Path $PSScriptRoot 'build-storage-native.ps1')
    Initialize-AiwBuildPruneNative
    $directories=[Collections.Generic.List[IDisposable]]::new()
    $lock=$null
    try {
        $location=Get-AiwLocalDirectoryParts $deps
        $current=$location.root
        # Ordinary ancestor handles remain open without delete sharing until
        # the last leaf disposition completes; siblings cannot swap in a junction.
        foreach($part in @('')+@($location.parts)) {
            if($part){$current=[IO.Path]::Combine($current,$part)}
            $directories.Add([AiwBuildPruneNative]::HoldDirectory($current))
        }
        $lock=[AiwBuildPruneNative]::HoldCargoLock((Join-Path $debug '.cargo-lock'))
        Assert-AiwBuildIdle
        $before = @(Get-AiwLocalLibraryInventory $deps)
        $keepNewest = 3
        $planned = @(
            foreach ($group in ($before | Group-Object group | Sort-Object Name)) {
                $group.Group | Sort-Object @{Expression='ticks';Descending=$true}, @{Expression='name';Descending=$true} | Select-Object -Skip $keepNewest
            }
        )
        $beforeBytes = 0L; foreach ($entry in $before) { $beforeBytes += $entry.bytes }
        $plannedBytes = 0L; foreach ($entry in $planned) { $plannedBytes += $entry.bytes }
        $removedCount = 0; $removedBytes = 0L
        if ($Apply) {
            # Check the entire selected roster before touching any file; audit
            # the exact directory and each file again immediately before delete.
            foreach ($entry in $planned) { $null = Assert-AiwLocalLibraryUnchanged $deps $entry }
            try {
                foreach ($group in ($planned | Group-Object group)) {
                    Assert-AiwBuildIdle
                    foreach ($entry in $group.Group) {
                        $path = Assert-AiwLocalLibraryUnchanged $deps $entry
                        [AiwBuildPruneNative]::DeleteMatchingLibrary($path,$entry.identity,$entry.bytes,$entry.ticks)
                        try {
                            $null=[IO.File]::GetAttributes($path)
                            throw 'Generated file deletion could not be verified'
                        } catch [IO.FileNotFoundException] {
                            # The held ancestor chain excludes a changed parent.
                        }
                        $removedCount++; $removedBytes += $entry.bytes
                    }
                }
            } catch {
                throw "Cleanup stopped after $removedCount generated files ($removedBytes logical bytes): $($_.Exception.Message)"
            }
        }
        $after = @(Get-AiwLocalLibraryInventory $deps)
        $afterBytes = 0L; foreach ($entry in $after) { $afterBytes += $entry.bytes }
        [pscustomobject]@{
            targetDirectory=$target; depsDirectory=$deps; applied=[bool]$Apply; keepNewestPerCrateExtension=$keepNewest
            eligibleBeforeCount=$before.Count; eligibleBeforeBytes=$beforeBytes
            plannedCount=$planned.Count; plannedBytes=$plannedBytes
            removedCount=$removedCount; removedBytes=$removedBytes
            eligibleAfterCount=$after.Count; eligibleAfterBytes=$afterBytes
            candidates=@($planned | Select-Object name,bytes)
        }
    } finally {
        if($null-ne $lock){$lock.Dispose()}
        for($i=$directories.Count-1;$i-ge 0;$i--){$directories[$i].Dispose()}
    }
}
