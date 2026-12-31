# Efficient local development

Start with a small state snapshot and the current handoff:

```powershell
./scripts/work-status.ps1
Get-Content ./docs/WORKING-STATE.md
```

The status helper uses the checkout containing the script, caps changed-file output at 30 entries, and performs no fetch or provider calls. Upstream counts are based on local refs and may be stale; null means no configured upstream. Add `-IncludeWorktrees` only when locating a different checkout is necessary.

For the current recovery, use the [roadmap](ROADMAP.md),
[migration audit](APPLICATION-AGNOSTIC-MIGRATION.md) and
[execution packets](EXECUTION-PLAN.md). No new named-application adapter or compiled
installer allowlist belongs in the generic path. Keep fixtures declarative and
legacy readers separate from new execution.

Choose a concrete slice and the checks relevant to its changes. Run selected checks once the code is ready:

```powershell
./scripts/check-local.ps1 -Check Format,Provider
./scripts/check-local.ps1 -Check Cli,Clippy,Msrv
./scripts/check-local.ps1 -Check Governance
```

Stable x64 PowerShell Core 7.6 or later is required; previews and compatibility sessions are rejected. Recommend 7.6.11. Inert local tests may explicitly select an already available validated Core image through the test-only `AIW_TEST_PWSH` path; privileged execution always selects the fixed machine runtime and proves its identity. See the [runtime migration record](handoffs/2026-10-24-powershell76/VALIDATION.md). The helper runs from its own checkout, deduplicates checks, runs them sequentially, and stops on the first failure with exit 1. Cargo checks use locked offline dependencies; missing cached dependencies/toolchains are prerequisites, not permission to install or alter the lockfile automatically. `Msrv` uses Rust 1.89.0 for the core. Hosted CI checks the desktop separately at its Rust 1.94 minimum. Keep these aligned with manifests and CI.

Each invocation writes a fresh `%TEMP%\aiw-local-checks-<uuid>` directory containing full stdout/stderr files, incremental `checks.json`, and final `summary.json`. The console contains a short JSON result and bounded excerpts on failure. Inspect the relevant log if the excerpt is insufficient. Logs are not uploaded, automatically deleted, or reused to skip checks. HEAD and before/after status are diagnostic context, not a hash of uncommitted contents or proof that another process left files untouched. An interrupted invocation can retain partial logs without a final summary; do not count it as passed.

The helper deliberately does not perform live installation, start Sandbox, manage worktrees, commit, push, or trigger CI. Existing `scripts/verify.ps1` remains the full repository verification entry point, and meaningful live/retained-fixture tests remain necessary where the change requires them.

## Build storage

Core and desktop are separate Cargo workspaces. Both disable incremental
compilation and debug symbols for routine dev/test builds. Test assertions and
overflow checks keep their existing defaults; release profiles are unchanged.
Normal build scripts reject environment/config overrides that re-enable symbols
or incremental output, global/encoded Rust flags and compiler wrappers. Only the
reviewed target-specific static-CRT setting is admitted. Full-symbol debugging is
a separate development operation with an explicit storage budget, not a normal
validation default. Changing profiles/targets/flags creates compiled variants.

The shared `scripts/build-storage.ps1` policy refuses normal compilation when the
target volume has less than 10 GiB free or the cache exceeds the default 8 GiB.
For a local release build using the same shared target, explicitly select an
integer cache budget from 8 through 12 GiB when the actual disk has sufficient
space (for example, `$env:AIW_BUILD_CACHE_MAX_GIB = '12'`). The separate
minimum free-space check still applies. Remove the variable after the build to
restore the default; do not set it in normal CI. Verification,
guest/control builders and package builders use it, honor `CARGO_TARGET_DIR`, and
do not allocate per-commit or per-package compiled trees. Desktop packaging keeps
only its small assembly staging temporary; the shared build directory is outside
that staging and is never removed by packaging cleanup. Formatting/governance
still work under storage pressure. Direct Cargo commands also need this preflight.
When the dedicated local shared cache is idle, first inspect the exact stale
AIW debug library deletion plan:

```powershell
./scripts/prune-build-cache.ps1
./scripts/prune-build-cache.ps1 -Apply  # only after inspecting the plan
```

This explicit maintainer action uses the configured `CARGO_TARGET_DIR` (relative
paths resolve from the checkout), requires ordinary existing local debug/deps
and an exclusively held existing Cargo debug lock, and refuses active build
processes. It inventories only exact known local `libaiw_<crate>-<16hex>.rlib`
and `.rmeta` files immediately inside debug/deps, keeps the newest three per
crate and extension, and reports logical before/after and candidate bytes. Apply holds the directory
ancestry without delete sharing and uses matching native file IDs and exact
file handles for deletion, refusing replacements or redirects.
Third-party dependencies, EXEs, PDBs, release/target-specific output, subfolders,
and retained proof are not removed. A dry run deletes nothing; use Apply only
when you own the idle shared cache. No normal build or CI invocation
automatically cleans a cache, and the selected preflight budget is still enforced.

`build-assessment-tools.ps1 -SourceRevision <clean-head> -ReportDirectory <fresh-small-report>`
runs two identical dev builds for the CLI, guest agent and project-owned control
in one selected cache, followed by a release-artifact refresh in that same cache.
It records source/toolchain identities, effective verbose
compiler arguments, before/after bytes and hashes. A watchdog checks the resolved (default 8 GiB)
cache budget, a 2 GiB running free-space floor, 20-minute deadline and 8 MiB log
bounds. These are sampled limits, not filesystem quotas. The same bounds are
checked after exit. Failure records retain root exit/termination facts and keep
primary and cleanup errors separate. This does not run a fixture or a provider.
Warm passes are accepted without forcing a cold rebuild; they report zero
compiler invocations, not new effective-setting observations. Use a retained
cold compiler trace for that separate proof. MSVC PDBs can retain backtrace
symbols even with debug information disabled; their measured bytes count toward
the cache budget and their existence alone is not a debug-profile verdict.

Hosted Windows CI runs that same measured builder after verification, dependency
audit and governance when native-tool qualification is required. Only exact
automatic PR merge or single-commit main push comparisons with exclusively
ordinary tracked frontend/test/Markdown modifications omit this additional build
and artifact; every normal CI check still runs. New files, moves, other paths
or unproved ancestry/change sets require the measured build. Manual CI
(workflow_dispatch) always measures, so request it for the exact revision if a
frontend/docs-only revision needs fresh native tools for live qualification.
When measured, CI retains only the CLI, guest agent, first-party control and
measurement receipt for one day, with a run/attempt-specific artifact name.
These unsigned qualification tools contain no application payload. Check the
receipt's actual checkout revision (the merge revision for a pull request),
source tree and all three file sizes/hashes before using them. CI success and
artifact integrity do not qualify a Sandbox lifecycle or application outcome.

**Use the measured static-CRT guest agent for live Sandbox tests.** A normal
`cargo build` can produce an agent that imports `VCRUNTIME140.dll`; a fresh
Windows Sandbox was observed without that exact DLL. An open Sandbox with
mapped tools but no guest receipt may indicate an agent-loader prerequisite,
not an application failure. From a clean checkout with the existing shared
`CARGO_TARGET_DIR` and cached dependencies, run:

```powershell
$revision = (git rev-parse HEAD).Trim()
$report = Join-Path $env:TEMP "aiw-assessment-tools-$([guid]::NewGuid())"
./scripts/build-assessment-tools.ps1 -SourceRevision $revision -ReportDirectory $report
```

The builder uses `-C target-feature=+crt-static`, rejects unexpected dynamic
Visual C++ runtime imports in the release tools, and records their identities in
`measurement.json`. Use the `aiw-guest-agent.exe` path and SHA-256 from that
receipt's `artifacts` entry, normally under
`$env:CARGO_TARGET_DIR\x86_64-pc-windows-msvc\release`. Alternatively, use the
exact-revision measured CI tools artifact described above. Do not substitute an
unmeasured local build or modify the guest to accommodate a development agent.

Inspect cache usage at milestones and before moving to another revision. Rust incremental directories and compiled
dependencies can be rebuilt; retained evidence, source, protected intake and
pinned trial binaries have a different retention requirement. Before cleanup,
verify exact paths, absence of reparse traversal, and that all sessions have
released compilers, tests and artifact consumers. Do not run Cargo clean against
an active shared target; a target filter can also remove host artifacts. Record
what was removed and the measured space recovered. Temporary test/assembly files
created by an invocation are removed in its cleanup path by default. Retain small
logs and receipts needed for diagnosis, rather than whole failed build trees.
There is no automatic evidence deletion or cache quota claim, and a policy-blocked
cleanup must not be retried through another mechanism.

When switching worktrees on the same Windows target, a cached local crate can
occasionally describe the other branch (for example, a compiler reports a
`ScenarioStep` variant absent from this checkout). Confirm the discrepancy in
the current source first. After the prior compiler/test/artifact consumer
releases the shared target, use this targeted fingerprint refresh from the
clean intended checkout, then repeat the same offline check:

```powershell
if (Get-Process cargo,rustc -ErrorAction SilentlyContinue) { throw 'Compiler still active' }
if (git status --porcelain) { throw 'Freeze a clean checkout first' }
$tracked = 'crates/aiw-schema/src/lib.rs' # Exact affected tracked dependency
git ls-files --error-unmatch -- $tracked
if ($LASTEXITCODE) { throw 'Not an exact tracked source' }
$file = Get-Item -LiteralPath $tracked
if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected source link' }
$hash = (Get-FileHash -LiteralPath $file.FullName).Hash
$file.LastWriteTimeUtc = [DateTime]::UtcNow
if ((Get-FileHash -LiteralPath $file.FullName).Hash -ne $hash -or (git status --porcelain)) {
    throw 'Source bytes or checkout changed'
}
```

This changes only the timestamp of the exact identified local source, not source
bytes or approval/evidence. Do not touch the entire tree, clear the whole shared
cache, or move to a duplicate target merely because one local crate is stale.

Unknown Sandbox CLI versions can be investigated with the opt-in, fixed
[read-only protocol capture](SANDBOX-PROTOCOL-CAPTURE.md). Its diagnostic output
does not establish production execution readiness. Admission checks the minimum
version, trusted Store identity, and supported wire format.

The ordinary Windows suite verifies global mutex acquisition with the current process token. Hosted Windows runners can be elevated, so they cannot prove unelevated acquisition. Run the separate environment-specific check from an unelevated PowerShell session:

```powershell
cargo test -p aiw-windows-platform unelevated_process_creates_and_acquires_global_mutex --locked --offline -- --ignored
```

That check asserts the process is unelevated before acquiring the mutex; an elevated invocation fails rather than claiming unelevated coverage. Disposal fixtures explicitly assign the token user as owner and retain the production protected/inherited ACL contract, independent of the runner's default token owner.

## Hosted CI runtime

`ci.yml` accepts any stable x64 Core **7.6.x** patch at the canonical machine path.
It reuses a compatible installed runtime without downloading or reinstalling it.
The reviewed 7.6.7 MSI/hash is only a fallback for an older or missing selected
runtime after the trusted bootstrap is staged. Installation failures include the
MSI exit code and log tail. A missing/broken initial Core bootstrap, prerelease,
unexpected identity, or newer incompatible series requires a supported hosted
image rather than a blind downgrade. This changes CI patch compatibility, not the
application/VM runtime contract or the separate release-workflow pins.
`scripts/test-ci-runtime-selection.ps1` checks the actual selection logic with
inert download/install stubs.

### Owner-bound native tests

The **Verify and audit** job runs `scripts/verify.ps1` and the full Rust
workspace suite directly under the GitHub-hosted `windows-2025` runner
account. The baseline [job at `4f80538`](https://github.com/nathanmcnulty/app-isolation-workbench/actions/runs/46179899402/job/141086858231)
passed verification, dependency audit and governance. Its logs showed the
`runneradmin` profile and a successful workspace test command. The job
did not record the Rust test process's token or the objects' actual owners.

The workspace tests now query the native test process token for `TokenUser`
and elevation, and query the actual owner of each protected intake root and
payload from a Windows file handle. The test suite covers MSI, EXE and MSIX
file imports, a nested portable-directory import, and an inherited workspace
file. The hosted job requires these observations in its log. The assertions
compare the observed SID strings separately from the production ACL verifier.
Production sets the owner explicitly at creation, including for children
that inherit the owner/SYSTEM DACL. The hosted negative control assigns
Administrators as the actual owner of an inert file and requires the verifier
to reject it against the measured `TokenUser`. A local standard user can
exercise the same rejection by supplying Administrators as the expected SID.

The import proof tests release their verification leases, preflight the
receipt identities and dispose the opened intake objects child-first.
`check-local.ps1` restores the caller's TEMP/TMP and removes its scoped test
directory only on success. On failure or refused cleanup, the summary gives
the preserved directory path. On hosted CI the job log is durable and the
remaining fixture contents are left for ephemeral runner teardown.
See [issue #60](https://github.com/nathanmcnulty/app-isolation-workbench/issues/60)
and the [Windows owner readback API](https://learn.microsoft.com/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo).

## Reduce repeated reasoning

- Update the short handoff at a milestone, with links to detailed evidence. Avoid rereading the entire roadmap and historical transcripts on every continuation.
- Use one implementation owner by default. Independent security review can earn its cost; parallel duplicate research, repeated reviews of unchanged code, and delegated polling usually do not.
- Prove uncertain application behavior before committing to an adapter design. First prove the driver using a tiny owned control, including exit status, output handling, deadline, and cleanup. Reuse the approved lifecycle when moving from research into production; do not grow another general-purpose Sandbox script runner.
- Preserve earlier successful capture stages when a later stage fails, so diagnostics do not require repeating an installation blindly.
- Consolidate documentation around a single evidence record and links. Report what changed, what passed, and the remaining gap; omit routine tool transcripts.

These changes should reduce repeated context reconstruction and log output. Actual quota savings have not been measured, and shorter final answers alone do not remove the cost of repeated investigation or agent work.

## Get a desktop build for development testing

To build an unsigned Windows desktop executable without using the local Rust
cache, request it from an existing branch. Use the run for the exact revision
you intend to test:

```powershell
gh workflow run ci.yml --ref <branch> -f desktop_development_artifact=true
gh run watch <run-id> --exit-status
gh run download <run-id> --pattern 'desktop-development-*' --dir <new-directory>
```

Find the run ID in GitHub Actions. In the downloaded folder, compare
`measurement.json`'s `sourceRevision` with that run's full commit SHA and
`sizeBytes` with `(Get-Item ./aiw-desktop.exe).Length`. Compare its `sha256`
with `(Get-FileHash ./aiw-desktop.exe -Algorithm SHA256).Hash.ToLowerInvariant()`.
This one-day artifact is an unsigned development executable, not a signed
desktop distribution, installer, or guest-agent enrollment. Use a development
Windows machine with the existing WebView2 runtime.
