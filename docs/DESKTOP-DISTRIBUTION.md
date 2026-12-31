# Verified desktop archive handoff

The current desktop distribution is application-neutral. The older fixed-application VM acceptance below is historical only. The [repository scope](REPOSITORY-SCOPE.md) takes precedence; publication remains paused.

Build and helper scripts require stable x64 PowerShell Core 7.6 or later.
Production MSIX execution selects `C:\Program Files\PowerShell\7\pwsh.exe` and
binds the approved worker runtime, endpoint and baseline. Native acceptance
applies to the exact qualified package and workflow recorded in the
[MSIX execution record](MSIX-EXECUTION.md).

The desktop handoff now exports an already verified package and extracts it on
another supported Windows host without rebuilding or running an application.
This closes the manual ZIP preparation gap. The unsigned development preview verifies exact bytes, not publisher identity. The separate existing signed handoff mode authenticates required executables and helper scripts, but does not imply runtime acceptance or publication.

## Contract

`scripts/desktop-package-archive.ps1` has two closed operations:

- Export takes a package root, independently retained canonical receipt SHA-256,
  source revision, and fresh output directory. It verifies the package, copies a
  bounded snapshot, verifies that snapshot, writes a file-only ZIP, and verifies
  a complete extraction before publishing the handoff directory.
- Expand takes the ZIP, independently supplied archive/receipt hashes and source
  revision, and a fresh output directory. It holds the archive open without write
  sharing, checks its hash, rejects unsafe/duplicate/unexpected paths, extracts
  into an owned stage, and verifies the closed package before moving it into place.

The handoff contains `aiw-desktop.zip`, `distribution.json`, and two scripts:
`desktop-package-archive.ps1` and `verify-desktop-package.ps1`. The scripts remain
outside the application ZIP; the accepted package and receipt are unchanged.
Verify both scripts against independently delivered hashes **before executing
them**. The helper always uses its adjacent trusted verifier, never a verifier
extracted from the ZIP. The companion manifest alone is not a source of trust.

Current `aiw.dev/desktop-package/v0alpha4` contains just the CLI, desktop, generic guest agent, generic MSIX worker, verifier, README, LICENSE, development notices and receipt. All are root-level; no fixed product assets are shipped. Historical v0alpha1 (two products), v0alpha2 (three) and v0alpha3 (three plus root worker) remain exactly verifiable. The archive accepts only the closed version-specific paths (at most 16 entries per valid package),
128 MiB per file, 1 MiB for the receipt, and 512 MiB for archive/expanded content.
ZIP directory entries, alternate separators, unsupported paths, existing output
directories, and reparse ancestors are rejected. The local operator's filesystem
is trusted; this is not the protected execution-intake boundary.

All errors terminate. Success is structured JSON with `exactInventory: true`.
Do not inspect stale `$LASTEXITCODE` after these in-process PowerShell scripts.
Failed verification publishes no destination and removes only its owned stage.
An extracted package does not authorize execution or recover a retained run. Generic retained reports use recorded evidence and do not require named product manifests. Named new-authoring controls and IPC are retired from the current desktop. Some legacy fixed Notepad/Bambu report and document export routes authenticate their original product manifest/project/guest files; use the matching verified historical package when those assets are required to reopen or export an existing run. Do not transplant assets into the neutral package or use them to re-enable named new execution.

## Hosted unsigned development qualification

[Run 52703929052](https://github.com/nathanmcnulty/app-isolation-workbench/actions/runs/52703929052)
at source `f85d0e39c3b80bba37bc027b7d90c3d1b91b0c0a` completed the actual
same-revision Windows release-profile builds and ordinary app-neutral
`v0alpha4` desktop package assembly in 12 minutes 10 seconds. The runner
verified the full closed eight-file payload, compared the packaged executable
hashes with the actual build outputs, exported and expanded the ZIP, and compared every extracted
file and receipt to the originals. No legacy product previews were built or
packaged. Sign, signed assembly, and release jobs were skipped.

| Evidence | SHA-256 |
| --- | --- |
| Canonical package receipt | `83d8540802f9e8ec64bf9c246c695fb438ffc42e3d714303ce83dd70247c4fcc` |
| Runner-local ZIP (20,904,870 bytes) | `0442c43059dde86089d928b212c238b238c2d08acf89596d9bf136a71a1f078c` |
| CLI | `71b9032638f98a4b324ef74f6900e44f1134b1852d737922e597aa44557b5906` |
| Desktop | `02e2b34ccf18dbb833c11a7b5eb9ead6bebfc4b9930de76b2dcfd96c833405e3` |
| Generic guest agent | `6cf97f696a44b52fb3f796e213ede314c424a44beacf1df305f6e25c9ce2f018` |
| Generic MSIX worker | `18031fb752bc38718d51d3db7f97ae758af48bb699a9c6188adbf3fd2c8991d7` |

Artifact 18221812268 retained only three JSON records (2,513 bytes in GitHub
artifact storage), independently downloaded and recomputed against the
receipt and recorded source/run identities. The ZIP and binaries never
left the runner. This establishes actual unsigned assembly and transport
verification, not signature or dependency-license completeness, download
acceptance, installation, execution, isolation, or a public release.

## Dedicated-VM acceptance — 2026-10-03

The archive helper at implementation commit `09c6b75` exported and extracted the
already accepted `e08115b` package using native Windows PowerShell
`5.1.26100.9444` on `aiw-clean-host-0921`. Both exact inventories passed; original
and extracted receipt bytes matched. No installer, GUI, Sandbox trial, approval,
or recovery was run for this archive proof. Existing GUI acceptance is recorded
in [Bambu desktop acceptance](BAMBU-ADMIN-ENTRY.md#completed-desktop-acceptance-2026-10-03).

VM records and files:

- Original package: `C:\AIW-Desktop-Preview-e08115b`.
- Handoff: `C:\AIW-Desktop-Distribution-e08115b`.
- Verified extraction: `C:\AIW-Desktop-Extracted-e08115b`.
- Control record: `C:\AIW-Desktop-Handoff-Tools-20261003\acceptance.json`.
- Host retained response: `%TEMP%\aiw-desktop-archive-vm-control.json`.

Independently retained identities for this exact VM handoff:

| Item | SHA-256 |
|---|---|
| ZIP (11,650,815 bytes) | `013b5aa1bd9c96c08baa284c1f13dc151da1421e38b1657b74d803a126f4ffbb` |
| Canonical package receipt | `be54677224b29ff608f7a222d27c463d06e205ac224d680b0a96c2619acab492` |
| Raw receipt file | `0ee8c734b08f9eb954eb5baa01eb04f22eb9d3b83bbf14ab483fbb4573f6140f` |
| Archive helper | `561f45aaf0a18ad3517964968e78564b2ed9e1413630892ba85906ffe54dd684` |
| Adjacent trusted verifier | `ce40f573b7c397d1f00c1c224b7e2c37c9c78a9166ba166b355e51fd42b440f6` |

The source revision bound by the package is
`e08115b50fb0ee37fba1f923b377985dc3f1bc94`. Archive compression can differ between
.NET runtimes; use the hash of the actual delivered ZIP, not a locally rebuilt ZIP.
For first-run setup in the current Workbench, copy the independently obtained
canonical final **receiptSha256** from the verified distribution sidecar or
trusted build output into **Assessment setup → Use bundled agent from verified
distribution**. Do not use the raw receipt-file SHA or a hash copied only from
the adjacent receipt. The in-app fixed embedded verifier validates the exact
held AIW-only package and the running desktop before enrolling the actual
bundled AMD64 agent bytes. It does not run the writable sibling script. Use the
final post-signing receipt pin for a signed distribution. Alternate/manual
agent enrollment remains supported. The setup action is read-only, not package
authenticity, application execution, or Start.

The verifier accepts short-form package paths, trailing separators and alternate
Windows casing of the package root. Inventory paths within the package still
match the receipt exactly. The packaged historical verifier bytes remain bound
by their original receipt.

## Exact optional operator commands on the dedicated VM

Nothing needs to be rerun to accept this milestone. For a new extraction and GUI
launch later, paste this into the VM's PowerShell. The destination below is fresh
and distinct from the completed extraction. A second invocation refuses overwrite.

```powershell
$ErrorActionPreference = 'Stop'
$handoff = 'C:\AIW-Desktop-Distribution-e08115b'
$tool = Join-Path $handoff 'desktop-package-archive.ps1'
$verifier = Join-Path $handoff 'verify-desktop-package.ps1'
if ((Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash.ToLowerInvariant() -cne '561f45aaf0a18ad3517964968e78564b2ed9e1413630892ba85906ffe54dd684') { throw 'Archive helper identity mismatch' }
if ((Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'ce40f573b7c397d1f00c1c224b7e2c37c9c78a9166ba166b355e51fd42b440f6') { throw 'Verifier identity mismatch' }
& $tool -ArchivePath (Join-Path $handoff 'aiw-desktop.zip') `
  -ArchiveSha256 013b5aa1bd9c96c08baa284c1f13dc151da1421e38b1657b74d803a126f4ffbb `
  -ReceiptSha256 be54677224b29ff608f7a222d27c463d06e205ac224d680b0a96c2619acab492 `
  -SourceRevision e08115b50fb0ee37fba1f923b377985dc3f1bc94 `
  -OutputDirectory C:\AIW-Desktop-Operator-e08115b
```

Expected result: structured success and a complete package at
`C:\AIW-Desktop-Operator-e08115b`. To open it after successful verification:

```powershell
Start-Process -FilePath C:\AIW-Desktop-Operator-e08115b\aiw-desktop.exe -Verb RunAs
```

Opening the GUI starts no Sandbox. Preparation, full recipe review, explicit
approval, and separate Start remain required. Use the exact input/retained-run
instructions in the linked acceptance document; do not repeat installation to
inspect retained reports.

## Validation

Both package-schema fixtures passed export, extracted-package verification,
portable sidecar-tool use, and Windows PowerShell 5.1 extraction. Negative controls
rejected wrong archive/receipt/source identities, altered executable bytes,
missing files, duplicate entries, path traversal, existing destinations, and
reparse ancestors. Rejections left no published destination or owned stage.
The actual dedicated-VM round trip adds real package/PowerShell proof; the
fixture tests do not claim application compatibility or publisher authenticity.
