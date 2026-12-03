# Immutable source intake acceptance

[Issue #51](https://github.com/nathanmcnulty/app-isolation-workbench/issues/51)
reviews MSI, EXE and portable-directory intake at
`4f805382c0806ddaf3607ee4d839c865c5297298`. The public Windows commands accept
local source paths and create protected receipts for later review. Approval and
Start use separate commands and authority.

## Portable input on NTFS

Passive inspection opens each child by its enumerated long name relative to
its held parent. When Windows reports an 8.3 alias, inspection checks both
directory views against the opened child's native file IDs and rejects
collisions across sibling long and short names. Revalidation compares the
observed names and IDs while the handles remain held. The content manifest
contains only long names, so the same tree can be reviewed on volumes with
different short-name settings. Protected import clears destination short
names on creation and verifies the copied tree against the manifest.

While the destination handles remain held, portable receipt construction and
the prepublication reread sample extended attributes in groups of up to 32
entries. Each entry keeps its own observation history and retry limit. A fresh
group observation starts for each pass. After the creation handles close,
independent verification reopens the tree and checks each entry individually.

## Coverage at the reviewed revision

| Acceptance criterion | Implementation and test evidence |
| --- | --- |
| Public JSON import and verify, strict contracts | [CLI dispatch and error envelopes](../crates/aiw-cli/src/main.rs) expose `application import`, `verify-import`, `import-portable` and `verify-portable-import`. [Receipt types](../crates/aiw-probe/src/lib.rs) deny unknown fields. [CLI contracts](../crates/aiw-cli/tests/cli_contract.rs) assert one JSON result on success and one structured error with empty stdout on rejection. |
| Deterministic MSI, EXE and portable identity | [File import](../crates/aiw-windows-platform/src/source_import.rs) binds requested kind, extent, SHA-256 and held native file identity. [Portable import](../crates/aiw-windows-platform/src/portable_import.rs) binds the sorted entry manifest, extent and held tree identities. `msi_and_exe_import_receipts_verify_after_all_writers_close` uses opaque fixture bytes. `portable_manifest_is_independent_of_creation_order` verifies order independence. New intake IDs and Windows object identities make complete receipts differ even when source hashes agree. |
| Recursive portable bounds and rejection | [Native traversal](../crates/aiw-windows-platform/src/source_inspection.rs) walks relative to held handles, restricts components, rejects case-colliding sibling names, reparse points, hard-linked files and named streams, and enumerates again to detect drift. Import preflight allows 2,048 entries, 16 GiB content, 4 MiB aggregate path bytes, 4,096-byte final paths and a 16 MiB receipt. Tests exercise sorted held traversal, write/rename exclusion, new children, hard links, streams, reparse rejection, bounds and unsupported destination names. Case-collision and traversal rejection are code-backed here. |
| File rejection and recovery | File inspection and import require an ordinary file with the selected extension and impose a 4 GiB source limit. They hash and revalidate held authority. `explicit_file_kind_rejects_extension_mismatch`, `ordinary_file_is_hash_bound_and_blocks_write_and_rename`, `bounded_open_rejects_oversized_input_before_content_inspection` and the import interruption/tamper tests exercise those boundaries. See the type-check disposition below. |
| Metadata and signer observations | `application inspect` observes the EXE PE machine and cache-only embedded-signature status for held MSI/EXE files. An unvalidated signature is `unknown`. `missing` records absence of an embedded signature. Catalog membership, signer identity and timestamp and product version are unmeasured. MSI architecture and portable entry-point architectures are `unknown` in inspection. Import receipts bind bytes and object identities. Keep the separate inspection evidence with the same file hash or manifest digest when those observations matter. |
| Observational verification and drift | The external receipt selects the committed workspace. Both verifiers open read-only while excluding writers and compare expected names, identities, ACLs, streams, links, semantic EAs and exact receipt/content bytes. `payload_receipt_and_namespace_tampering_fail_read_only_verification` and `drift_active_parent_writer_and_receipt_prefixes_fail_closed` exercise drift. Receipt file EAs are allowlisted. The receipt binds its file identity and exact bytes. |
| No execution or provider authority | The four command branches call inspection, import or verification directly. They have no shell, elevation, provider lease or run dispatch. The bounded process and provider observations below are still required. |

[PR #57](https://github.com/nathanmcnulty/app-isolation-workbench/pull/57#issuecomment-5486482426)
records file import's supported-host tests at `90ae46c`.
[PR #59](https://github.com/nathanmcnulty/app-isolation-workbench/pull/59#issuecomment-5487528087)
records the subsequent supported-host suite for portable import. Hosted run
`33458877228` failed closed on an owner mismatch. [PR #151](https://github.com/nathanmcnulty/app-isolation-workbench/pull/151)
resolved the hosted proof for #60 at `e498437`. The
[hosted job](https://github.com/nathanmcnulty/app-isolation-workbench/actions/runs/46191077661/job/141121753743)
recorded matching TokenUser and object owners in nine readbacks under an
elevated test process and rejected an actual Administrators-owned control
file. That hosted owner test has a different context from the non-elevated
CLI and its process observer below. The [installer corpus](INSTALLER-CORPUS.md)
contains retained direct vendor-file import and verification. The
[reviewed MSI workflow](https://github.com/nathanmcnulty/app-isolation-workbench/pull/130) records a project-control
MSI imported for a later disposable-worker trial. Those records cover individual
paths. The native result below covers the three purpose-built inputs directly.

## Current-path acceptance and future inspection

The [file slice acceptance](https://github.com/nathanmcnulty/app-isolation-workbench/issues/56)
and PR #57 specify copying already-inspected, exact held bytes. Their type
checks cover ordinary files, the selected filename extension and expected
destination object types. A directory supplied to file import fails. The
[portable slice acceptance](https://github.com/nathanmcnulty/app-isolation-workbench/issues/58)
and PR #59 require a held directory tree and enforce directory/file kinds for
the root and descendants. The receipt's `sourceKind` binds the import route.
`msi_and_exe_import_receipts_verify_after_all_writers_close` deliberately uses
opaque fixture bytes under both suffixes.

The original #51 asks for extension/type rejection and identity binding for
available architecture, version and signer observations. The
[stabilization review](https://github.com/nathanmcnulty/app-isolation-workbench/issues/143)
adopts the merged contracts from #52 through #59 for current-path acceptance.
File type means an ordinary file with the selected extension. The public
intake can transport a PE renamed to `.msi` as opaque bytes. Content-format
classification or admission belongs to the future
[assessment inspection scope](https://github.com/nathanmcnulty/app-isolation-workbench/issues/7).

For metadata, current-path acceptance requires a separately retained held
inspection linked to the receipt by source kind, SHA-256 and size, or by
portable manifest identity. The driver also compares native source authority
and checks that Verify identifies the committed receipt. A failed comparison
is a current-path gap. The matching fields carry identity evidence, and the
inspection carries observed and unknown metadata. Product version, MSI
architecture, portable entry-point architecture, signer identity and
timestamp remain unmeasured here. Versioned receipt metadata and bounded
format parsers belong to #7. Any future version must preserve legacy receipt
verification and bind static observations to the same held bytes. Portable
binary observations need a manifest entry and digest of their own.

## Fixture and observation record

The retained launch-control build record pins the MSI and embedded executable.
Stage those exact bytes as `AiwLaunchControlReady.msi` and `Tool.exe`.

| Input | Provenance and independent pin for staging |
| --- | --- |
| MSI | Project-built x64 launch-control package, 20,480 bytes. SHA-256 `1b36cadc3c21dace04c43f92d872e3bf74af8f44ea14f01e609c7845fe019a1a`. |
| EXE | Project-built message-box control, 3,072 bytes. Its PE machine is `0x8664`. SHA-256 `b4c6071bf1b42b2a7cfe9ad90411323882eb493ee9d82c65a35e662e57942430`. |
| Portable directory | Fresh tree assembled by the driver from the pinned EXE, a fixed README and one empty subdirectory. The four expected sorted entries are `bin`, `bin/tool.exe`, `empty` and `readme.txt`. |

## Native result

On November 28, 2026, the supported Windows worker imported each fixture twice and
verified all six committed receipts. The independently pinned CLI was built from
`b2cad497e0c0ca13c90f30d9978191b6767ccdea` and matched the reviewed intake,
token, provider assessment and dependency paths at `4f805382`. Its SHA-256
was `943b48f82db9cdab99ecdd9d684702d10a099f3ccf28f23e07cfd7badd80f150`.

The CLI pin and this PR have identical Cargo manifests, lockfiles and
toolchain settings. The `aiw-probe` and `aiw-token` crates, protected workspace
and exact filesystem helpers, source inspection, both import implementations,
and Windows Sandbox assessment are identical. `aiw-cli/src/main.rs` differs
for the separate #28 discard command. Its intake, token probe and host
assessment arms are identical. The other source differences at the pin are
`aiw-cli/tests/cli_contract.rs`, `aiw-orchestrator/src/lib.rs`,
`aiw-runner/src/{discard,lib,preparation}.rs`, and
`aiw-windows-platform/src/{depublish_commit,discard_intent}.rs`. They cover
the separate #28 path. The pin also updates `docs/THREAT-MODEL.md` and
`docs/WINDOWS-SANDBOX-AUTOMATION.md`. This PR updates `docs/ARCHITECTURE.md`
and `docs/ROADMAP.md` and adds this record, the intake driver, passive collector,
read-only correlator and inert controls.

| Executed script | SHA-256 |
| --- | --- |
| `verify-intake-acceptance.ps1` with `-SeparateObserver` | `91034d31721c7f35f3546c99e2c4f6cec27aca44c7c5647ab88ca441690ddf68` |
| Fixed limited task wrapper `run-intake51.ps1` | `0c2a0b1fa57b80f7413fad9ced139c83cb3093f97ae8611a29b31c28f2e0cc5e` |
| Fixed elevated observer `observe-intake51.ps1` | `f50b988f8e748c40176ce7cd0475881b9c4c8ce54d743fd84928a287bf29f5c1` |

The native run used the retained private wrapper and observer on the controlled
worker. This PR keeps the same intake driver. The maintained observer streams
the same WMI observations to its caller. A separate, read-only correlator
reproduced the process result from the retained native records. The live
observations apply to the executed script pins in the table.

| Source | Verified receipts | Observed architecture | Embedded signature status |
| --- | ---: | --- | --- |
| MSI | 2 | `unknown` | `missing` |
| EXE | 2 | `x64` | `missing` |
| Portable directory | 2 | `unknown` | `unknown` |

The source kind, held authority and content identity matched inspection and both
receipts for each fixture. Every intake root owner matched the CLI TokenUser.
The portable checks matched the four names and object types, both file extents,
the file hashes and manifest root
`bb9cbcff5328d919ad0a101d75a0d5cec0c9d6147fa002edef86f7fa9739a358`.
Verify returned the committed digest and the matching root and payload identities.

The initial limited-context CIM subscription returned `Call cancelled` before
any imports. An inert WMI process control then observed its own child under the
separate elevated observer, while the same observer API returned access denied
in the limited console context. The successful follow-up used that separate
observer. The operator CLI ran with a non-elevated, Medium, limited token.
The runner requested no UAC elevation.

The observer matched all 15 intake command roots and both control roots.
Across 24 recorded starts in their window, it observed zero unexpected
children or known installer, application or provider image starts. The two
catalog-verified Windows Sandbox 0.8.114.0 inventories were empty at their
respective readbacks. Process-event loss remains unmeasured. The reviewed
command paths and these observations support intake-only acceptance.

## Repeat the evidence run

[The native evidence driver](../scripts/research/verify-intake-acceptance.ps1)
requires an assigned supported Windows context with an independently pinned
`aiw.exe`, compatible owner SID and the registered catalog-bound Windows Sandbox
provider. Use its typed path and hash parameters with the staged files and
an existing private evidence parent. It creates a fresh `intake-51-<guid>`
subdirectory and records its exact path in `result.json`.

The direct CLI sequence for an MSI and a portable tree is below. Use absolute
paths for the sources, the existing intake parent and the external receipt
files. Select fresh intake IDs.

```powershell
& $aiw application inspect --source $msiPath --kind msi
& $aiw application import --source $msiPath --kind msi --intake-parent $intakeParent --intake-id msi-001 > $msiReceipt
& $aiw application verify-import --receipt $msiReceipt

& $aiw application inspect --source $portablePath --kind portable-directory
& $aiw application import-portable --source $portablePath --intake-parent $intakeParent --intake-id portable-001 > $portableReceipt
& $aiw application verify-portable-import --receipt $portableReceipt
```

Use `--kind exe` for the EXE file sequence.

The driver invokes `application inspect`, then imports each fixture under two
fresh IDs and verifies each import from its externally retained JSON. It
compares the requested kind with the inspector and both receipts, checks
source authority equality and requires the same content digest. It compares
each retained Import result with the committed receipt, then checks Verify's
root and payload identities and receipt digest against that receipt. Each
Verify must leave the committed receipt digest unchanged.

The driver records the observer's SID, PID, enabled Administrators role and
subscription status. A separate `aiw probe token` invocation records the
pinned CLI process's PID, user SID, integrity and elevation. Intake commands
start through the same direct process path without an elevation request.
Their observed process SIDs and the six independently read intake-root owners
must match the non-elevated Medium CLI probe. UAC is never requested by the
driver. If the observer cannot subscribe in this context, the observer
privilege requirement remains unresolved. Any separately authorized elevated
observer needs its own recorded context while the intake CLI remains
non-elevated and owner-compatible.

For a separate observer, pass `-SeparateObserver` to retain the verified
intake outcomes and the command and control PIDs. The driver records
`intakeChecksPassed: true` and `complete: false` after successful intake
checks. The scoped observer record completes the proof by independently
matching the expected process IDs, parent, SID, image and console session
between measured controls. Preserve both records.

1. Verify the appointed worker and independently supplied CLI, fixture and
   script pins. Record the operator SID and console session from worker
   admission. Give the limited operator a fresh evidence directory.
   Keep the observer's stdout and stderr in a separate administrator-controlled
   destination. The limited operator needs no write access to that destination
   or its ancestors.
2. Start the [passive observer](../scripts/research/observe-intake-acceptance.ps1)
   as a separate PowerShell process in the approved observer context. Use a
   fixed capture duration that covers the planned intake. The observer writes
   only to stdout and accepts only the duration.

   ```powershell
   & $pwshPath -NoLogo -NoProfile -NonInteractive -File $observerScript -DurationSeconds 120 1> $trustedObserverRecords
   ```

3. Read the initial `ready` record through the trusted output. Confirm the
   inert control and dispatch the one-shot task once under
   `Interactive` logon and `Limited` run level. Its operator script runs
   this invocation.

   ```powershell
   & $intakeDriver -Cli $cliPath -CliSha256 $cliSha256 -SourceRevision $cliRevision `
       -Msi $msiPath -MsiSha256 $msiSha256 -Exe $exePath -ExeSha256 $exeSha256 `
       -EvidenceParent $evidenceParent -SeparateObserver
   ```

4. Let the observer finish on its fixed deadline. Check its exit and terminal
   `capture` record through the trusted output. Hash the exact stdout bytes in
   that context. Supply the digest independently of the operator's evidence
   and make a read-only copy of the capture available for limited review.
5. In the limited review context, run the
   [read-only correlator](../scripts/research/correlate-intake-processes.ps1).

   ```powershell
   & $correlatorScript -ObserverRecords $observerRecordsCopy -ObserverSha256 $trustedObserverSha256 `
       -OperatorResult $operatorResult -OperatorSid $operatorSid -OperatorSessionId $operatorSessionId `
       -CliSha256 $cliSha256 -DriverSha256 $driverSha256 -SourceRevision $cliRevision
   ```

   Require the successful task exit, the driver's `intakeChecksPassed` result
   and the matching process window with all 17 CLI starts. Retain raw starts
   and both provider readbacks. Verify the exact completed task and the owned
   staged-file identities before cleaning up transport artifacts.

Known `aiw --version` processes bracket native process observation. The
driver requires an observed root for each command and looks for any children
of those roots and known installer, fixture and provider image starts during
the window. It stops the subscription and drains queued events before evaluating
the window. Two `aiw host assess` calls outside the window require empty
session lists under the same verified provider identity. The
[process event source](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/krnlprov/win32-processstarttrace)
supplies timestamp, image and parent PID. The observer must deliver both control
starts and all 15 intake command roots. Event loss is unmeasured. The reviewed
call paths and observed process starts support a bounded conclusion about
invocation during intake. The two lists sample provider state at their respective
readback times. A missing process control or unavailable provider readback
leaves that observation incomplete. On a command failure, the driver
terminates and joins the root through its retained process object and records
the cleanup outcome alongside the original failure. The
[inert fault control](../scripts/research/tests/test-intake-process-cleanup.ps1)
checks that a write failure immediately after process start leaves the child
exited and preserves the primary error even if writing the cleanup record fails.

Retain the result, command outputs, process events and protected receipts under
the fresh private evidence path.
An interrupted or conflicting intake is preserved for inspection. Retry in a
new evidence root and use a new intake ID within that root. File bytes are
flushed and synced. Parent-directory and power-loss durability remain
unmeasured. Destructive cleanup needs separate authorization and exact identity
confirmation.
