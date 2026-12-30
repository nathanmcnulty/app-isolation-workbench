# Release gates

Updated 2026-11-08. These are the gates for the application-neutral recovery in
[the roadmap](ROADMAP.md). Existing signed alphas and exact fixed-profile trials
remain [historical evidence](RELEASE-GATES-HISTORY-2026-11-08.md), not proof these
gates are complete. The reviewed application-neutral desktop layout permits a short-lived unsigned development build in existing CI, retaining only non-executable qualification records until dependency notice review is complete. Signing, signed assembly and publication stay paused until the public distribution checks are reviewed.

## Documentation and source integration

A reviewed documentation/scope change may merge without claiming generic-engine
or release acceptance. Require exact-head independent review, link/content checks,
applicable repository governance and required hosted CI. A local unavailable tool
or Windows-only check is a disclosed limitation, not a pass. Do not start another
installer trial merely to rewrite historical findings.

Distribution cleanup also changes scripts/tests/assets; apply their checks in
addition to documentation checks. Preserve original native evidence and external
fixture trust pins. Do not relabel synthetic test fixtures as native acceptance.

## First generic assessment release

| Gate | Required evidence |
| --- | --- |
| Application-neutral authority | One shared plan/service/guest/report path. Unknown app names do not block supported mechanisms. Exact payload, inputs, operation/policy and environment bind approval. No product enum, compiled hash catalog or executable recipe plugin is needed for a new app. |
| Useful assessment before packaging | Administrator supplies an app and declared workflows, inspects/reviews/approves the plan, separately starts a disposable worker, and receives observed requirements, functions, failures, gaps and safe next steps without first creating a package. |
| Mechanism coverage | Actual completed ordinary-use workflows exercise MSI, reviewed EXE, portable, multiprocess and GUI/operator-assisted capabilities across the seven-fixture corpus. Every declared fixture is attempted through the same engine with per-stage outcomes; a table containing only blockers is not sufficient. Candidate incompatibility is a valid truthful result. |
| Independent holdout | After implementation is fixed, select an app absent from the fixture corpus and complete a declared normal-use workflow through the released path using only intake/scenario data, without product production changes or rebuilding for identity. If a generic capability must change, review it and choose another holdout afterward. |
| Meaningful comparison | At least one supported candidate runs the same generic workflow under comparable clean baseline/candidate conditions. Required target/descendant/policy controls, evidence completeness and cleanup support only the claims they measure. A broken baseline/driver cannot yield isolation incompatibility. |
| Truthful results | Function, comparability, effective restrictions, collector completeness and cleanup remain separate. Failure, interruption, not-run and unmeasured cases retain valid observations. Retained viewing/export cannot execute, recover or mutate a run; historical evidence is not upgraded to new-schema proof. |
| Safety and recovery | Negative tests cover unknown operations, unsafe/path-escaped input, substitution/drift, stale approval, missing evidence, unexpected descendants, cancellation, timeout and cleanup conflict. Exact ownership is preserved; no foreign-session stop, automatic widening or full-trust fallback. |
| Product adapter retirement | Reviewed deletion checklist removes superseded new-execution product paths and fixed publication assets. Any retained product reader/recovery path has a documented historical purpose and cannot admit a new run. |
| Usable GUI/CLI | Shared services implement intake -> plan -> review/approve -> separate Start -> run -> report/compare/export. Missing prerequisites, ambiguity and failure have understandable next actions. No compiler, internal JSON hand-editing or developer-specific paths are required for the normal UI flow. |
| Repeatability and limits | Repeat representative MSI, EXE, portable and multiprocess cases on fresh workers, record declared time/resource budgets and nondeterminism, preserve interrupted attempts, and publish exact supported host/provider limits. No universal performance or compatibility claim. |

Acceptance evidence must identify source revision, tool/package hashes, acquired
payload/input identities, OS/provider versions, approved plan, run/evidence roots,
completed stages, gaps and cleanup. Fresh worker evidence is not endpoint-wide
proof. Native Windows checks, project-owned controls, synthetic/unit tests and
operator statements are reported separately.

## AIW-only distribution gate

Before resuming a public desktop workflow:

- Replace fixed product assets/builders with an application-neutral inventory of
  AIW binaries, generic contracts, project-owned controls and necessary dependency
  notices. Runtime requires separately supplied app inputs; do not fetch/ship
  installers, extracted vendor content/configuration or generated app packages.
- Audit both tracked source and the assembled release archive. The repository
  content check is useful but does not inspect every encoding, historical commit,
  old release or generated artifact. Closed inventory/provenance checks remain
  necessary. Do not delete prior releases/history as a side effect of this gate.
- Resolve target/features in both Rust workspaces; review applicable dependency
  licenses/notices and source obligations. The Unlicense applies only to original
  project-owned material and does not relicense tested apps or earlier releases.
- Build from a clean exact source revision, bind binaries/guest/contracts/verifier
  identities, preserve upstream signatures and keep signing outside workers.
  Verify signed published bytes, authenticated provenance and inventory before
  claiming public-download acceptance.
- Have an independent operator use the packaged generic workflow on a separate
  supported clean environment with independently supplied app inputs. Cover one
  real-use success, a useful blocked/failed result, cancellation, retained reopen,
  export refusal and exact cleanup. Clearly label automation versus human evidence.
- Publish capabilities, evidence limits, ephemeral data/export warnings, retention
  and recovery instructions. Required integration CI must pass for the actual head;
  successful assembly or signing alone is not runtime acceptance.

The first generic release is still experimental. A precise unsupported operation
is acceptable; a product-name allowlist disguised as a capability check is not.

### Verify an AIW-only staging directory

The [staging verifier](../scripts/verify-assessment-distribution.ps1) checks a flat
directory containing `aiw.exe`, `aiw-desktop.exe`, `aiw-guest-agent.exe`,
`aiw-control-fixture.exe`, `LICENSE`, `README.txt` and
`THIRD-PARTY-NOTICES.txt`. These names are fixed. The verifier refuses extra or
missing entries, reparse paths, named data streams, and changed member bytes.
Keep the staging directory under the assembler's control. Leave its location and
contents fixed during verification. The result records the observed state.

Keep the reviewed UTF-8 JSON inventory separate from the staging directory.
The inventory limit is 16 KiB. Its `schemaVersion` is
`aiw.dev/assessment-distribution/v0alpha1`, its
`sourceRevision` is the full lowercase Git revision, and its `target` is
`x86_64-pc-windows-msvc`. The `files` array records each member once with its
exact `path`, integer `sizeBytes` from 1 byte to 128 MiB, and lowercase `sha256`.
Obtain the expected inventory SHA-256 and source revision independently of the
staged package. Pass those reviewed values and the staged paths on Windows in
stable x64 PowerShell Core 7.6 or later.

```powershell
./scripts/verify-assessment-distribution.ps1 -PackageRoot $stagedDirectory `
    -ManifestPath $reviewedInventory -ManifestSha256 $reviewedInventorySha256 `
    -SourceRevision $reviewedSourceRevision
```

Success returns JSON with `exactInventory: true` and the verified identities.
It establishes agreement with the reviewed inventory. Release acceptance still
requires build provenance, dependency notice review, signature and archive
verification, and clean-environment operation. Only the owner/main unsigned development qualification is enabled; this is not public-release approval.

### Verify a flat AIW-only ZIP

Use the same verifier and independently reviewed inventory to audit the ZIP in
place. Keep the ZIP on a fixed local volume and its location stationary. Obtain
the expected SHA-256 for the final ZIP independently of the file being checked.
Keep the inventory outside the ZIP.

```powershell
./scripts/verify-assessment-distribution.ps1 -ArchivePath $candidateZip `
    -ArchiveSha256 $reviewedZipSha256 -ManifestPath $reviewedInventory `
    -ManifestSha256 $reviewedInventorySha256 -SourceRevision $reviewedSourceRevision
```

Use a single-volume ZIP32 archive with a central directory of at most 1 MiB
and a standard footer without a comment or trailing data. The archive must
contain exactly the same seven case-sensitive, top-level regular files. The
verifier refuses encrypted members, reparse paths to the ZIP and named data
streams on it. ZIP bytes are capped at 897 MiB, including container
overhead. The verifier checks reported member sizes and SHA-256 hashes of
the logical file bytes exposed by the .NET ZIP reader, with reads bounded
by the pinned lengths plus one byte per member. Pinned content is capped
at 128 MiB per member and 896 MiB in total. The ZIP stays open for read-only
verification without extracting or running its contents.

Success adds `archiveSha256` to the verification JSON and records agreement
with the independently supplied archive and inventory hashes. Build and
publisher provenance, signature validation, and clean-environment operation
require separate evidence.

### Generate a candidate inventory

Use the [inventory generator](../scripts/new-assessment-distribution-inventory.ps1)
with the reviewed core, desktop and text directories described below. Keep the
input directories and output parent stationary on fixed local volumes. Supply
the exact build revision and a fresh output path.

```powershell
$inventory = @{
    CoreDirectory = $reviewedCoreOutput
    DesktopDirectory = $reviewedDesktopOutput
    TextDirectory = $reviewedDistributionText
    SourceRevision = $reviewedSourceRevision
    ManifestPath = $freshCandidateInventory
}
./scripts/new-assessment-distribution-inventory.ps1 @inventory
```

The command emits the new inventory path. An independent reviewer verifies the
build and notice provenance, checks the inventory against the inputs, and supplies
its SHA-256 and source revision for assembly.

### Assemble an offline staging handoff

Use the [assembler](../scripts/assemble-assessment-distribution.ps1) with
the independently reviewed inventory and three ordinary input directories.
The core directory supplies the CLI, guest agent and control fixture, the
desktop directory supplies the desktop executable, and the text directory
supplies the license, README and third-party notices. The four executables
must come from reviewed builds for the inventory's exact source revision and
target. Match the project license and README to the revision and supported
scope. Keep a separate review record for the notices that ties their SHA-256
to both Cargo lockfiles, the selected Windows target/features and the licenses
and notices of the distributed dependencies and bundled components.

```powershell
$assembly = @{
    CoreDirectory = $reviewedCoreOutput
    DesktopDirectory = $reviewedDesktopOutput
    TextDirectory = $reviewedDistributionText
    ManifestPath = $reviewedInventory
    ManifestSha256 = $reviewedInventorySha256
    SourceRevision = $reviewedSourceRevision
    OutputDirectory = $freshHandoffDirectory
}
./scripts/assemble-assessment-distribution.ps1 @assembly
```

Use fixed local volumes and keep input and output namespaces stationary during
assembly. The destination parent must be assembler-controlled, outside the
source checkout, and have at least 10 GiB free. Success publishes a new handoff directory with
the seven files under `package/` and a byte-for-byte copy of the reviewed
inventory as `inventory.json` beside it. The JSON output identifies the
package and inventory paths. Use the separately supplied revision and
inventory hash for independent verification.

Add `-IncludeArchive` to also create `aiw-assessment.zip` beside `package/` and
`inventory.json`. The assembler writes the same seven files as flat entries in
a fixed order. Before publishing the handoff, it runs the [ZIP verifier](#verify-a-flat-aiw-only-zip)
in place against the reviewed inventory and the newly computed ZIP hash.
The JSON result then includes `archivePath` and `archiveSha256`. Review the
published candidate independently and supply its ZIP hash separately when
verifying a handoff. Signing, provenance, and clean-environment operation
require separate evidence.

### Stage reviewed inputs for the separate signer

Build the core tools and desktop independently from the same clean Windows x64
source revision, using the approved build cache. Retain reviewed build
identities and SHA-256 for each of the four executables. Supply the exact
reviewed license, assessment-only README, and dependency notices; missing or
unreviewed notices cannot be replaced with a placeholder for a real candidate.
The inventory reviewer ties those inputs to their source/build records and
supplies the expected inventory digest independently.

Reuse the assembly arguments above, with a fresh signing input directory:

```powershell
$assembly.OutputDirectory = $freshSigningInputDirectory
./scripts/assemble-assessment-distribution.ps1 @assembly -StageSigningInputs
```

This stages exactly seven pinned files and refuses `-IncludeArchive`. The
sibling `signing-inputs.json` binds the content-derived artifact ID, exact
source revision, target and inventory SHA-256; the command also returns the
receipt SHA-256. Retain these hashes independently of the staged files.
Transmit only this verified handoff to the separately authorized signer.
Neither the receipt nor the inventory verifies existing signatures, performs
signing, or marks the inputs release-ready.

After authorized signing, independently verify the publisher and timestamps
and create a **new** inventory for the final signed files. Assemble the release
archive against that new pin. The clean operator's enrolled guest agent hash
must identify the signed bytes, never the signing-input build hash.

## Optional replay and package gate

Assessment release does not require this gate. When delivering an administrator's
replay profile or package, consume the same validated generic plan and require:

1. Exact app/agent/provider/policy/OS/input provenance and drift rejection, with
   new run-specific approval and explicit lifetime/data/export behavior.
2. Reviewed adaptation/grant differences and affected workflow/canary revalidation;
   no automatic permission expansion or disabled application protections.
3. Fresh-worker install, declared functions, data handling and uninstall for the
   final output. Update/reboot and other lifecycle claims need their own evidence.
4. Signing outside the untrusted worker and validation bound to final signed bytes.
   Full-trust MSIX is packaging, not an isolation result. Semantic reproducibility
   must state which differences are allowed.
5. Local/private output outside the source and AIW releases. The administrator
   obtains vendor inputs and is responsible for any redistribution rights.

## What does not gate useful assessment

Every app passing, every MXC/backend implemented, universal conversion, MSIX
creation, a commercial tool, central telemetry, community feedback, broad tracing,
fleet deployment and a repository rename are not release prerequisites. Only
claim capabilities actually implemented and measured for that release.
