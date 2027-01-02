# Architecture

The [roadmap](ROADMAP.md) defines the delivery sequence. The
[migration audit](APPLICATION-AGNOSTIC-MIGRATION.md) tracks the remaining fixed
execution and its replacement criteria. Historical evidence remains bound to
its original source and claim scope.

## Product shape

AIW is an administrator-led laboratory for application installation/use assessment,
comparison and optional adaptation/authoring. **Workbench -> Wizard** is the
product progression; older records use Studio for the latter. Assessment must
stand alone before general packaging. The CLI runs supported portable, standalone EXE and MSI
assessments from administrator-supplied data. The desktop supports offline replay
review and native portable replay preparation, alongside the pinned PowerShell
handoff for MSI replay and the older fixed workflows.

The target architecture is one capability-selected path for an administrator's
application, not one adapter per application. Extend existing typed concepts and
services. Names are descriptive; exact payload identities bind authority. A known
product name or compiled installer hash must not be admission to the new engine.
Unsupported operations produce specific blockers without discarding useful evidence.

```text
Windows desktop / CLI / PowerShell
                |
       shared application services
      /          |             \
protected     verified      plan/review/approval
intake        reporting           |
                          orchestrator + runner
                                  |
                      disposable Windows worker
                                  |
                    typed guest operations + untrusted app
                                  |
                      bounded evidence and terminal receipts
```

The outer worker and selected application-level isolation are separate. An ordinary
process in Sandbox is an in-worker baseline, not ordinary execution on every endpoint.

## Shipped workflows

| Entry point | Service and execution boundary | Retained evidence and limits |
| --- | --- | --- |
| CLI portable `application plan-assessment` and `prepare-assessment` | The shared admin service drives protected intake and the capability compiler. The typed portable guest request runs in an offline Windows Sandbox under Ordinary (standard user) or Classic AppContainer with blocked network intent. A fixed guest SYSTEM collector signs evidence and launches the application with the selected unprivileged token. [Admin service](../crates/aiw-admin-workflow/src/application_assessment.rs), [compiler](../crates/aiw-provider-wsb/src/assessment.rs), [guest collector](../crates/aiw-windows-platform/src/guest_assessment/authenticated.rs). | Retained Read verifies the signed progress and terminal artifact bindings before projection. Comparison checks workflow and content identities and preserves coverage gaps. The four admitted external runs sample declared CLI function, root tokens and cleanup. [Evidence channel](ASSESSMENT-EVIDENCE-CHANNEL.md#chosen-boundary), [sampled evidence](APPLICATION-ASSESSMENT.md#sampled-native-evidence). |
| CLI standalone EXE `application plan-assessment` and `prepare-assessment` | The same service holds the reviewed x64 EXE through preflight and protected intake. The compiler adds a single-file staging step and the authenticated guest collector verifies the staged image before launch inside the offline Sandbox. Ordinary and Classic AppContainer use the same separate plan, approval and Start boundaries as portable assessment. [EXE preparation](../crates/aiw-admin-workflow/src/application_assessment.rs), [EXE staging](../crates/aiw-provider-wsb/src/assessment.rs). | Retained Read uses the shared verifier and records the declared root workflow and cleanup. Standalone assessment excludes installer lifecycle and portable replay packages. Its evidence scope leaves descendants, DLL loading, network denial and effective isolation unmeasured. [Standalone EXE contract](APPLICATION-ASSESSMENT.md#review-a-standalone-exe). |
| CLI `application plan-msi-install`, `run prepare-wsb-msi`, and `run report-wsb-msi-run` | The CLI calls the runner to prepare a typed, exact x64 MSI plan. The guest elevates the fixed machine install inside the offline Sandbox. Discovery checks fresh machine registration and scans registered executable component key paths under Program Files. [Runner preparation](../crates/aiw-runner/src/preparation.rs), [MSI contract](../crates/aiw-provider-wsb/src/imported_msi.rs), [guest dispatch](../crates/aiw-guest-agent/src/main.rs). | Completion-verified MSI evidence binds the install result and exact candidate identities. The bounded scan covers registered key paths. [Install and discovery](APPLICATION-ASSESSMENT.md#approved-msi-installation-and-discovery). |
| CLI reviewed MSI launch or bounded operator window | The runner reopens the verified install-only selection and prepares a fresh, separately approved run. A second offline Sandbox reinstalls the pinned MSI, verifies the exact component and held executable, and launches it as a standard user. The typed plan requests graceful close or waits for the operator to close the window. [Runner report and selection](../crates/aiw-runner/src/assessment_report.rs), [native MSI execution](../crates/aiw-windows-platform/src/guest_msi_product.rs). | The retained result records observed window readiness, user context, exit and cleanup. Current requested-close plans require a posted close request before exit can satisfy that step. A window smoke check leaves task outcomes and effective isolation unmeasured. [Reviewed launch](APPLICATION-ASSESSMENT.md#launch-a-reviewed-msi-entry-point), [operator window](APPLICATION-ASSESSMENT.md#keep-a-reviewed-msi-window-open-for-an-operator). |
| Desktop Workflow replay review and CLI portable and MSI replay package export, verification and preparation | Tauri and the CLI share package verifiers. Portable review accepts an optional baseline for declaration comparison. MSI review requires an independently supplied manifest pin. The desktop rechecks and prepares portable packages for a fresh review directly; for MSI it generates a pinned PowerShell command for manual CLI preparation. MSI launch replay must match fresh install-only evidence before preparing a new launch. [Tauri commands](../gui/src/main.rs), [portable verifier](../crates/aiw-admin-workflow/src/application_package.rs), [MSI verifier](../crates/aiw-admin-workflow/src/msi_replay_package.rs). | Verification reviews package bytes and declarations. Preparation creates fresh review authority and leaves approval and Start separate. Native desktop MSI replay evidence is scoped to the VLC trial and its follow-up. [Portable handoff](APPLICATION-ASSESSMENT.md#cli-service-path), [MSI replay trial](APPLICATION-ASSESSMENT.md#vm107-desktop-replay-trial). |
| Desktop Results Explorer | Opens verified retained selections through read-only services and exports bounded summaries. [Desktop Results](../gui/src/results.rs), [Results Explorer](RESULTS-EXPLORER.md). | Opening or exporting results carries no Start, recovery or retry authority. |

Generic assessment Read and Compare use the protected workspace and admitted
receipt, terminal result and progress. An authenticated completed launch can
include the cumulative owned-job association count from the same query that
verified an empty job. Older reports can omit the count. The Ordinary portable
controls sampled root-only, acknowledged child and timeout cases. These
measurements leave descendant identity, descendant policy and network denial
unmeasured. [Shared report reader](../crates/aiw-runner/src/application_report.rs),
[owned job accounting](ASSESSMENT-EVIDENCE-CHANNEL.md#owned-job-accounting),
[portable control results](https://github.com/nathanmcnulty/app-isolation-workbench/pull/155).

Packaged acceptance for opening generic retained reports is tracked in
[draft #156](https://github.com/nathanmcnulty/app-isolation-workbench/pull/156).

## Shared ownership and remaining fixed paths

- [Schema](../crates/aiw-schema/src/lib.rs) defines typed sources, intent and
  scenarios. Compiler coverage determines which declared operations can run.
  Protected intake and held-object authority stay in the
  [Windows platform layer](../crates/aiw-windows-platform/src).
- The [orchestrator](../crates/aiw-orchestrator/src) owns plan, approval and journal
  validation. The [runner](../crates/aiw-runner/src) imports validated preparation,
  consumes approved Start authority, owns exact provider sessions and verifies
  retained evidence. The [WSB provider](../crates/aiw-provider-wsb/src) defines
  the typed requests and implements the Sandbox protocol. `run status` reads
  retained state. `run recover` is the explicit mutation path.
- [Core](../crates/aiw-core/src) and [evidence](../crates/aiw-evidence/src) provide
  comparison and canonical verification primitives. Project-owned
  [paired controls](PAIRED-NATIVE-APPROVAL.md) measure selected mechanisms.
  Application-specific target and descendant claims require their own observations.
- The fixed Notepad++ document, Bambu Studio and 7-Zip workflows and fixed MSIX
  lifecycle remain in shared service and worker migration code, historical CLI
  readers, and the remaining shared typed execution and developer controls. The
  desktop no longer exposes their named new-authoring IPC or controls; the CLI
  named Notepad++/Bambu assessment, document launch and Bambu bundle authoring
  commands and old preview builder are removed. Remaining recipe selection,
  request dispatch and package assembly are migration work; preserve scoped
  historical evidence and exact recovery. [Migration inventory](APPLICATION-AGNOSTIC-MIGRATION.md#source-inventory-and-disposition),
  [7-Zip assessment](SEVENZIP-ASSESSMENT.md), [MSIX execution](MSIX-EXECUTION.md).
- [MXC](../crates/aiw-provider-mxc/src) remains pinned and planning-only. Its
  research and adoption gate is separate from the implemented Sandbox worker.

## Lifecycles and contracts

Keep three conceptual lifecycles distinct:

- **Assessment:** source/intake, reviewed installation/use, optional baseline and
  candidate, observations, comparison and recommendations.
- **Replay:** drift-checked execution of a validated plan/profile with fresh
  run-specific approval and explicit runtime/data lifetime.
- **Authoring:** reviewed adaptations/capture, package inspection, signing outside
  the worker and validation of the final artifact. Packaging is not required to assess.

These are architectural responsibilities, not a claim that one generic
`AssessmentRun`, `LaunchRun` or `AuthoringRun` type implements the whole journey.

Existing `aiw.dev/v0alpha2` projects use typed `ApplicationSource`, `IsolationIntent`,
`ExecutionProvider` and `Scenario`. Legacy projects migrate non-destructively into
new reviewed revisions. The `aiw.dev/run-plan/v0alpha3` contract binds the canonical
project revision and WSB workspace evidence; earlier unbound plans remain readable
but cannot authorize mutation. Namespaced metadata/extensions cannot execute code
or control privileged behavior.

Each supported mechanism binds the applicable source identity, installation or
staging operation, entry point, argument vector, working directory, user context,
inputs, assertions, boundary, observation scopes, budgets and cleanup in its
versioned contracts. Discovery produces candidates for a new review. An exact
retained selection is evidence for preparation, and launch requires fresh approval.

Authoritative state remains inspectable files: immutable project revisions,
hash-bound plans/approvals, append-only events/evidence, artifacts and terminal
receipts. Any UI index is disposable, never authority. Preserve held-file identity,
exact plan/session binding, complete provenance and receipt-last publication.

## Execution and recovery boundary

Installers and applications run only in approved disposable Windows Sandbox/VM
workers. The host performs protected intake, planning, review, reporting and
bounded orchestration. Do not expose a general privileged shell, script/path/query
verb or persistent SYSTEM service to implement the generic workflow.

Use reusable MSI/reviewed EXE/portable mechanisms. Unknown install semantics require
a bounded operator checkpoint or a capability blocker, not guessed flags. Catalog
metadata, scripts, application output, AI text and window titles are untrusted data.
Acquisition/dependencies/network/device permissions are separate explicit inputs.

Keep native process image/handle checks, safe shell-free argument quoting, bounded
output, deadlines, job ownership and exact cleanup. A driver control must prove
exit/output/timeout behavior before vendor trials. Fresh controlled state is needed
for each comparison role. Cancellation or recovery may act only on the exact owned
session, never another session with a similar name.

Windows mutations use held workspace authority and owner/SYSTEM-protected
coordination. Preserve lock/lease ordering and persisted provider transactions.
Read-only `run status`/reporting must not repair state; `run recover` is explicit.
Legacy recovery remains limited to the authority its original version recorded.

Administrator [prepared discard](WINDOWS-SANDBOX-AUTOMATION.md#discard-an-imported-golden-probe-preparation)
uses the exact 19-object golden-probe tree. It uses a protected external
checkpoint, an immutable depublish commit, an exact non-replacing rename,
hash-chained pre-disposition records, held-handle deletion and a terminal receipt.
Recovery preserves foreign or ambiguous state. Completion requires both the
exact disposition chain and physical absence. The private proof covers strict
reopen recovery after process interruption. Parent-directory and power-loss
durability remain unmeasured.

The public discard PR records native validation for the administrator command
and staged recovery. AIW admits trusted Store versions from 0.8.107.0 upward
when the reported version and supported wire protocol agree. Discard binds the
exact prepared provider identity. General retained workspace shapes require
their own design and verification.
[Private proof](https://github.com/nathanmcnulty/app-isolation-workbench/pull/48),
[Public discard evidence](https://github.com/nathanmcnulty/app-isolation-workbench/pull/150).

## Evidence and comparison rules

Keep raw artifacts, normalized observations, function assertions, boundary checks
and recommendations distinct. The report must answer independently:

- Which exact app/input/workflow was exercised, and what passed, failed or did not run?
- Were baseline and candidate comparable, and which differences were intentional?
- What boundary/policy was requested, and what was actually measured on the target
  and required descendants? Which allowed/denied controls support each claim?
- Which collectors/scopes were available, incomplete, missing or inapplicable?
- What lifecycle/cleanup was observed, and what remains to recover or preserve?
- If requested, what adaptation/package is feasible and what additional checks remain?

Hash/receipt consistency is not authenticity against an administrator inside the
guest. State collector trust and corroboration limits; independently observed
process/boundary evidence is still required for claims the guest cannot establish.

Do not compress these into an `isolation-ready` boolean. A function pass does not
prove safety, a file change does not prove a dependency, and an absent event does
not prove denied access when capture is incomplete. UI/operator statements are
not automatically verified output assertions. Preserve valid completed observations
when another stage fails. Never infer incompatibility from driver/preflight failure.

Version semantic extensions explicitly and map historical fields conservatively.
Keep old evidence verifiable without changing its bytes or filling missing
observations. Legacy readers may project historical facts but cannot authorize
new execution or satisfy a new claim absent from the old evidence.

## Provider and packaging boundaries

Direct Windows Sandbox is the implemented outer worker. Classic AppContainer,
MXC ProcessContainer/BaseContainer/PSEC, MXC IsolationSession, Linux/WSLc and
experimental micro-VM backends have different capabilities; a shared schema does
not make them interchangeable. An unavailable or wrong-OS provider is a useful
capability result, not an app failure. [Selection research](MXC-ASSESSMENT-SELECTION.md)
and the [roadmap](ROADMAP.md#provider-research-and-later-expansion) explain the scope.

Declare minimum claim-specific controls before running. Preserve requested and
effective tier/policy, target/descendant evidence, denial/allowed controls,
completeness and cleanup. No silent fallback, automatic host-DACL mutation or
capability widening may produce an isolation pass. Outer offline Sandbox settings
do not prove inner network enforcement.

MSIX delivery is separate from `mediumIlFullTrust`, classic AppContainer and preview
App Silo runtime boundaries. Full-trust fallback cannot satisfy an isolation claim.
Optional package capture uses approved disposable workers and pinned tooling;
include capture drivers and other setup side effects in the plan. Reviewed PSF
remediation is not arbitrary script authority. Master Packager is manual handoff
only. Sign outside the untrusted worker and bind final signed bytes to fresh
validation. Outputs and third-party content stay outside this repository/releases.

The controller's portable MSIX assembler and signed-copy verifier, the
generic lifecycle worker and the machine runtime observation share one
internal fixed PowerShell process transport. The controller selects a closed
compiled operation and passes verified JSON, not an operator-authored script.
The lifecycle worker retains its owned, exact compiled script and 300-second/
256 KiB result limits; runtime observation retains its 45-second/64 KiB limits.
The controller accepts large package manifests without these worker limits.
All capture input/output concurrently and require bounded pipe completion
after process exit; this is not a process-tree cleanup or isolation claim.

## Intake version boundary

File and portable-directory intake receipts emit `v0alpha2`. After validating the
complete native EA set, intake excludes only the kernel-managed
`$KERNEL.PURGE.SEC.FILEHASH` cache from canonical EA authority and independently
verifies payload SHA-256. Other allowed EA values, identities, ACLs, names, streams
and payload hashes remain authoritative. Unknown EAs and standalone FILEHASH on
directories are rejected. `v0alpha1` requires fresh import, not reinterpretation.
The fixed-tree discard contract retains exact cache binding. Download-stream
normalization has its own [versioned policy](DOWNLOAD-METADATA-INTAKE.md).
The [intake acceptance record](IMMUTABLE-SOURCE-INTAKE.md) distinguishes
receipt-bound source identity, separately inspected metadata and native proof.

## Local AI, distribution and host scope

Optional local analysis consumes bounded verified evidence and returns cited
advisory text. It has no authority to change deterministic results, execute an
adaptation, grant permissions, sign or deploy. No automatic telemetry is required.
If a chosen dependency/provider has diagnostics behavior, review its exact version
and disclose it before adoption; a roadmap does not opt the user in.

Publish AIW tools, contracts, project-owned controls and applicable dependency
notices, not vendor applications/configuration or generated product bundles.
The [repository scope](REPOSITORY-SCOPE.md) and [release gates](RELEASE-GATES.md)
apply to source and built artifacts. Current desktop publication remains paused.

The initial host target is Windows 11 24H2+ x64, with exact servicing build/runtime
and request-specific capability checks. Windows 10, broad ARM64, fleet management
and enterprise compliance certification are outside the first generic release.
