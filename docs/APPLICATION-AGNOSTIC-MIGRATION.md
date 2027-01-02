# Application-neutral migration audit

Reviewed 2026-11-08 against main `b27942a6a71561395ff462083a79d350aac93d15`
and cleanup `df6f3295c43dbd6636e68526dd0c8d078abc8d68`. Those revisions date
the original source inventory and deletion criteria. The audit expands
[issue #108](https://github.com/nathanmcnulty/app-isolation-workbench/issues/108)
and [R0-R5 of the roadmap](ROADMAP.md#current-delivery-sequence).

## Shipped replacements and remaining work

| Replacement | Evidence and remaining migration |
| --- | --- |
| [Portable CLI assessment and replay](APPLICATION-ASSESSMENT.md#cli-service-path) | One capability-selected compiler, typed guest protocol, protected preparation and verified retained reporting use external application data. Four authenticated runs cover two external workflows under Ordinary and Classic AppContainer. Keep the initial failed database baseline, and carry coverage gaps through every comparison. Broader descendant and policy measurement remain open. [Sampled native evidence](APPLICATION-ASSESSMENT.md#sampled-native-evidence). |
| [Offline MSI discovery and reviewed launch](APPLICATION-ASSESSMENT.md#review-a-machine-msi-install) | Protected exact x64 MSI intake and retained executable selection enable a fresh reviewed launch, including a bounded operator window mode. Sampled discovery, fresh replay and window smoke checks leave broader MSI and EXE normal-use workflows open. |
| [Desktop replay review and pinned PowerShell preparation handoff](ARCHITECTURE.md#shipped-workflows) | Shared package verification is available for portable and MSI replay. Native MSI replay review and handoff were sampled with VLC. General desktop intake, preparation, approval, execution and results remain R4 work. [Desktop MSI replay trial](APPLICATION-ASSESSMENT.md#vm107-desktop-replay-trial), [R4](ROADMAP.md#r4---one-administrator-path-and-truthful-reports). |

**Desktop retirement slice:** the ordinary desktop no longer offers named
Notepad++/Bambu bundle creation, fixed document/assessment trials, enrolled
VM107 Notepad++ MSIX execution, fixed paired controls or the 7-Zip comparison
as new authoring actions. The corresponding IPC handlers, generated commands,
window permissions and obsolete picker/render state are removed, not hidden.
Read-only historical readers/summary and verified document export, exact
recorded-worker cancellation/recovery and their verifiers remain. Use the
matching verified historical package when a retained report or export requires
original named manifest/project/agent assets.

**CLI retirement slice:** the named `admin assess`, `admin launch-document`,
`package export-wsb-bambu`, `package import-bambu`, and `run prepare-wsb-bambu`
commands and unused `build-preview-package.ps1` named authoring builder are
removed. Historical Bambu bundle verification/reporting, verified document
export, exact recovery/cancellation and the existing preview verifier remain.
Use the original verified historical executable or [pinned earlier source](CLEAN-HOST-PREVIEW.md)
for the old authoring record, not the current CLI. Shared typed MSI commands,
including the local-settings developer regression, and paired/7-Zip controls
still cover distinct mechanisms. The remaining fixed CLI/service, guest and
runtime paths remain migration code; no generic Notepad++ document, Bambu export
or 7-Zip archive parity is claimed. Retiring the remaining execution paths
requires transferred regressions and the [R5 matrix and holdout](ROADMAP.md#r5---prove-generality-and-retire-fixed-execution).
Generic authoring is downstream. [Draft PR #111](https://github.com/nathanmcnulty/app-isolation-workbench/pull/111)
is paused as a legacy research record. Its lifetime, image and job-accounting
mechanisms require independent integration and tests in the generic collector
before they can support descendant coverage.
[Stabilization disposition](https://github.com/nathanmcnulty/app-isolation-workbench/issues/143#issuecomment-7245669707).

## Boundary and migration strategy

Use one generic path, extending the existing project/intake/scenario and
orchestrator/runner boundary. Preserve working safety mechanisms; move application
facts into validated data; retire product dispatch. Do not delete retained evidence
or weaken its verifier to make migration easy. Existing fixed execution can remain
visible as a legacy path only while its replacement is built and reviewed; it may
not expand or become a gate on the new path. Freeze new product-specific adapters.

A new application may provide data: exact source identity, install mechanism and
reviewed arguments, entry-point candidates, input fixtures, declared operations,
output assertions and observation scopes. It may not supply executable plugins,
privileged callbacks, embedded scripts or a product-specific compiler. A generic
mechanism must be justified by reusable behavior, not a renamed brand branch.

## Source inventory and disposition

This inventory records the original fixed coupling targeted for retirement.
Use the shipped replacements above to trace the current generic paths. R5 still
requires a repository-wide symbol/call-site audit and deletion evidence.

| Surface and inspected source | Fixed coupling audited | Replacement and retirement condition |
| --- | --- | --- |
| [Schema](../crates/aiw-schema/src/lib.rs) and [schemas](../schemas) | `ApplicationSource` and `ScenarioStep` are generic, but accepted steps exceed live executor coverage. | Extend/version these concepts; publish capability validation and reject unsupported steps explicitly. Preserve old wire meanings. |
| [CLI](../crates/aiw-cli/src/main.rs) | Product selection and separate MSI/Bambu/7-Zip command families. | Named Notepad++/Bambu new-authoring entry points removed. Preserve shared typed MSI and remaining developer controls, explicit retained Bambu reports/verification, document export and exact recovery. Transfer remaining execution regressions before further retirement. |
| [Admin service](../crates/aiw-admin-workflow/src/lib.rs), [packaging](../crates/aiw-admin-workflow/src/packaging.rs), [7-Zip](../crates/aiw-admin-workflow/src/sevenzip.rs), [MSIX](../crates/aiw-admin-workflow/src/msix.rs) | Fixed product IDs, asset manifests, scenarios and package recipes; closed installer expectations. | Generic intake/plan/review/start services and runtime assets; independent source identity supplied at run time. Preserve approval, separate Start and safe export services. |
| [Scenario compiler](../crates/aiw-provider-wsb/src/scenario.rs), [Bambu](../crates/aiw-provider-wsb/src/bambu_scenario.rs), [7-Zip](../crates/aiw-provider-wsb/src/sevenzip.rs), imported requests | Fixed paths/process names, stage sequences, installer hashes and result shapes. | One typed capability-selected compiler/protocol. Fixture paths/arguments/assertions become declarative data. Retain legacy validation only for old evidence/recovery. |
| [Guest dispatch](../crates/aiw-guest-agent/src/main.rs) and its workload modules | Product-specific request variants and execution. | Generic bounded operations and version dispatch. Remove legacy new-execution variants after regression transfer; retain no arbitrary shell verb. |
| [Windows platform](../crates/aiw-windows-platform/src) `guest_msi`, `guest_document`, `guest_bambu`, `guest_sevenzip`, `guest_standard_user`, `control_appcontainer` | Reusable native safety and file/process primitives mixed with fixed application logic. | Extract held installer/image validation, reviewed MSI/EXE preparation, standard-user launch, job/deadline/output/cleanup, and measured policy controls. Delete product workflow assembly only after portable and native negative tests cover extracted behavior. |
| [Runner](../crates/aiw-runner/src) preparation/session/report/bundle/profile modules | Shared custody/recovery core plus product-specific preparation, report, package and replay contracts. | Use the shipped generic preparation, verified reporting and replay machinery where its capabilities cover the workload. Extend coverage through the same transaction authority. Keep legacy readers separate from new run authorization. |
| [Core](../crates/aiw-core/src), [orchestrator](../crates/aiw-orchestrator/src), [evidence](../crates/aiw-evidence/src), [probe](../crates/aiw-probe/src) | Reusable comparison, approvals, journals, hashes and host/intake observations; some actions bind fixed WSB workspaces. | Reuse rather than create another verdict engine. Review contract changes that let generic preparation enter authoritative state; never accept caller summaries as verified results. |
| [Desktop backend](../gui/src/main.rs), [Results](../gui/src/results.rs), [frontend](../gui) | Product pickers, package branches, hard-coded application/function projections. | Named new-authoring picker/control/IPC/permission branches removed. Generic action/identity/function data from shared services; retain read-only versioned historical projections, verified export and exact recorded cleanup/recovery. UI selections cannot bypass service validation. |
| [MSIX worker](../crates/aiw-msix-worker/src), [VM scripts](../scripts/vm-msix), [packaging](../packaging) | Fixed Notepad++ capture/execution/manifest assets. | Defer generic authoring to R6. Preserve existing historical verification and exact recovery, not a new fixed app distribution route. |
| [Fixtures](../fixtures), [examples](../examples), [PowerShell](../powershell), [tests/scripts](../scripts) | Fixed workflow inputs, test assertions, developer/operator handoffs. | Project-owned fixture data and generic mechanism tests. Keep historical application instructions dated; external vendor payloads stay external. Audit generated fixtures as well as source. |
| [Hosted workflows](../.github/workflows), desktop builders and verifiers | Prior release layout still expects product assets. App-MSIX workflow and installer-bundling builder removed; desktop candidate jobs paused. | AIW-only tools/contracts/project-owned controls and required dependency notices. Review output inventories, archive contents, signing and publication before resuming. Never treat a passing source-content scan as a release-archive audit. |

## Required contracts before implementation broadens

1. **Source and acquisition record:** exact local file or portable manifest hash;
   catalog/publisher provenance, observed signature, architecture/scope, dependencies
   and input hashes. A rolling URL or bootstrapper identity does not bind later bytes.
   Catalog metadata cannot authorize switches, networking or downloaded execution.
2. **Plan and discovery:** source identity, supported installation mechanism, bounded
   entry-point discovery, validated executable/argument vector/working directory,
   user context, requested boundary, observation scopes, deadlines and cleanup.
   Ambiguity or new authority requires review; no automatic first-EXE selection.
3. **Worker operations:** closed typed operations with held paths/identities and
   resource limits. Operator checkpoints have a bounded purpose and deadline, not
   unrestricted host access. Newly supported generic primitives need their own
   tests, not an escape hatch for a difficult fixture.
4. **Evidence:** durable stage records, actual executable/process identities,
   assertions and their sources, collector availability/completeness, output identity,
   provenance, failure and cleanup. Separate observed artifacts from operator claims.
5. **Comparison:** bind baseline/candidate revisions and explicitly allowed policy
   differences, with comparable clean environments and source/inputs/workflow/user.
   Baseline failure, driver failure and incomplete capture cannot be isolation blame.
6. **Results:** render facts from verified retained evidence. Preserve not-run,
   failed, unmeasured and not-applicable distinctions; version changes must not
   silently create observations absent from historical records.

These are design obligations. They do not introduce new wire schemas in this
change; each implementation slice must specify its actual versions and migration.

## Deletion checklist

- [ ] Trace every product enum/name/hash/path decision to fixture data, mechanism,
  historical reader/recovery or a specific production deletion.
- [ ] Extend the shipped generic intake/plan/service/guest/report path to the
  required matrix without fixture-registry membership, product hash allowlists
  or per-app compilation.
- [ ] Transfer ordinary-user launch, custody, timeout, output, denied-access and
  cleanup regressions from existing paths before removing their mechanisms.
- [ ] Exercise current reference workflows as data on the generic path; compare
  declared semantics, not rewritten old receipts or fabricated identical history.
- [ ] Remove app-specific new-execution CLI/UI selections, request dispatch,
  compilers, fixed recipe/package assembly and product publication assets.
- [ ] Keep needed legacy receipt readers and exact recovery narrowly separated;
  verify that old records cannot authorize new generic runs or bypass new approval.
- [ ] Preserve frozen historical schema meanings and original hashes. Legacy data
  may be displayed or migrated into a new reviewed project, never upgraded to proof.
- [ ] Audit source and generated release inventory for vendor binaries/configuration,
  installer download/bundle steps, opaque archives and accidentally public evidence.
- [ ] Add contract/architecture checks: fixture display-name changes do not change
  acceptance; payload drift invalidates approval; unlisted identities can use
  supported capabilities; unknown operations and executable recipe hooks are rejected.
- [ ] Complete the seven-fixture matrix and independently chosen post-implementation
  holdout with a completed declared normal-use workflow and no product code change.
  Exercise the required mechanism classes; blockers alone are not a passing matrix.
  Record genuine unsupported mechanisms.
- [ ] Reconcile docs, examples, help text and released UI with the final capabilities;
  pass required checks and independent exact-head review before calling R5 done.

## Test plan and evidence expectations

Use project-owned controls to verify the driver before any vendor application.
Test unknown operations, unsafe arguments/path escape, reparse/link substitution,
changed payloads, stale/tampered approvals, child-process surprises, output/evidence
loss, timeouts, cancellation, interrupted receipt publication and cleanup conflicts.
Do not delete foreign state during recovery. Driver controls, unit/synthetic results
and real-app trials are different evidence classes.

Run representative MSI, EXE, portable and multiprocess workflows in fresh workers;
retain exact inputs/environment and repeat selected cases for nondeterminism.
An output content comparison need not require byte-identical archive containers
when timestamps/metadata are outside the declared semantic assertion. Report an
unexplained difference rather than invent its cause.

For GUI steps, verify open/edit/save/reopen or another observable task outcome,
not a window appearing. Browser local-content tests do not cover internet access,
authentication, updates, extensions, downloads or every browser child. Printers,
physical devices and live accounts require separate authorized scenarios.

A release review must inspect both the generic path and what was actually deleted.
A new generic facade over the same product switch fails this migration even if
all original fixture tests stay green.
