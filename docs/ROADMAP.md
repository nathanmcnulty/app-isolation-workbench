# Roadmap

This is the current product direction and delivery order.
[Issue #108](https://github.com/nathanmcnulty/app-isolation-workbench/issues/108)
records the original application-neutral recovery plan and is closed. The
delivery gates below track the outstanding scope. [Repository scope](REPOSITORY-SCOPE.md)
sets publication and licensing boundaries.

The current desktop supports generic MSI, EXE and portable application assessment,
retained results, optional capture, replay, MSIX packaging and signed-package
testing. The status below distinguishes implemented workflows, sampled evidence
and the remaining capability gaps.

## Product decision

Build a free, community Windows workbench that helps IT administrators assess
**an application they supply**, understand observed requirements and failures,
compare ordinary and isolated behavior, and decide what to do next. It is not an
application store, a repackaged-app collection, or a supported-product catalog.

**Workbench -> Wizard** describes the progression from useful assessment to
guided adaptation and optional packaging. Earlier documents call the latter
Studio. No repository rename is required. Keep **Assess -> Adapt -> Package ->
Validate**, but make assessment useful without a package, known product recipe,
complete containment verdict, or every backend being implemented first.

The recovery decision is to build one generic path and retire product-specific
execution after its reusable mechanisms and regression coverage are transferred.
Do not add another named application adapter, rename fixed adapters to make them
look generic, or replace them with an executable plugin registry. During migration,
label existing fixed paths honestly; they are not the generic path.

An unknown application name is never a rejection reason in the new engine.
A supported source/operation may run under a reviewed plan; a missing capability
must yield a precise blocker and any useful completed observations. Application
identity, payload hashes and approved authority remain mandatory, but hashes are
per-run inputs, not a compiled catalog admitting only known applications.

## Intended administrator journey

This is the target journey, not a claim that today's desktop implements it.

1. **Supply an application and goal.** Select a locally acquired MSI, EXE or
   portable directory, representative inputs and the workflows that matter.
   Record provenance and exact bytes. Acquisition is separate from execution;
   an online bootstrapper is not the installed application. Keep vendor payloads,
   generated packages and private evidence outside the source repository.
2. **Inspect and scope.** Inspect source metadata, host/worker capabilities and
   dependencies without running the application on the host. Declare what the
   test can measure, what requires an operator and what will remain unknown.
3. **Prepare and review a bounded plan.** Choose the installation mechanism,
   entry point, argument vector, user context, inputs, output checks, observation
   scopes, deadlines, cleanup and candidate policy. Resolve ambiguous discovery
   explicitly. Review authority, data lifetime/export, network/device requests
   and prerequisites; bind approval to the exact plan. Start remains separate.
4. **Exercise normal use in a disposable worker.** Install or stage the app,
   discover/review entry points, and perform real tasks, not only launch/exit.
   Typed automation, agents using approved worker controls, and human checkpoints
   can complement each other. Record which method supplied each observation.
   A new executable target or authority outside the reviewed plan needs a fresh
   bound review before launch; discovery is not blanket execution permission.
5. **Read a useful assessment.** Show installation/use results, actual processes,
   scoped changes, observable requirements, artifacts, failures and gaps. An
   observed file access or installer dependency is not proof of a minimal runtime
   requirement. The report can be useful before any isolation candidate runs.
6. **Compare when supported.** Repeat the same workflow in clean comparable
   baseline/candidate states with identical app/input identities and application
   user context, varying only declared candidate policy. Keep function, effective
   boundary, capture completeness and cleanup separate. A failed baseline or
   driver prevents attributing a difference to isolation.
7. **Adapt, package or stop.** If evidence identifies a concrete problem, propose
   a small reviewed change and rerun affected workflows and boundary checks.
   A report alone is a completed useful outcome. Optional replay/package output
   consumes the same validated plan; packaging limitations do not block assessment.
8. **Retain and reuse evidence safely.** Reopen results without execution, inspect
   evidence and export only explicitly selected allowed data. Preserve incomplete
   attempts and precise recovery state. Relevant app/policy/provider drift requires
   fresh approval and revalidation, not reuse of an old successful label.

## Current implementation and evidence

The [application assessment guide](APPLICATION-ASSESSMENT.md) explains the
current administrator workflows; the [architecture](ARCHITECTURE.md#shipped-workflows)
describes their execution and trust boundaries. These are implemented paths with
sampled controls, not a supported-app list or universal compatibility result.

- **Intake and assessment.** Protected local MSI, standalone EXE and portable
  directory intake, held source/entry identity, exact reviewed plans and separate
  Start remain shared foundations. The earlier x64 CLI assessment and replay
  [native controls](APPLICATION-ASSESSMENT.md#sampled-native-evidence) remain
  valid within their original scope. The desktop runs bounded, interactive ordinary
  and Classic AppContainer portable assessments; actual x86 and x64 executables
  are supported on x64 Windows. A retained run can be repeated and compared when
  the measured source, task and environment are comparable. Saved-file tasks,
  scoped user filesystem/registry changes and sampled owned-job member facts
  supplement root token/window/exit/cleanup evidence. They are not exhaustive
  process tracing, dependency inference or proof of effective containment.
  [#273](https://github.com/nathanmcnulty/app-isolation-workbench/pull/273),
  [#280](https://github.com/nathanmcnulty/app-isolation-workbench/pull/280),
  [#283](https://github.com/nathanmcnulty/app-isolation-workbench/pull/283),
  [#285](https://github.com/nathanmcnulty/app-isolation-workbench/pull/285).
- **Installer capture and installed-context use.** MSI and reviewed offline EXE
  installers have explicit machine and current-user paths. An approved fresh
  application subtree can be captured and its independently measured executable
  exported into the same portable workflow. The explicit Intel MSI and mixed-PE
  EXE capture profiles cover Program Files (x86) and the fresh ordinary user's
  LocalAppData\Programs. MSI declared architecture is separate from the actual
  native Installer client and captured executable architecture. Separate fresh
  installed-context tests are implemented from eligible x64 machine MSI discovery
  results, machine and current-user EXE captures (including both explicit mixed-PE
  EXE scopes), and x64 current-user MSI captures. Current-user installed-context
  tests require measured same-logon evidence. Both explicit Intel MSI capture
  scopes remain capture/export paths, not installed-context tests.
  These are scoped observations; registry dependencies, services, drivers,
  installer service actions and effects outside measured boundaries are not
  reconstructed from captured files.
  [#284](https://github.com/nathanmcnulty/app-isolation-workbench/pull/284),
  [#286](https://github.com/nathanmcnulty/app-isolation-workbench/pull/286),
  [#292](https://github.com/nathanmcnulty/app-isolation-workbench/pull/292),
  [#293](https://github.com/nathanmcnulty/app-isolation-workbench/pull/293),
  [#294](https://github.com/nathanmcnulty/app-isolation-workbench/pull/294),
  [#295](https://github.com/nathanmcnulty/app-isolation-workbench/pull/295),
  [#298](https://github.com/nathanmcnulty/app-isolation-workbench/pull/298),
  [#304](https://github.com/nathanmcnulty/app-isolation-workbench/pull/304).
- **Unknown installation locations.** A separate machine EXE discovery profile
  inventories bounded new subtrees under both Program Files roots and measures
  executable candidates. An eligible observed location can seed a fresh capture
  Review with the original installer and arguments. Discovery does not capture
  files, authorize a second run, prove application use or assess every filesystem
  location; partial coverage stays visible.
  [#303](https://github.com/nathanmcnulty/app-isolation-workbench/pull/303).
- **Package or test without unnecessary setup.** A portable source (including
  exported installer files) can be assessed interactively or used to prepare a
  data-only x86/x64 MSIX source without running it. Native Package Review and
  unsigned Build are distinct from external signing, signed-copy verification and
  Test Package. Explicit session setup and retained handoffs carry known inputs
  forward; switching purpose preserves deliberate assessment inputs without
  silently inheriting approval. An eligible retained portable saved-file task
  and exact verified source lineage can be reused for a new signed-package
  Review, without re-entering its file contract. The handoff has host/contract
  and UI regression coverage; it does not assert that the new signed task has
  already executed or that Sandbox and MSIX observations are equivalent.
  [#296](https://github.com/nathanmcnulty/app-isolation-workbench/pull/296),
  [#297](https://github.com/nathanmcnulty/app-isolation-workbench/pull/297),
  [#302](https://github.com/nathanmcnulty/app-isolation-workbench/pull/302),
  [#308](https://github.com/nathanmcnulty/app-isolation-workbench/pull/308),
  [#309](https://github.com/nathanmcnulty/app-isolation-workbench/pull/309).
- **Signed MSIX testing.** AIW verifies a separately signed copy against the
  reviewed package content and signature, then prepares a separate worker test.
  Native controls exercised restricted AppContainer registration, actual
  activation/root token, operator use, cleanup and measured x86 WOW64 lifecycle;
  full-trust packaging remains delivery rather than isolation. The optional
  restricted Internet client policy is explicit and default off. One actual
  signed Internet-client fixture observed the required enabled capability SID
  but two additional unexpected, unattributed capabilities; its runtime profile
  failed closed and registration cleanup was verified. It did not reach the
  operator task or measure network reachability. The mismatch remains visible
  instead of accepting a generalized capability allowlist.
  [#268](https://github.com/nathanmcnulty/app-isolation-workbench/pull/268),
  [#277](https://github.com/nathanmcnulty/app-isolation-workbench/pull/277),
  [#291](https://github.com/nathanmcnulty/app-isolation-workbench/pull/291),
  [#305](https://github.com/nathanmcnulty/app-isolation-workbench/pull/305).
- **Retained evidence and distribution.** Reopen verified Results without
  execution; export only selected, receipt-bound data. Historical product
  controls and [Results Explorer](RESULTS-EXPLORER.md) remain scoped evidence,
  not generic authorization. The application-neutral desktop distribution
  replaced the earlier product-specific release builders and was measured as
  an unsigned AIW-only development package
  ([#258](https://github.com/nathanmcnulty/app-isolation-workbench/pull/258),
  [#266](https://github.com/nathanmcnulty/app-isolation-workbench/pull/266)).
  Third-party app publication remains retired/paused. Private development
  previews and CI artifacts are not formal public releases.

## Current delivery sequence

Milestones are ordered by dependency and useful outcome, not dates or app
count. R0 source/distribution safeguards apply throughout. A candidate that
truthfully fails is a valid assessment result; a private development preview
can be useful now without claiming R1-R5 are complete.

The shipped generic workflows substantially advance R1-R4 and already provide
some optional R6 packaging, replay and lifecycle capabilities. Continue improving
the existing administrator path and its common contracts. Prioritize useful
diagnosis of unsupported or differently behaving applications: installer effects
and dependencies outside captured subtrees, package-local settings observations,
broader supported installer operations, and claim-specific process/resource
evidence where needed. MXC remains planning-only at the checked-in pin; add other
providers only when a real administrator workflow justifies them.

R5 remains the longer-term generality and fixed-execution retirement goal:
exercise diverse independently selected apps, including a holdout, and remove
superseded product execution when equivalent generic paths and regressions exist.
The [migration inventory](APPLICATION-AGNOSTIC-MIGRATION.md#source-inventory-and-disposition)
tracks disposition rather than a new recipe backlog. The formal generic release
criteria remain R1-R5; R6 is optional. They do not require every provider or
universal app compatibility before delivering useful scoped improvements.

### R0 - Establish the recovery boundary

**Deliver:** one source inventory, ownership of the current slice, and a release
policy that cannot accidentally publish vendor content or extend fixed adapters.

- Classify product names/hashes/paths across CLI, schemas, services, provider,
  guest/platform code, runner, GUI, reports, examples, tests and build/release scripts.
- Use the [migration checklist](APPLICATION-AGNOSTIC-MIGRATION.md) to separate
  reusable mechanisms, declarative fixtures, read-only legacy readers and code
  to delete. Keep current runtime limitations visible.
- Retain project-owned controls and synthetic fixtures with unmistakable provenance.
  External native fixtures stay external; do not replace their exact trust pins
  with synthetic identities or call synthetic tests native acceptance.
- Keep application publishing paused until an AIW-only distribution inventory,
  target-specific dependency notices and clean-host validation are reviewed.

**Exit evidence:** reviewed inventory and deletion criteria; content/governance
checks; no vendor payload added; current docs and release claims agree. This
milestone alone does not make the engine generic.

### R1 - One application-neutral assessment contract

**Deliver:** an inspectable, versioned plan compiled from existing project/intake
and scenario concepts, plus capability diagnostics, without executing an app.

- Bind immutable source/payload identity, installer mechanism, reviewed entry-point
  selection rules, exact argument vector/working directory, application user,
  input/output contracts, observation scopes, limits and cleanup policy.
- Separate discovery from execution. Validate registration/shortcut/executable
  candidates against held identities; never select the first EXE or execute a
  catalog command string. Materially new discovered authority needs a new plan.
- Define reusable MSI, reviewed EXE and portable preparation. Installer-family
  mechanisms such as MSI/Inno/NSIS may be supported; product-name dispatch may not.
  Unknown silent semantics require a bounded operator-assisted checkpoint or
  an explicit missing-capability result, never guessed switches.
- Record capability decisions by source, operation, provider and environment.
  Unknown fields/verbs fail closed. Existing unsupported schema steps remain
  unsupported rather than becoming arbitrary shell execution.

**Exit evidence:** contract/negative tests; known and unlisted app data compile
through the same path when their requested capabilities are supported; a changed
payload invalidates approval; changing a descriptive name does not change behavior.

### R2 - Useful generic installation and normal-use assessment

**Deliver:** one end-to-end assessment path inside a disposable Windows worker,
initially using the existing Sandbox execution foundation, without packaging.

- Compile typed install/stage, launch, bounded readiness/wait, operator checkpoint,
  observe, graceful-close and output verification into one guest protocol.
- Reuse held-file checks, safe argument quoting, process/job control, exact sessions,
  bounded output, receipt-last publication and recovery. Validate the driver using
  project-owned success, output and timeout controls before vendor execution.
- Collect durable per-stage progress, actual target/process identities, scoped
  installation/use file and registry observations where supported, artifacts and
  cleanup. Record scope/collector failures; do not promise exhaustive tracing.
- Exercise representative real use. Distinguish automated checks, observed artifacts
  and operator statements. Checkpoint confirmation cannot assert unobserved output.
- Stop safely on timeouts, cancellation, drift, evidence loss or unsupported steps.
  Preserve completed observations and exact next recovery action without implicit
  reinstall, retry, policy widening or interference with another worker.

**Exit evidence:** independently reviewed generic path, authorized fresh-worker
MSI/EXE/portable trials selected incrementally from the corpus, useful retained
success/failure/interrupted reports, and a named capability blocker when needed.
Do not require every corpus case before completing the first useful slice.

### R3 - Comparable function and isolation evidence

**Deliver:** the generic scenario can be compared across a controlled ordinary-user
baseline and at least one supported isolation candidate without application dispatch.

- Use fresh comparable state for each mode and bind a pair descriptor to exact
  source, inputs, workflow, user context, environment and allowed policy differences.
  Reject accidental mismatches; do not require identical whole-plan hashes when
  the intended policy differs. An in-worker baseline is not endpoint equivalence.
- Start with the measured classic AppContainer mechanisms where applicable.
  Declare the minimum claim-specific checks before approval: actual target and
  required descendants, token/capability policy, allowed controls, denied resources,
  completeness and cleanup. File/registry/network/IPC/UI claims need their own
  relevant probes, not a generic green isolation badge.
- Keep outer worker containment separate from the inner candidate. Enforce exact
  grants; do not disable application sandboxes, accept full-trust fallback, or
  remove failed requirements after the run to manufacture success.
- Reuse verified comparison services. Missing measurements invalidate the claims
  that need them while leaving other observed workflow results available.

**Exit evidence:** a truthful baseline/candidate matrix, working controls and
negative cases, repeated fresh-worker cases, explicit descendant/collector gaps,
and no isolation conclusion from launch, exit code, package format or configuration
alone. Broader providers do not gate the first candidate.

### R4 - One administrator path and truthful reports

**Deliver:** GUI and CLI use shared application-neutral services for intake ->
plan -> review/approve -> separate Start -> results -> compare/export.

- Replace product pickers, fixed recipe choices, app-specific progress/result
  columns and compiled installer allowlists in the new path with validated records.
- Render exact application/workflow identities, observations, failures, scope,
  missing coverage and safe next steps from verified evidence. Keep backend
  verification authoritative; no trusted report-JSON import or GUI verdict engine.
- Cover missing prerequisites, ambiguous entry points, unsupported operations,
  approval cancellation, interrupted execution, retained reopen and export refusal.
  Opening results must not start, recover, retry or mutate a run.
- Retain read-only legacy receipt/report verification without silently upgrading
  historical evidence. Keep original versions, hashes, limitations and cleanup scope.

**Exit evidence:** an administrator uses the packaged generic path with an app
outside the fixture list, without compiler access, product-code changes or developer
paths; all error states have useful next actions and no fabricated function results.
Implementation can accompany R2/R3 rather than wait for every backend.

### R5 - Prove generality and retire fixed execution

**Deliver:** a regression matrix and completed deletion checklist demonstrating
that the product does not need to recognize an app to assess it.

- Run the [seven-fixture corpus](INSTALLER-CORPUS.md#application-neutral-recovery-corpus)
  through the same engine, using independently acquired and pinned inputs. Cover
  MSI, EXE, portable, per-user/machine, GUI, multiprocess and dependency variation.
- Publish per-stage outcomes and specific capability/evidence gaps. Exercise actual
  completed MSI, reviewed EXE, portable, multiprocess and GUI/operator-assisted
  ordinary-use workflows; a matrix made only of blockers does not prove generality.
  Some candidates may fail under isolation; this is not universal compatibility.
- Repeat representative MSI, EXE, portable and multiprocess cases in fresh workers
  and retain failed/interrupted attempts, not just successful summaries.
- After implementation is fixed, independently choose a holdout application absent
  from the corpus. Complete a declared normal-use workflow using intake/scenario
  data only, without rebuilding
  for its identity or adding an executable plugin. If it exposes a missing generic
  primitive, implement/review that mechanism and select another holdout afterward.
- Delete superseded product execution branches and fixed publication assets once
  their generic regressions pass. Keep only necessary read-only historical readers,
  exact recovery compatibility and declarative fixtures; test that they cannot
  authorize new execution or publish a product bundle.

The current desktop has retired named fixed-application new trials and fixed
bundle authoring, including their IPC/permissions. The CLI has retired the named
Notepad++/Bambu assessment, document launch and Bambu bundle authoring commands
and the old named preview builder. Historical readers, verified document export
and exact recovery remain, as do shared MSI and paired/7-Zip developer controls.
Remaining fixed execution still requires migration; the matrix, holdout and
specialized automated-workflow parity remain open.

**Exit evidence:** matrix, holdout record, no product-name/hash admission gates,
architecture/negative tests, reviewed deletion diff and required exact-head checks.
Ship an AIW-only package under [release gates](RELEASE-GATES.md), not an app bundle.

### R6 - Optional adaptation, replay and packaging

**Deliver:** evidence-backed changes and reusable administrator-owned outputs
using the same plan, when an actual workflow need justifies them.

- Propose the smallest settings/resource change explaining an observed failure.
  Show the grant diff and require fresh authority approval; rerun affected function
  checks and denial controls. No automatic broad ACL/capability grants.
- Produce drift-checked replay before requiring general MSIX conversion. Declare
  runtime boundary, app/agent/provider/OS identity, data lifetime and validation scope.
- Use free deterministic assembly or pinned Microsoft capture tooling where feasible.
  The [MSIX Packaging Tool workflow](https://learn.microsoft.com/en-us/windows/msix/packaging-tool/create-app-package)
  may enable a capture driver and temporarily disable Windows Update; declare
  these setup effects and confine capture to its approved disposable worker.
  Keep commercial tooling optional; Master Packager remains a manual export/import
  handoff, not an embedded/called dependency without separate vendor authorization.
- Validate install, function, data contract and uninstall on clean workers. Test
  update/reboot only when claimed. Sign outside the untrusted worker; validate the
  final signed bytes. Reproducibility means declared semantic equivalence, not an
  unconditional byte-identical signature/timestamp promise.

**Exit evidence:** exact output provenance and claim-specific lifecycle/boundary
checks. A full-trust MSIX is delivery, not an isolation pass. Users retain outputs
outside this repository and remain responsible for application distribution rights.

## Provider research and later expansion

Continue research across MXC's process, session, micro-VM and Linux-container
families, alongside classic AppContainer and separate MSIX/Win32 app isolation
work. Select by actual workload and available capability, not a mandatory provider
checklist. [Source-pinned selection research](MXC-ASSESSMENT-SELECTION.md) records
prior findings; recheck the selected release/platform before adoption. Current
Microsoft [platform support](https://learn.microsoft.com/en-us/windows/apps/develop/mxc/platform-support),
[architecture](https://learn.microsoft.com/en-us/windows/apps/develop/mxc/architecture)
and [policy](https://learn.microsoft.com/en-us/windows/apps/develop/mxc/policy)
documentation guide research, not AIW acceptance. MXC 1.0 does not accept the raw
retired 0.8.0-alpha policy contract: adoption needs an explicit versioned adapter
migration, not simply replacing the binary under the existing planning pin.

- Direct Windows Sandbox is the current outer disposable Windows worker; a
  checkpointed Windows VM may support capture or workflows requiring another worker.
- MXC ProcessContainer/BaseContainer/PSEC is not classic AppContainer. Prove actual
  tier, target/required-child policy and side effects before using its claims.
- MXC IsolationSession provides Windows identity/session separation; its documented
  filesystem/UI and required network policies do not meet every deny policy.
- WSLc runs Linux workloads. Linux execution is not the same native-Windows app
  comparison. Experimental MicroVM/Hyperlight and MXC WindowsSandbox are not general
  Windows-app providers merely because a shared schema names them.
- Win32 app isolation/App Silo is a distinct preview. Check its [overview](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-overview)
  and [release notes](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-release-notes)
  for the selected platform; reject full-trust fallback for isolation claims.
  MSIX is a delivery model, independent of the measured tier.

Add collectors, lifecycle functions, networking, printing, services, drivers, COM,
plugins and devices only for declared administrator needs and with their own safe
contracts. Optional AI may summarize cited evidence or propose a plan, never grant
permissions or change deterministic findings. Community feedback and sanitized,
opt-in evidence contributions are useful, not prerequisites or automatic telemetry.

## Evidence, safety and validation rules

All installer/application execution stays in approved disposable Windows workers,
never on the host. Retain protected intake, held identities, typed bounded actions,
exact approval/session binding, receipt-last publication, cancellation and exact
recovery. Do not replace these with free-form scripts to accelerate generality.

Distinguish acquisition/host prerequisites, driver failure, application workflow
failure, candidate restriction, collector incompleteness and cleanup failure.
Use explicit blocked, not-run/not-reached, not-applicable, failed and unmeasured
outcomes where appropriate; these are semantic requirements, not claims that a
new unified result schema is already implemented. State which recorded version's
fields express each meaning. Reports must not silently promote partial evidence.

Run proportional checks once against the completed slice. Documentation uses
link/content/governance review; execution and trust-boundary changes also require
negative tests and authorized disposable-worker evidence. Keep synthetic, portable,
Windows-only, native and hosted results distinct. Independent review and required
CI must cover the exact integration head. No new live trial is needed to reword
unchanged historical evidence. See [development workflow](DEVELOPMENT-WORKFLOW.md).

Public prepared discard and staged recovery passed on Windows Sandbox
0.8.114.0 for the fixed 19-object golden-probe tree. General retained workspace
deletion, evidence retention and recovery need explicit scopes.
[Public discard evidence](https://github.com/nathanmcnulty/app-isolation-workbench/pull/150).

## Not on the critical path

Universal compatibility, every isolation backend, arbitrary installer conversion,
all possible tracing, broad OS/ARM64 support, fleet services, mandatory cloud/AI,
central telemetry, commercial packaging, direct undocumented ABI research, automatic
feature/provider installation and an immediate rename are not prerequisites.
The initial target remains Windows 11 24H2+ x64 with exact build/provider capability
checks, not a promise that every such host supports every candidate.

## Historical milestones

The [previous roadmap](ROADMAP-HISTORY-2026-11-06.md) preserves fixed-profile
benchmarks and their original acceptance links. [Historical release gates](RELEASE-GATES-HISTORY-2026-11-08.md)
record exact prior preview/public-alpha proof. They explain retained evidence;
they do not define the next supported-app catalog or authorize new publication.

The stabilization ledger records the disposition of the earlier roadmap issues.
The assessment umbrella (#7), MXC research (#8), export and desktop release
gates (#9–#10), and downstream authoring, capture, signing and migration
milestones (#11–#15) still apply at their respective scopes.
[Stabilization disposition](https://github.com/nathanmcnulty/app-isolation-workbench/issues/143#issuecomment-7245669707).
