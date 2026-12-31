# Threat model

This document describes the boundaries AIW must preserve while evolving from fixed assessment profiles into application-neutral Workbench and optional Wizard capabilities. A recommendation is not a claim that an application is safe; it is a deterministic statement about observed compatibility and evidence completeness under a named configuration.

The [current roadmap](ROADMAP.md) and [migration audit](APPLICATION-AGNOSTIC-MIGRATION.md) replace product-specific execution, not these authority/evidence boundaries. Unknown application names must not be gates, but untrusted source data cannot become executable plugins, shell commands or automatic permission grants. Packaging and provider limitations do not justify host execution or a false compatibility/isolation pass.

## Protected assets

- Host operating system, credentials, user data, network position, and administrative tokens.
- Signing identities, certificate stores, and private keys.
- Integrity and provenance of projects, plans, policies, packages, models, knowledge packs, and evidence.
- Accuracy of effective-backend, token, scenario, canary, trace, and cleanup claims.
- Customer and product evidence confidentiality.

## Untrusted inputs

- Installers, applications, packages, plug-ins, child processes, and worker output.
- Project YAML/JSON, imported bundles, paths, registry values, command-line text, URLs, documents, and window titles.
- Guest evidence when an in-guest target can tamper with the collector.
- AI prompts/completions, retrieved knowledge, models, tokenizers, and rendered Markdown.
- External packaging output, including manually authored Master Packager packages.

## Current guarantees and limitations

The current code provides strict schema/project parsing, safe-relative-path validation, SHA-256 checks, duplicate-ID detection, legal state transitions, canonical integer-only JSON, evidence-chain verification, deterministic allowlisted bundle manifests, conservative denial-canary evaluation, evidence-cited advisory reports, read-only probes, hardened `.wsb` rendering, pinned MXC planning, and run-bound completion-receipt verification. It also contains a fixed-function guest agent and a fake-provider-tested Windows Sandbox transaction kernel covering durable intent, an exclusive lease, exact-session cleanup, bounded receipt waiting, and recovery. The native test boundary pins and holds the Store package provider/catalog identities and has completed a real start/list/connect/receipt/stop/absence proof. A separate Windows primitive creates a new local fixed-volume run workspace with a protected owner-and-SYSTEM-only DACL and holds parent, root, tools, and output handles without delete sharing. It records final handle paths and `FILE_ID_INFO` identities and refuses existing leaves rather than adopting or repairing them. Production preparation holds an expected-hash agent source through staging, publishes fixed plans inside that protected workspace, writes its completion receipt last, and can reopen and verify the entire preparation after process exit without acquiring the provider. Import retains those exact authority handles while atomically publishing the immutable plan, import provenance, and genesis journal; generic run creation rejects WSB actions, and approval refuses WSB state without a valid import receipt.

The fixed imported Notepad++ MSI profile has live execution proof for install/open/edit/save/close and exact cleanup. It does not establish general application compatibility or a complete isolation verdict. The private Windows Sandbox runner binds the canonical owner-bound workspace evidence into the approved plan and durable session transaction, revalidates the held and reopened directory identities before mutation and after exact cleanup, and emits the same binding in terminal execution evidence. Provider roots are created suspended and assigned to a kill-on-close job before resume. Launch/wait failure, timeout, nonzero exit, and bounded-output failure terminate and verify the assigned job empty within a fixed cleanup allowance. The pinned packaged CLI requires provider-managed descendants after successful calls, so the job is released only after root exit zero and both output streams complete within the invocation deadline; later mutating protocol failures are instead bounded by the durable exact-session transaction and exact stop/absence proof. The private discard runner retains the exact intent handle and outer coordination and holds a read-only snapshot that blocks tree writes, delete, and rename through publication. It materializes a portable semantic inventory of exactly 19 objects, then creates a deterministic protected external checkpoint beside the workspace whose schema binds the v2 revocation record, exact inventory and hashes, checkpoint parent/file identity, cleanup ID, and tombstone. Create-new deterministic pending, write-through/flush, strict reopen, non-replacing handle-relative rename, final flush/reopen, and exact pending/final recovery preserve partial, conflicting, hardlinked, or drifted state and fail closed. No parent-directory flush or power-loss durability claim is made. The administrator discard CLI exposes this exact transaction, with read-only provider observations and child-first disposition bounded to the 19 fixed objects. The terminal receipt describes that transaction. Execution remains limited to closed imported/approved application and control paths; MXC remains planning-only. The current desktop exposes generic assessment and package-authoring paths, not named fixed-workflow preparation. Fixed Notepad++/Bambu, paired controls, 7-Zip and enrolled VM107 MSIX retain their original scoped historical readers, export and exact recovery as applicable; remaining fixed execution code is migration work. See the [current component map](ARCHITECTURE.md#shared-ownership-and-remaining-fixed-paths). The AIW-only desktop layout has unsigned development build proof; publication remains paused. A general canary provisioner and broader isolation evidence remain unqualified. A guest receipt is consistency evidence, not authenticity against an administrator inside the guest, so host-side target/descendant process and token evidence, trace coverage, canaries, and effective-backend validation remain mandatory.

The recovery exception is intentionally narrow: `aiw run recover` accepts only a run root and run ID, reopens the exact protected workspace from persisted authority, rereads the unchanged transaction while handles are held, independently verifies the current Store provider, and can stop only the persisted UUID. Public fixed-probe start has a recorded approved-start/interruption/recovery proof; imported-application execution is limited to fixed typed workflows. Their retained evidence is linked from [the architecture](ARCHITECTURE.md); [release gates](RELEASE-GATES.md) describe unfinished generic acceptance, not additional currently executable paths.

Preparation is not a containment boundary against another process already running as the same user. It reduces race exposure with protected held workspace directories, expected-hash source holding, create-new files held without write/delete sharing, bounded reads from the same handles, exact root/tools entry allowlists, and a receipt written last. The separate verifier requires the independent agent hash again and must be run before planning/approval; same-user or administrator modification after verification is still caught again by the approval/start hash and identity checks rather than treated as trustworthy.

WSB import and revocation do not regain authority from path strings on Windows. Import creates or strictly reopens the run tree through held workspace handles. Revocation first acquires outer coordination and the inner run lock, then reopens the receipt-bound preparation and performs journal repair and revocation/head publication relative to those handles. This ordering avoids both path substitution and holding mutation-blocking descendant handles while waiting for another owner of the run lock.

## W1 discard-intent clarification

The prepared discard transaction retains the exact intent handle and outer coordination while a held read-only snapshot blocks tree writes, delete, and rename through publication. After outer-only authority, the runner materializes and verifies a portable semantic inventory of exactly 19 objects and creates a deterministic protected external checkpoint beside the workspace. The checkpoint schema binds the v2 revocation record, exact inventory and hashes, checkpoint parent/file identity, cleanup ID, and `.aiw-discarded-v1-<cleanupId>` tombstone. Create-new deterministic pending, write-through/flush, strict reopen, non-replacing handle-relative rename, final flush/reopen, and exact pending/final recovery preserve partial, conflicting, hardlinked, or drifted state and fail closed. No parent-directory flush or power-loss durability claim is made. Child-first deletion is limited to the exact 19 checkpoint-bound objects. The CLI returns the terminal receipt identity for this transaction. See [administrator prepared discard](WINDOWS-SANDBOX-AUTOMATION.md#discard-an-imported-golden-probe-preparation).

## Required controls

### Checkpoint-bound depublish (private, complete)

The depublish transaction classifies the checkpoint-bound root as exact original, tombstone, absent, foreign, or ambiguous. It publishes an immutable external commit before the exact non-replacing handle-relative root rename, flushes the commit file, and strictly reopens it. Recovery validates the commit and handles both pre-rename and post-rename states; foreign or ambiguous state is preserved and fails closed. It deletes no children, mutates no provider, exposes no CLI, and makes no cleanup claim. File flush is provided, but parent-directory flush and power-loss durability are not guaranteed; the child-first phase covers all 19 fixed objects: each exact object gets an immutable external canonical pre-disposition record hash-chained from the depublish commit and published before handle-only deletion. Recovery accepts only a contiguous published prefix with at most one pending record and the exact physical prefix; root absence after ordinal 19 is not terminal cleanup. The terminal workspace-cleanup receipt is emitted only after the exact 19-record chain and physical absence; it is not a broad cleanup-complete claim.

After the exact 19-record published chain and physical absence are proven, the private terminal workspace-cleanup transaction creates a canonical owner/SYSTEM-protected receipt in a create-new deterministic pending name, self-bound to its parent/file identity, flushes and strictly reopens it, and publishes the final receipt. Exact retries require the same operator-supplied completion timestamp, and all intermediate authority files remain retained. The receipt distinguishes absent original name from an unrelated replacement and never deletes that replacement. No provider, CLI, `RunResult`, or public cleanup UX is exposed; this is not a broad cleanup-complete claim. File flush is provided, but parent-directory flush and power-loss durability are not guaranteed.

### Intake and paths

- Import MSI, EXE, and portable directories into ACL-restricted workspaces; hash the source and record signer, version, architecture, entry points, reboot behavior, persistence, and compatibility findings without executing it.
- Portable import treats every source name, manifest field, file byte, destination object, and receipt as untrusted. It preflights safe destination leaves and aggregate receipt bounds, copies only from retained handles, creates descendants only relative to protected held parents, excludes active writers during verification, binds exact per-object identity/content/namespace/EA evidence, and never adopts or removes a partial intake.
- Reject traversal, Windows case collisions, symbolic links/reparse points, unsafe output classes, oversized payloads, canonical workspace escapes, and mapping overlap.
- Revalidate canonical paths, provider identity, input hashes, plan hashes, and empty output directories immediately before a run. Use handle-based checks where a same-host path-swap race is possible.

### Execution and privilege

- Use fresh workspaces and provider leases, shell-free argument arrays, bounded typed scenarios, timeouts, cancellation, crash recovery, explicit reboot continuation, and idempotent cleanup.
- Use only a short-lived elevated helper with owner-bound named-pipe IPC, caller/executable validation, canonical handle-based paths, bounded messages, and fixed verbs. Never expose arbitrary shell, script, process, registry, URL, query, or filesystem verbs and never run a persistent SYSTEM service.
- Imported projects cannot grant permissions, choose real host resources, or encode free-form commands.

### Isolation evidence

- Record requested and effective backend, exact target and descendant tokens/capabilities/integrity/elevation, policy/configuration and provider hashes, process coverage, traces/dropped events, scenario results, run-bound canaries, terminal receipt, and cleanup.
- A canary passes only with a successful baseline control, explicit native denial for the isolated attempt, evidence references for both phases, and verified ordering. Timeout, not-found, missing evidence, and generic errors are indeterminate.
- Any fallback, unsupported API, provider drift, incomplete trace, missing descendant, forged/mismatched receipt, unexpected session/file, or failed cleanup invalidates the isolation conclusion and yields `insufficientEvidence`.

The fixed automated MSI profile additionally requires a guest file ACL control.
Before installation the elevated agent exclusively creates an owner/SYSTEM-only
ordinary file and verifies its readable fixed bytes and protected DACL. During
the application exercise it impersonates the primary token from the held root
process, proves create/write/read access to a separate fixed local-data file,
and requires Win32 access denied when opening the protected file for read.
Compatible sharing prevents the agent's retained handle from supplying a false
denial. File identity, ownership/DACL, and bytes remain bound through process
exit. Reversion failure aborts the agent. Approval, request, and runtime versions
bind this requirement; missing observations cannot silently downgrade it.
These guest-authored observations cover only the two fixed file operations.
They do not satisfy outer containment, descendants, registry, network, or
independent host canary requirements and cannot change `insufficientEvidence`.

### Packaging and signing

- Desktop candidate publication is paused under [repository scope](REPOSITORY-SCOPE.md).
  Preserve its reviewed separation when replacing the fixed product layout: candidate
  compilation, profile-scoped signing, assembly and publication use separate hosted runners. Build code never runs with signing
  authority. Hash-checked same-run artifacts and final receipt-last assembly bind
  the exact signed guest/CLI/GUI bytes; handoff tools are authenticated and held
  before verifier execution. Authenticode covers only the named signed files,
  not application compatibility, isolation, or unsigned project/receipt semantics.
  Public build provenance and independently supplied digests bind downloadable
  assets separately. See RELEASE-SIGNING.md for identities and release gates.
- Use disposable checkpointed Hyper-V authoring workers with pinned tools and allowlisted export channels. Revert/destroy workers after every run and require repeatable captures.
- Treat a full-trust converted MSIX as a compatibility baseline. AppContainer/App Silo, ACP capability proposals, and narrow PSF remediation require explicit approval and complete Workbench revalidation.
- Sign outside the worker from a newly validated staging directory. Never place PFX passwords, access tokens, or private-key material in recipes, command lines, workers, logs, or evidence. Bind the final signed package hash to final install/launch/update/uninstall/canary/cleanup receipts.
- Master Packager is manual export/import only; its output is untrusted and receives the same inspection and validation.

### Evidence, AI, and privacy

- Keep authoritative state inspectable and append-only: immutable project revisions, per-run event/evidence JSONL, content-addressed artifacts, approvals, and terminal receipts.
- Export only allowlisted artifacts through a sanitized diagnostic/bundle path. No automatic telemetry or hidden network reporting.
- The optional local Analyst receives bounded verified evidence, emits cited plain text, and has no tools, credentials, network, execution, signing, deployment, or verdict authority. Model/runtime/knowledge artifacts are separate trust classes.

## Trust-boundary failure policy

AIW fails closed. Unsupported or degraded behavior is not converted into a successful recommendation. A model cannot override deterministic findings; a package cannot inherit a Workbench verdict after mutation; and a launch profile expires or becomes invalid when its application, provider, OS, policy, or evidence binding drifts.

Future MXC integration must also bind the effective containment tier, diagnostic
mode, OS feature support and external broker coverage. Backend selection cannot
silently weaken a required policy. Permissive/audit runs are policy research,
never evidence that denied-access requirements passed. Denial reports and proposed
grants are untrusted observations/advice, not authority to change policy; missing,
truncated or undecodable observations remain gaps. Built-in tools, remote services,
COM/IPC and credential brokers outside the workload boundary require separately
identified enforcement and tests. Local account/session separation does not prove
cloud identity attribution. See the [October 7 review gates](MXC-TRAJECTORY-REVIEW-2026-10-07.md#security-and-evidence-gates-to-add-to-benchmark-2).

## Reviewed MSI replay

Desktop MSI replay review reads only the exact package inventory and requires a
manifest SHA-256 obtained separately from the bundle. The review and generated
PowerShell command grant no run authority. Preparation rechecks the pin and
payload before protected intake and imports a pending plan for separate
approval and Start. Launch preparation also reopens retained evidence from a
different install-only run and compares the product and executable identity
with the reviewed package.

The close budget is bound to the approved scenario. The guest limits close
requests to visible windows owned by the verified application process and
requires the expected process exit and cleanup before reporting success.

## MSIX recovery export authority

MSIX recovery must retain the authoritative run-owned profile evidence before
destructive rollback; controller copies may be missing or partial. A bounded,
held raw source and complete path/byte/hash manifest are required, and queued or
running work prevents export. For old preparations, a current compiled recovery
helper has only read-only Collect/Clean authority; it does not replace approved
tools or relax their provenance checks. Neither this export nor a guest receipt
is tamper-proof telemetry or evidence of effective application isolation.

## Explicit non-goals

- Automatically declaring an application safe or automatically converting every legacy installer.
- Learning or applying broad allow rules without review.
- Treating guest telemetry or a guest-authored receipt as tamper-proof.
- General-purpose privileged automation, arbitrary local-AI tool hosting, fleet management, enterprise compliance certification, or background application management.

### Download metadata normalization

Explicit `--archive-download-metadata` intake preserves supported source stream bytes in protected sidecars and binds them in the external receipt. The source remains unchanged. Stream names are an allowlist, not an authenticity or safety assertion; raw bytes are not parsed or emitted in reports. Unknown names, ambiguous inventories, oversized streams, writers, and identity/content drift fail closed. Origin URLs may be present in the local protected sidecars, so these files are not public report artifacts.

The normalized payload intentionally has no named streams. Later approved execution assesses that payload inside the fixed worker; it does not measure Mark-of-the-Web, Attachment Manager, or SmartScreen behavior on the original download. Reports identify this policy. Import grants no host execution permission, signature trust, or generalized installer support. Workspace and disposal stream policies remain unchanged.
