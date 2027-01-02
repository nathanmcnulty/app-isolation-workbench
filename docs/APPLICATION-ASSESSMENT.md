# Application-neutral assessment and replay

Implementation boundary for the first useful slice of
[issue #108](https://github.com/nathanmcnulty/app-isolation-workbench/issues/108).
The portable CLI slice has the sampled native evidence below. Broader acceptance
remains open; a schema accepting an operation does not mean execution implements it.

One intake, plan, review/approve, Start, execution, retained-report and package
path must accept two different external applications without engine changes.
Names, fixture membership and compiled vendor hashes never select behavior.
Payloads and generated packages remain outside the repository and AIW distribution.

## Reuse assessment setup for this desktop session

In Workflow, open **Assessment setup (reuse during this session)**. Choose the enrolled guest agent and its independently recorded SHA-256, an existing evidence parent, and the operator identity. Select **Use this setup** to fill blank inputs across MSI, EXE, portable assessment and replay preparation. Existing deliberate per-workflow choices are preserved (including a locally selected agent whose own pin is still blank). Changing the agent file clears its old pin. Replacing the shared setup updates only fields still using it; **Clear session setup** removes those shared values without clearing separate choices or retained evidence. No choice is saved when Workbench closes, no trusted pin is generated automatically, and application source, task, approval and Start remain separate for each run. Every existing preparation still verifies its exact input bytes and guest-agent enrollment. A basic portable check saves its draft using the selected evidence parent; choose a different folder before saving or choose one when prompted if none is set. The same explicitly selected session operator fills blank operator fields for Results repeat and installed-context workflows; local overrides stay separate, and clearing setup does not modify retained evidence.
For a current flat AIW desktop distribution, paste the **canonical final
distribution receipt SHA-256** (the trusted build/archive sidecar's
`receiptSha256`, not the raw JSON-file `receiptFileSha256`) and choose
**Use bundled agent from verified distribution**. Workbench holds its exact
distribution directory and running desktop image, uses its embedded copy of
the original verifier, measures the bundled AMD64 guest agent and fills only
blank or unchanged shared-agent fields. The independently obtained canonical
digest also binds the source revision; an adjacent self-consistent receipt
cannot enroll itself. This is not an authenticity claim for an untrusted
unsigned archive. Use the separately delivered final signed receipt pin for
a signed package; an unsigned predecessor pin need not match. Manual agent
selection remains available for loose deployments or alternative enrolled
agents. Evidence folder, operator, Review and Start remain separate.

## Start with an MSI in Workbench

Select **Assess a Windows installer**, choose a known x64 MSI (architecture is declared, not detected) and its intended install scope, and supply the enrolled guest agent, its independently recorded hash, an evidence folder and operator identity. **Prepare install assessment for review** saves a protected copy and a generated install project without running the installer. Inspect and approve the actual staged plan; only a separate **Start** runs it. Registration-only is the default for current-user scope; choose **Capture installed files** for a reviewed current-user subtree. Machine scope can also report eligible executable key paths. Neither launches the installed app. After a verified install-only run, select **View install results** to reopen that run's evidence without re-entering its location. This checks the evidence again; it does not repeat the installation. Keep the generated `install.jsn` under the run's sibling `-inputs` folder to reopen the result.

From the verified machine install Results, select **Test installed application** and choose one measured executable. Choose **Open and close (basic check)** or **Use it myself** (30–600 seconds), including a short description of the task you intend to try. Preparation reopens the original verified install result, checks the measured executable and original staged MSI and guest agent, and creates a fresh Sandbox launch plan. The original Sandbox is not reused. An older run without its original staged inputs must be replaced by a fresh install assessment. Review the actual plan and approve it; only separate **Start** installs and launches the application. In manual-use mode, perform your intended task in the Sandbox and close the application normally before the displayed limit. The result distinguishes observed window/exit and verified cleanup from the requested task, which is an operator instruction, not an independently measured result. General compatibility and effective isolation are not established. Keep the generated `launch.jsn`, workspace and agent pin to reopen application-test evidence. Advanced replay export remains available for a separately authored project.

### Verify a produced artifact in the guided test

In **Use it myself**, optionally choose **Verify a file I produce**. Select an optional local input, a local reference file whose exact bytes are the expected output, and a distinct output filename. AIW hashes the reference locally; it is not separately sent to the worker. Each selected file is bounded below 16 MiB by the existing guest publication limit. Review shows the exact approved hashes, guest-local filenames and target folder. After separate Start, open the optional input manually from the displayed scratch folder, perform the task, save the expected output under the distinct reviewed name, and close the app. AIW verifies that output was absent before launch and reopens only its held ordinary file after natural exit and owned-job cleanup. A matching digest and size are independently checked again against the host evidence artifact. Missing, changed, oversized or mismatching output cannot satisfy the declared contract; a failure is not a general isolation verdict. Matching output bytes are retained only in the run evidence, not automatically exported. The reference stays local. Other operator actions, general compatibility and effective isolation are unmeasured.

### Reopen a retained installer result

In **Results → Open application results**, choose the retained workspace and run
ID, then **Load report**. The generic application reader resolves the recorded
MSI or EXE action and its typed preparation profile, holds the exact generated
project (in the run's sibling inputs directory or sibling project.json), and
reuses the original plan-bound guest-agent pin in the existing
independent report verifier. Install discovery, reviewed MSI launch, MSI capture,
current-user MSI installed-context use and EXE installer reports share this
entry point. Opening does not start, recover, reinstall or export anything.
A missing or mismatched installer plan, project, profile or pin is a refusal,
not permission to try another report kind. For externally authored or older
workspaces, expand **Advanced installer report inputs**, supply the original
project and independent guest-agent pin, and choose the appropriate reader.
Keep the original workspace and generated project inputs in their original relative locations.

### Capture installed files for packaging

From verified **machine** MSI install Results, select a measured executable and choose **Capture installed files for packaging**. Select one of the executable's containing folders below Program Files. The folder, original MSI and selected executable are part of the reviewed plan. AIW prepares a fresh machine install using the original staged inputs; review and approval are separate from Start. No application is launched. Older results using a guest agent that predates capture should be replaced by a fresh install assessment using the current Workbench's measured guest agent.

The worker requires the reviewed subtree not to exist before installation, verifies fresh product registration and the exact reviewed executable, then holds and inventories that one ordinary subtree. The closed file and directory roster is bounded to 2,048 entries and 256 MiB (including a separate 256 MiB archive limit). AIW verifies and retains a fixed ZIP artifact and its content manifest; it does not capture other Program Files trees, user data, registry, services, COM registrations, drivers or external dependencies.

After verified capture and Sandbox cleanup, **Open installed-file capture** reopens the receipt and verifies the complete ZIP content again. **Export captured files** writes only that verified closed roster into a new chosen local folder. **Assess exported folder** remeasures the resulting folder and hands the selected executable to the existing portable application workflow. You can author a basic check, export a portable replay package and review/build an unsigned MSIX candidate through the existing controls. The capture is an input for further assessment, not a claim that the MSI was converted successfully, that the app is portable or that it works in any isolation technology. Nothing is automatically launched, signed or deployed.
### Test a current-user MSI application in its installed context

From a verified current-user **Capture installed files** result, select one measured x64 executable and choose **Test installed app**. Enter your intended task and optional exact arguments, then review the original MSI identity, selected executable digest, prior and current guest-agent pins and time limits. AIW reuses the protected original staged MSI and the retained capture as input; it does not export the files or reuse the old Sandbox. If needed, select the current enrolled agent and its independently measured hash. Review, approval and Start are separate.

The fresh offline Sandbox runs the fixed MSI client using a newly created ordinary user and verifies its fresh same-user unmanaged registration. The initially absent reviewed LocalAppData Programs subtree and selected executable are remeasured before AIW opens it in place. The actual installer and application roots must agree on ordinary user SID, interactive session and authentication identity. Use the window and close normally; results distinguish the installer/client and app lifecycle from shared account cleanup and the requested manual task, which is not independently measured. No elevation fallback, portable package or isolation verdict is produced; the original capture remains independently exportable. MSI service and custom-action behavior outside the owned client job, other app processes and external dependencies remain unmeasured. The ordinary broker and installer share the logon, so these observations are not tamper-proof isolation from hostile same-account processes. Reopen using the displayed retained workspace, generated project and guest-agent pin.
### Capture a current-user x86 MSI

Choose **Current user (LocalAppData Programs, x86 MSI capture)** and the one new relative directory the MSI creates under the fresh ordinary user's LocalAppData Programs. The same held Intel MSI declaration check applies as for machine x86 capture. The package declaration, actual fixed native x64 Windows Installer client, and measured installed executable architecture are separate facts. Review then approve and Start a disposable offline Sandbox; AIW does not elevate the client or fall back to a machine install. Fresh same-user unmanaged registration, absence of machine registration, initially absent directory, normal client exit, empty owned job and account/profile/environment cleanup must be verified before accepting the archive. Choose a measured x86 or x64 executable from Results and export into the existing portable assessment workflow. Alternatively, **Test installed app** prepares a fresh independently approved installation and visible application test in the same measured ordinary logon. AIW rechecks the exact retained Intel MSI template and payload, measures the actual native x64 System32 MSI client, independently remeasures the selected executable architecture and requires matching WOW64 root and window evidence for x86. No portable export is produced by this test. No legacy MSI replay or elevation/machine fallback; installer service/custom actions, registry, drivers, external dependencies and task success remain unmeasured. The original x64 current-user install-only and capture choices are unchanged.

### Capture a machine x86 MSI

Choose **Machine (Program Files (x86), MSI capture)** and a known new relative directory the MSI creates (for example `Vendor\Application`). AIW reads the declared package platform from the held MSI SummaryInformation: Intel (x86), including an empty platform field with a valid Intel-default template. Missing, malformed or unsupported platform metadata is refused. The package declaration is neither the Windows Installer client's architecture nor the architecture of any installed executable. Review shows the exact retained MSI, declared platform, fixed machine operation, directory and capture/time limits; no manual architecture or prior executable discovery is required. Approve and then Start in a fresh offline Sandbox. The native System32 Windows Installer client remains x64; AIW does not require the client itself to be x86 or WOW64.

The worker verifies fresh machine ProductCode registration, an initially absent reviewed subtree, normal client exit and empty owned client job, then inventories only that closed Program Files (x86) subtree with the actual supported x86 and x64 executable architectures. It does not separately launch the installed application. Service/custom-action behavior outside the owned client job, registry, drivers and dependencies outside the reviewed subtree remain unmeasured. Reopen **View capture**, choose a measured executable, and **Export captured files**; AIW revalidates the exact archive and selected executable architecture. **Assess exported folder** remeasures the protected exported source. An x86 candidate can enter the existing interactive ordinary/Classic AppContainer assessment followed by optional MSIX packing/signature verification and separate package testing. This direct MSI capture does not offer an installed-context Test, MSI replay, x86 unattended/basic check, or an installer conversion/compatibility verdict. Existing x64 machine and current-user MSI paths are unchanged.
## Use a portable application yourself

In **Assess an application**, select a portable application folder or a standalone executable on a disposable x64 Windows test PC. Inspect the source and select one measured x86 or x64 executable, then choose **Use it myself**. Set the time available to use and close the application (30–600 seconds) and optionally describe the task you want to try. Supply the enrolled guest agent and hash, evidence folder outside the application, and operator identity. Choose ordinary standard-user or Classic AppContainer mode, review and approve the exact plan, then explicitly Start. No pre-authored project/settings pair is necessary.

When the window opens, use the application in the offline Sandbox and close it normally within the reviewed time. The application is copied to guest-local storage and run as the requested ordinary user or a fresh Classic AppContainer profile in the visible Sandbox session; the same bounded guest process lifecycle used for MSI application tests observes the selected executable, its token, a visible owned window, natural exit and cleanup. Restricted mode checks the actual held root token for matching profile SID, Low integrity, no declared capabilities, no administrator group, and correct interactive session before resuming it. It checks owned-job, profile and account cleanup separately. There is no elevation, ordinary-user fallback, installer inference, automatic task execution or session-zero fallback. An EXE that is actually an installer is outside this guided mode.

For either ordinary or Classic AppContainer mode, optionally enable **Verify a file I produce**. This is the same reviewed artifact contract as the guided MSI test: choose an optional input, a local reference containing the expected exact bytes, and a distinct output filename. The reference is hashed locally and not separately transferred to the Sandbox; the selected application source and optional input remain available there. Use the reviewed guest-local folder shown in Review (portable sessions use `C:\AIW\Assessment\Work\AIW\Scenario`), open the optional staged input and save output under the specified filename, then close normally. Only the held fresh ordinary output with the exact reviewed size and SHA-256 is retained in the run as `output/operator-output.bin`; the host independently verifies it against the result and receipt. An absent, mismatched, oversized or otherwise unverifiable file cannot pass the check; no mismatched raw output is retained. Use non-sensitive test data. This tests the exact saved artifact, not every operation leading up to it.

The retained Results report distinguishes the observed session and optional verified saved file from the requested task, which remains an operator instruction. The report is receipt-bound, not signed collector evidence; it establishes no general functionality or effective isolation verdict. Keep the workspace and its sibling generated project to reopen Results. For a settled run, choose **Prepare other mode** to repeat the same measured application, executable, arguments, task, time bounds, optional artifact contract, and exactly enrolled guest agent in a new Sandbox. AIW reuses the held original staged input; no reference or source reselection is needed. The fresh plan has its own Review, approval and separate Start; the previous run is not changed. An older retained guest agent may not support the new mode or file-check contract; use a fresh ordinary session with the current enrolled agent if needed. Results can be selected as ordinary baseline and AppContainer candidate for read-only comparison, which refuses different source, entry, arguments, task, time, artifact contract or agent. Compare actual root token, visible window, natural exit, cleanup and the optional verified output. Other task details and broader isolation remain unmeasured. Choose the existing **Basic check** or advanced authored assessment when you need scripted assertions, comparable CLI lanes or portable replay/export; an interactive observation is not a substitute for those contracts.

When you use a portable application yourself, **Observe settings changes (optional)**
lets you select one known user-relative Local or Roaming AppData folder, one
relative registry subtree below that same user's HKCU\Software, or both. There
is no default observation. Review the exact scopes before Approval and Start.
The disposable guest records bounded metadata before launch and after natural
exit and owned-job cleanup: relative file paths, sizes and hashes of their
ordinary unnamed data streams, registry key/value names, types, lengths and
hashes in the two user registry views. Alternate file streams and redirected
stores are not observed. The guest reads as the actual ordinary runtime user,
with no added application permissions. Each phase is bounded to 64 files
(16 MiB per file, 64 MiB total), 64 registry keys, 128 registry values and
ten seconds per collector. No file contents or raw registry values are retained. Names and hashes can still
be sensitive; use synthetic or non-sensitive test data. No automatic export or
telemetry is added. Results display actual
added, removed and changed metadata entries in complete scopes; a missing
phase, unreadable root/view or exceeded limit is explicitly unknown, not an
unchanged result. The root's presence/absence is separately reported, including
an empty but newly present root. A repeat reuses the same reviewed state scope;
the paired comparison presents each run's own observations without inferring
identity or causation across runs. AppContainer redirection to other paths,
state elsewhere, changes between snapshots, and the application's complete
dependencies and effective isolation remain unmeasured.

When job sampling is available in the enrolled guest agent, the same Results view also shows **Sampled application processes**: bounded observations of non-root members of the actual owned application job. Expand the observed process lifetimes for the recorded executable leaf, PID and creation time, latest observed token mode/integrity/elevation/capabilities, same/different measured root account and AppContainer profile when known, process and token sessions, sample offsets and whether observed facts changed. These are reported facts sampled from held processes; token and session reads are separate local observations, not an atomic snapshot. Unknown values remain unknown; older reports say **Not recorded**. Sampling ticks, member-read attempts and unavailable/disappeared/omitted reads describe observations, not unique processes. The reviewed sampling budget and member bounds can truncate coverage; brief processes, changes between samples, and processes outside the observed job may be missed. These facts are not exhaustive descendant observations or a broader isolation verdict. The paired read-only comparison presents each run's samples independently, does not match PIDs between runs, and does not add a separate comparison or approval gate.

For a settled portable operator result, **Package this assessed application** takes the exact retained application
snapshot and reviewed no-argument executable from that run, including a standalone EXE, without re-selecting the
original source path. Name a new source folder, choose its existing local parent, and select **Prepare unsigned
MSIX source**. Workbench rechecks the retained plan, agent, source and cleanup, copies only application files into
the existing portable replay format with a new unexecuted basic-check declaration, and opens the existing unsigned
MSIX review. The initial packaging mode follows the verified source plan's requested mode and can be changed before
package review. No separately staged test input, expected-reference or measured output is added; the task and result remain in the
original assessment. The package still requires its own identity, Review and explicit Build; signing, installation
and validation remain separate. The new basic check has not run, and creating the package is not an isolation or
compatibility conclusion. Existing advanced argument-bearing operator sessions cannot use the no-argument MSIX
packaging handoff.

## Capture files from an offline EXE installer

Select the **EXE installer** operation instead of the standalone executable
option in Assess. This is a separate reviewed installation operation, not a
portable launch. Supply a locally acquired EXE, explicit arguments (empty
is fine for an interactive installer), the installer scope, a known new non-root
relative directory and a bounded installation timeout. Choose **For everyone
(Program Files)** for the existing elevated x64 machine install in the Sandbox,
**For this user (LocalAppData\Programs)** for a fresh ordinary user without
elevation and x64 installer, or **For everyone (Program Files (x86))** for a
machine capture of one fresh subtree under that fixed root, or **For this user
(LocalAppData\Programs, x86/x64 capture)** for an ordinary-user mixed-architecture
capture. Both explicit mixed-PE scopes automatically measure a supported x86 or x64 installer PE from its held
bytes; the selected root is not an architecture override. For an x86 installer
the guest must also observe the actual held installer root as I386 on AMD64
(WOW64). Enter only the relative folder (for example `Vendor\Application`);
the current-user scope derives its actual LocalAppData from the measured fresh
user, not from your own profile or an installer-supplied path. AIW never guesses
silent switches. It does not support installer reboot or online bootstrapper
acquisition in this operation. When the original EXE carries allowlisted
download-metadata streams, AIW retains their exact bytes in the protected
host intake, without changing the original. Only the separately staged and
reverified ordinary installer file is mapped into the guest; archived metadata
is not exposed there and does not establish publisher trust.

Review the exact pinned source, argument vector, expected directory, disposable
guest scope and deadline. A current-user installer that requests elevation is
not retried as administrator. Approval and Start remain separate. The installer
is staged and launched in the existing offline, interactive Sandbox, not on the
host. Complete the installer normally, choosing the reviewed directory where
applicable. AIW does not use keyboard automation to click through a particular
installer. The selected directory must have been absent before launch; the
exact root process must exit successfully and its owned job be empty before
capture. Current-user capture also records the ordinary installer root token,
measured standard-user profile context, and destruction of its temporary
environment, profile unload and account deletion; unsuccessful user cleanup
is not an exportable capture. This measures the installer root, not all child
tokens. A missing or changed source, occupied directory, unexpected exit,
timeout, incomplete scan or cleanup failure does not yield an exportable payload.

Results reopen the requested scope, the observed installer root token and
current-user context/cleanup when available, candidate executable
hashes and bounded archive, or the retained unsuccessful observations. The new
Program Files (x86) and current-user mixed-PE capture scopes independently
measure both x86 and x64 executable candidates, regardless of installer
architecture. The initial runs remain capture-only. A verified machine Program Files (x86) or current-user mixed-PE EXE capture can separately offer **Test installed app**; the latter repeats the installation and selected application under the same measured ordinary logon. The older capture paths stay x64. The
administrator chooses a measured candidate from the completed result and
exports the verified closed subtree to a fresh protected directory. From there
the normal **portable application** Assess, Compare and unsigned MSIX paths
apply. A selected x86 executable is remeasured in the exported folder and uses
the existing interactive **Use it myself** ordinary or Classic AppContainer
assessment; no unattended or executable replay is offered. AIW does not launch
a captured candidate merely because it was found or
exported. The installer's child behavior beyond owned-job completion is not
independently assessed.
The files are not an installer conversion. MSI ProductCode/registration,
registry and services, drivers, external dependencies and actual application
behavior are not inferred. Output evidence is receipt-correlated rather than
the authenticated signed collector used by the generic noninteractive CLI.

### Discover an unknown machine EXE installation location

For the **For this user (LocalAppData Programs, x86/x64 capture)** scope, optionally select **Also observe installation changes outside the app folder**. Review one relative Local or Roaming AppData folder outside the captured app subtree and/or one relative HKCU Software branch. AIW samples only these selected locations as the fresh ordinary user before installer dispatch and after successful natural installer exit and an empty owned job. Results distinguish absent, present, incomplete and unavailable observations and list metadata changes without copying outside files or retaining raw registry values. This is an optional diagnostic: missing or incomplete observations do not change capture acceptance. No attribution, complete dependency inventory, compatibility or isolation verdict is established. It is not carried into a separate installed-app test or exported portable package.

If you do not know where an offline machine EXE installer creates its files,
select **Discover installed files (machine, both Program Files folders)** in the same Assess card. Do not
enter or guess a directory. AIW measures the held x86 or x64 installer, reviews
the exact arguments and timeout, then requires the usual separate approval and
Start. In a fresh disposable Sandbox, AIW compares bounded directory metadata
before and after the installation under Program Files and Program Files (x86).
It scans up to eight relative levels, 4,096 directory listings and 32,768
directory entries per root and snapshot, with a 30-second metadata observation budget per anchor. A separate 30-second per-anchor budget controls measurement of discovered subtrees; budgets are checked between bounded operations.
It reports up to 64 newly observed absent-before locations and 128 measured PE candidates,
subject to the existing bounded file scan. Prior long and short-name aliases count as occupied; AIW never traverses aliases. Previously observed, moved,
replaced or reparse-point directories are not treated as newly created.
Inaccessible or incomplete branches remain explicit; no existing file content
is read for the directory inventory.

Discovery does not create a capture archive, export files or independently
launch an installed app. Results show measured candidate architecture and which
new subtree was independently confirmed absent before installation and fully
scanned. An unrelated incomplete branch does not invalidate that independent
proof. A location under Program Files requires an x64 installer and at least one
x64 candidate for the existing x64 capture path; Program Files (x86) uses the
existing mixed-PE capture path. Select an eligible location explicitly and
prepare a **fresh capture Review**. This reuses the verified retained installer,
arguments, timeout and enrolled guest agent, with a separate approval and Start
in another disposable Sandbox. Discovery alone is not a compatibility,
isolation, capture or dependency verdict.

## Review a machine MSI install

On Windows, use the existing `application import --kind msi` command to create
protected intake. Preserve download metadata with `--archive-download-metadata`
when present. In a v0alpha2 project, declare an x64 MSI with the reviewed
SHA-256, blocked networking, and a scenario containing exactly one `install`
step. Then preview the selected scenario:

```powershell
aiw application plan-msi-install --project <project.json> --scenario <scenario-id> --import-receipt <receipt.json> --timeout-seconds 300
```

The command reopens the protected intake and binds the current receipt, payload
size and SHA-256 to the project revision. The preview describes a fixed elevated
guest Windows Installer operation requesting machine scope, quiet install and no
reboot. A plain `install` step accepts a preview timeout of 1–300 seconds.
The installer may be up to 512 MiB. The same installer limit
applies to generic discovery, reviewed launch and MSI replay. Fixed legacy MSI
profiles retain their 128 MiB limit. Custom properties, transforms,
other installer mechanisms, signer requirements, reboot and update/uninstall
flows are outside this capability. MSI success requires additional worker
observations. Package architecture, actual registration, dependencies, custom
actions and application entry points remain unmeasured in this preview. The
preview creates no run, approval, installer invocation or provider session.

### Approved MSI installation and discovery

A project can declare one `install` step for an x64 MSI and ask
`aiw run prepare-wsb-msi` to bind protected intake to a fresh plan. The
install-discovery profile was measured with Windows Sandbox 0.8.114.0.
It uses the same minimum version and protocol checks as other Sandbox workflows.
Its plan discloses machine installation with an elevated worker
installer, an offline disposable Sandbox, buffered verbose logging and a
300-second installer deadline for a plain `install` step. The plan binds the source hash, receipt,
agent, provider, workspace and compiled scenario. Use
`run import-prepared-wsb` and `run review-approval` before `run start`.
Reviewing a preview alone grants no authority.

For a longer discovery run, use a single step in the install scenario.

```yaml
- type: installMsiForDiscovery
  timeoutSeconds: 900
```

Choose 301–900 seconds. Preview reads the duration from the project when
`--timeout-seconds` is omitted and rejects a conflicting value. Preparation,
approval and replay discovery use the project duration. The deadline starts
when the worker waits for the Windows Installer client. Give the separate
`run start --timeout-seconds` sufficient time for startup, staging and
completion, for example 1200 seconds for a 900-second install. Reviewed
application launches reinstall the MSI with their own 300-second deadline.

Start stages an exact verified copy on the guest's local disk. The worker
reads the package ProductCode before launch and requires a fresh machine
state. A successful install-only result requires a natural exit code 0 and
the same ProductCode registered as installed in machine context. The host
checks the exact-session cleanup and revalidates the completion-verified
result against the matching evidence record.

After an install-only client timeout and verified job cleanup, the guest
diagnostic can include a milestone from complete records in the fixed
guest-local MSI log. For example, it may report an action start for
`ProcessComponents`. The guest reads up to 8 MiB and reports an unavailable
hint when it cannot read the log safely. The hint is unverified and describes
only the installer log. Client exit and product registration require their
own observations.

Inspect `scenario.installDiscovery` in the Start or retained JSON report.
The candidate scan queries registered local file key paths for components
in the reviewed MSI. Each candidate includes the component GUID, an
executable path relative to `C:\Program Files`, size and held-file SHA-256.
`candidateScanComplete` describes this bounded key-path scan. Shortcuts and
non-key-path files are outside this scan. If Windows Installer reports an
executable key path outside Program Files, the report may include the
boolean `reportedExecutableOutsideLaunchRoot`. It does not include the
path, verify the file, or make it a launch candidate.
A verified installation can have no eligible launch candidates, even when the
scan completes. This is not an installation failure or proof the app has no
executables. An incomplete scan reports only the candidates found so far.
After inspecting the list, rerun the same retained report command with
`--select-entry-point <relative-path>` to return exactly one candidate and its
source run, receipt, evidence and package identities. Use the relative path
as printed, including its case. Selection is read-only and carries no launch
approval. Worker observations describe the measured installation. An elevated MSI's custom
actions share the guest boundary, and the result establishes no effective
application isolation.

### Review a per-user MSI installation

For an MSI authored to install for the current user, use one explicit step:

    - type: installMsiForCurrentUser
      timeoutSeconds: 300

Preview using the same protected MSI intake and prepare it as an install-only
Sandbox run. Review the ordinary-user scope before approval and Start. This
request does not grant elevation or alter the package's authored properties.
The worker rejects machine or managed registration, records the ordinary
installer client token and requires the same user's unmanaged product to
transition from not registered to installed. The retained result labels this
under `installDiscovery.currentUser`. Machine registration is checked
separately. It does not verify LocalAppData file placement or expose an eligible
executable, and cannot be used to prepare a reviewed launch or replay package.

### Capture installed files from a current-user MSI

In **Assess a Windows installer**, choose the MSI, **Current user (no elevation)**,
then **Capture installed files for packaging**. Enter one known new installer-created
directory relative to the fresh ordinary user's `LocalAppData\Programs`, such as
`Vendor\Application`. Registration-only assessment remains the default.

Review the exact MSI, fresh relative root, timeout, offline scope and capture
limits before Approval and Start. This is one fresh installation, not a prior
machine discovery and reinstall. AIW requires the same ordinary user's unmanaged
MSI registration, a previously absent root, bounded complete file capture,
measured x64 executable candidates, and verified account/profile/environment
teardown. AIW does not independently launch an installed application; installer service
and custom-action behavior beyond the owned client job remains unmeasured. Windows Installer
component registry key paths are not treated as executable paths.

Open **View capture results** or reopen the retained MSI capture in Results.
Choose one measured executable and export the verified files to a fresh portable
candidate. Continue with the existing portable assessment/replay and optional
unsigned MSIX build. This does not carry prior approval or prove compatibility,
effective isolation, installer conversion, or dependencies outside the selected
tree (including registry, services and drivers).

### Launch a reviewed MSI entry point

For the next run, use the same installer and a new scenario. Declare these
steps in order: install, launch the exact selected relative executable with no
arguments, wait for that executable's window, request graceful close, and
expect exit code 0. Use a new run ID. Pass these additional options to
`aiw run prepare-wsb-msi`:

```text
--reviewed-entry-point <relative-path>
--selection-source-root <completed-install-only-run-directory>
--selection-source-run <completed-install-only-run-id>
--selection-source-project <install-only-project.json>
--selection-source-agent-sha256 <source-run-guest-agent-sha256>
```

Preparation reopens the retained install-only evidence; it cannot use a loose
selection JSON or a previous launch as the source. Review and approve the
fresh plan separately. The new Sandbox reinstalls the exact MSI, checks the
registered component and its executable bytes, and opens the held image as a
standard user. Success requires observing its own window, successfully posting
at least one `WM_CLOSE` request, observing the expected exit code, verifying an
empty process job, and completing provider cleanup. A changed executable,
missing window, or exit before any close request fails this run.
New reviewed launch plans allow three minutes for graceful close. AIW sends
close requests to the verified process's visible, enabled windows, including
windows that become available after a startup dialog closes. Use an overall
Start timeout that covers installation, window readiness, closure and cleanup.
This is a launch smoke check, not an interaction test, isolation verdict, or
packaging result.

### Keep a reviewed MSI window open for an operator

Use the same verified install-only selection and separately approved fresh
plan. In the scenario above, replace the graceful-close step with the typed
operator wait. For example:

```yaml
- type: waitForUserClose
  timeoutSeconds: 120
```

Choose 30 to 600 seconds. The clock starts only after AIW observes the
launched application's own visible window and checks its standard-user token.
Set the outer Start timeout to cover installation, window readiness, and this
session. Interact inside the Sandbox and close the application normally;
AIW does not send a close message in this mode. An expired wait is an
unsuccessful attempt, and the process job and Sandbox are cleaned up.
There is no host file, network or clipboard access. Scratch data stays in
the Sandbox and is discarded with it.

Use `run report-wsb-msi-run` for the retained report. A successful
`interactiveSession` proves the window, the standard-user context, natural
exit, and cleanup. It does not prove which controls someone used, establish
an isolation verdict, or produce a package.

### Verify an operator's guest-local document edit

For a reviewed entry point that accepts a text file as its only argument, use
the same `prepare-wsb-msi` selection options and operator-close scenario.
Set the scenario's `launch.arguments` to exactly one item:

```yaml
arguments:
  - 'C:\Users\AiwStandardUser\AppData\Local\AIW\Scenario\document.txt'
```

Keep the entry-point declaration's default arguments empty. The compiled
plan binds the guest path and two SHA-256 digests. Review and approve that
plan before Start. In the Sandbox, confirm the document initially reads
`AIW initial document.` Replace the line with
`AIW application isolation document round-trip.` and keep exactly one
trailing Windows newline (CRLF). Save as UTF-8 without a BOM, then close
the application within the approved window. Closing without saving, a
different encoding, or different bytes fails the exercise.

The retained `interactiveSession` report records the observed initial and
saved hashes under `scenario.documentEdit`. AIW reads the file through
the retained guest directory before resuming the application and after
its natural exit and job cleanup. Document contents stay in the Sandbox.
Reopening the saved file and confirming the text rendered by the application
remain unmeasured.

#### Native Notepad++ edit and save control

VM107 verified the current x64 MSI `npp.8.9.9.1.Installer.x64.msi` in a fresh
offline Sandbox. The installer matched the publisher's SHA-256
`e3b0607a092ce2604fbdac027db2c94915995e8e568ebd226f8c5493c2f61a80`.
Generic discovery run `r5-notepad-8991-discover-r2` registered the MSI and
recorded the selected `Notepad++\notepad++.exe` with SHA-256
`5518ad65f576b993c48da1878bda83a62f7a101d246aefab472379ca8800390c`.
[Notepad++ 8.9.9.1 release](https://github.com/notepad-plus-plus/notepad-plus-plus/releases/tag/v8.9.9.1).

The operator used the static-CRT trial CLI and guest agent from
`bbb0d4aef44f0abc1029acb71caecbd13bd0b4d6` to prepare, approve and start two
fresh runs. In `r5-notepad-8991-edited-doc-r1`, the operator replaced the
initial line, saved and closed Notepad++. The retained `interactiveSession`
verified natural exit code zero, both document hashes, and cleanup.

In `r5-notepad-8991-unchanged-doc-r1`, the operator closed the editor with the
initial text untouched. Start failed, and the retained `unsuccessfulAttempt`
reported that the saved guest document differed from the approved edit.
Cleanup verified and the report contained no accepted document measurement.

| Evidence | SHA-256 |
| --- | --- |
| Initial UTF-8 text | `698221c478421c3f557330d03302595d66e5dc544e7527f76088f7f2ee6fffaf` |
| Saved UTF-8 text | `55666bc7399b14c1cdb77f1e0261e3b6f09e49aec11cda7de1685d73b8a7c9fc` |
| Positive retained report | `8f41c027fd471b1a94380bcbbf47364ea6e0c0f646c6bbb1a5019d524c00f564` |
| Unchanged-control retained report | `ea2f9e358ac95b7653d498e46b2850301f432668505adf2e26cca9b0961237ab` |

The protected runs remain under `C:\aiw\r5-msi-operator-20261202-r1` on VM107.
The controller keeps the tool pins, discovery report, editor selection, project,
and retained reports under `C:\aiw\reviewed-msi-document-bbb0d4a-tools-r1`.

### Reopen a reviewed MSI operator session in the desktop

On the original Windows host, go to **Results** and choose **Open a retained
MSI report**. Select the workspace from preparation and the
original JSON or YAML project. Enter the run ID and the independently enrolled
guest-agent SHA-256. Choose **Open application test** to verify the protected
records through the same verifier as `run report-wsb-msi-run`.

A completed operator session shows window readiness, natural exit and
historical cleanup. When the approved guest-local edit completed, the report
shows the exact initial and saved SHA-256 digests. A window-only session has
no accepted edit measurement. An unsuccessful attempt shows the recorded
outcome and historical cleanup, and labels retained guest diagnostics by
their evidence status. The report reads the existing records. Document
reopening, general compatibility and effective isolation remain unmeasured.

For a generic install-only run, use **Open install discovery** with the same
four inputs. The read-only view shows the installer digest, machine registration,
historical cleanup and completeness of the registered executable key-path scan.
Each observed candidate retains its Program Files relative path, component GUID,
byte count and SHA-256. An incomplete scan can return zero or more candidates.
Entry-point selection and approval remain separate.

### Package and replay a reviewed MSI

In Workbench **Results → Open install discovery**, a verified machine installation
with measured entry points offers **Export a replay package**. Choose the executable,
original MSI, and a new package folder. **Open and close (basic check)** uses the
selected executable without arguments, waits for its window, requests a normal
close, and checks for exit code 0. It does not check app functionality. To use an
existing scenario instead, choose **Use my own project** and select the project
and scenario ID.

The install scenario comes from the verified source. Export rechecks the
retained selection and installer bytes. **Open in package review** verifies the
saved bundle with the returned manifest pin; it does not prepare, approve, or
start it. Workbench starts with a new install-only replay; launching the app is
a separate operation after fresh matching evidence and approval. Registration
alone (including a per-user install) does not enable export.

`application export-msi-replay-package` reopens a completed install-only
report for the requested entry point and copies the exact MSI plus the
install and launch projects into a new protected directory. For example:

```powershell
aiw application export-msi-replay-package --installer <approved.msi> `
  --install-project <install.json> --install-scenario <id> `
  --launch-project <launch.json> --launch-scenario <id> `
  --source-root <verified-install-workspace> --source-run-id <install-run> `
  --source-guest-agent-sha256 <verified-agent-sha> --entry-point <relative-path> `
  --output-parent <existing-absolute-directory> --package-id <new-directory>
```

Keep the returned `manifestSha256` separately. On the replay machine, use
`application verify-msi-replay-package --package <path>` with
`--expected-manifest-sha256 <pinned-digest>`. Verification checks the whole
four-file inventory and exact contents. It neither installs the MSI nor
authorizes a run. The package does not contain a guest agent, runnable
approval, prior workspace or raw logs.

In desktop **Workflow → Review a replay package**, select **MSI replay**,
choose the bundle, and enter the separately supplied manifest SHA-256.
The verified view shows the installer hash and size and the reviewed executable
path and hash. Supply an independently enrolled guest agent, its SHA-256, an
existing evidence folder outside the bundle, and your operator identity.
Select **Prepare for approval** to recheck those inputs and create a fresh
install-only plan. The desktop presents the plan for explicit approval and
waits for a separate **Start** action. Start performs only installation and
discovery, not application launch. If preparation is incomplete, inspect
the retained locations reported by the desktop before trying again.

For command-line use, **Generate preparation command** remains available
with the trusted CLI path. Save the preparation JSON and use its
`workspaceRoot` and `runId` for `run review-approval` and `run start`.
For Start, pass `install.jsn` from the reviewed bundle as the project and
use the same independently enrolled guest agent SHA-256.

After the approved install-only run completes in a fresh Sandbox, check its
install-only evidence against the same package by adding `--replay-root`,
`--replay-run-id`, and `--replay-guest-agent-sha256` to the verification
command. It compares the newly measured product, component, exact path,
file size and executable hash and rejects the original run as replay.
To prepare the packaged launch, load the saved preparation JSON for the fresh
install-only run that just passed verification. In PowerShell, generate the two
JSON string entries from that record:

```powershell
$installReplay = Get-Content -Raw -LiteralPath (Read-Host 'Path to the fresh install-only preparation JSON') | ConvertFrom-Json
(ConvertTo-Json -Compress ('--replay-root=' + $installReplay.workspaceRoot)) + ','
ConvertTo-Json -Compress ('--replay-run-id=' + $installReplay.runId)
```

In a copy of the same pinned desktop command, find the embedded JSON
`"arguments"` array. Add a comma to the end of the `"--evidence-parent=..."`
line, then paste both generated lines before the array's closing `]`. Keep
the existing package, pin, guest agent and evidence parent entries. Arguments
after the wrapper's closing `}` are rejected before the CLI runs.

Run the edited command. Preparation reopens the evidence with the supplied
agent hash and requires the same match before creating launch intake or plans.
Use the new preparation result's `workspaceRoot` and `runId` to review the
launch plan, then approve and Start it separately with `launch.jsn`.

#### VM107 desktop replay trial

The Windows build used a fresh checkout based on `3c057ac`. The external
fixture was VideoLAN VLC 3.0.23 x64 MSI, 60,608,512 bytes, with publisher
SHA-256 `bc4b902a480b98a4a5479327a7f210f06369a59bf727649e320faba5b4ef1f5e`.
AIW used the generic MSI scenarios for discovery and launch. [VideoLAN release files](https://download.videolan.org/pub/videolan/vlc/3.0.23/win64/).

The source discovery run `external-msi-source-20261128-r2` returned
installer exit 0, observed fresh machine registration, found two executable
components, and verified Sandbox cleanup. Workbench on VM107 rejected an
incorrect manifest pin, then displayed the independently supplied bundle pin
`c366f98823be48670ba9ddfb4b362ffaa79d8adc5d407f7aa994a004631d0179` and
`VideoLAN\VLC\vlc.exe` with SHA-256
`bfa5740f028a8f310ca01c779bbc5f2f1b435c41539c54de592f715bb0c10389`.
The CLI used the native Workflow handoff arguments to create
`msi-replay-1795853618748862300` in pending approval. The trial driver
reopened that run's typed preparation records after its output-capture
deadline elapsed. Approval and Start occurred as separate operations.
The replay ran in a different Sandbox, returned installer exit 0, observed
fresh machine registration, reproduced both executable component identities,
and verified exact Sandbox cleanup.
Using that retained replay evidence, a separately pinned test bundle with a
different expected executable SHA-256 failed launch preparation with
`AIW_MSI_REPLAY_ENTRY_POINT_MISMATCH`. The refusal left the run directories
unchanged.
The intact bundle prepared a separately approved launch bound to the
replayed executable. The third Sandbox run
`msi-replay-1795854733784572800` reached the graceful-close wait but
timed out after 15 seconds. No successful launch result was admitted.
AIW stopped the exact Sandbox and both final provider lists were empty.
Private evidence is under `C:\aiw\MsiReplayDesktop-20261128`.

The follow-up run `vlc-graceful-close-180-20261128` reused the verified replay
selection and the same VLC installer. The new plan allowed three minutes for
graceful close and could close successive visible windows of the verified
process. VLC opened as a standard user and exited with code 0 after graceful
close was requested. The retained report verified cleanup, and both final
provider listings were empty. Evidence is under
`C:\aiw\MsiGracefulClose-20261128`.

### Installer diagnostics

Preview v0alpha3 specifies guest-local verbose Windows Installer logging and an
8 MiB diagnostic read limit. It uses flushed logging by default. Add
`--buffer-install-log` to review Windows Installer's buffered verbose mode.
A buffered log can lag the worker's actual stage while the process is running.
The retained raw log stays private. To inspect a captured log without writing
out its text:

```powershell
aiw application summarize-msi-log --log <private-install.log>
```

The summary recognizes a small set of English log records. It reports observed
client and server records, server-side package policy verification, a matching
allow record for the same package and server thread, the last recognized action
records, and separate log engine return codes. It skips unknown records and an
unfinished final line. Use independent client exit, matching transaction
events, and machine-context registration for the exact MSI ProductCode to
verify installation.

In fresh offline Windows Sandboxes, the 120-second client deadline expired
during package trust verification for both the repository control and the
external holdout. Traces for both packages recorded offline certificate
revocation (`0x80092013`) during trust processing, then `WinVerifyTrust`
returned success in about 121–122 seconds and App Control recorded a matching
allow.

At the existing 300-second maximum, the control exited successfully in 173.5
seconds, with matching transaction events, machine-context registration and
two installed executable candidates. The holdout reached `InstallValidate`
with flushed logging and `ProcessComponents` with buffered logging. Both
holdout runs reached the deadline without a client exit or machine
registration. The reviewed deadline covers Windows trust processing and
installation. The actual completion evidence determines the result.

## First capability

Stage an exact portable manifest into an offline disposable Windows worker and
run reviewed x64 entry points as a fresh ordinary user or zero-capability classic
AppContainer under that user. Code is separate from mutable work data. Grants
are explicit and limited to owned guest resources; no weaker fallback is allowed.

Existing project/scenario data compiles with versioned settings: scenario and
candidate, explicit relative cwd, exact inputs, process/total deadlines, bounded
captures and declared exit/work-file assertions. Staging, bounded
launch-to-completion, expected exit and file observation are the first typed
operations. Other mechanisms and verbs remain precise capability blockers.
Unknown fields and verbs fail closed. This first capability uses a bounded ASCII
Windows-relative path domain and refuses ambiguous device/stream/traversal names
and aliases instead of claiming general filesystem normalization.

Portable intake also rejects short-name aliases observed during directory
enumeration, including aliases assigned by Windows to otherwise ordinary long
filenames. This inherited policy can block an administrator's source before any
application runs. Choose supported source names as explicit run inputs and
reinspect their actual filesystem metadata; a filename that looks like 8.3 is
not proof of admission. Changing a source name changes its manifest and requires
fresh preparation and approval. Do not remove aliases or change volume policy to
reuse an old approval.

The compiler validates the whole manifest and resolves entry points to exact
content. A semantic workflow hash excludes display labels, host roots and the
selected policy. It aids comparison, not execution authority. Full approval binds
project, compiled plan, protected intake, inputs, agent, provider, workspace,
session and rendered configuration. Start remains separate.

Current generic plans use version 4 and preparation receipts use `v0alpha4`.
They approve the fixed signed collector channel, workflow and the closed
`sandboxSystemNoninteractive` context: collector token/process session 0,
fresh standard-user application session 0 and desktop policy
`noninteractiveLogonDefault`. The application never runs as SYSTEM. This
CLI-only context uses an explicit empty desktop string with CreateProcessAsUserW;
Windows chooses the connection under its
[documented process connection rules](https://learn.microsoft.com/en-us/windows/win32/winstation/process-connection-to-a-window-station).
The [process-creation contract](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
requires same-session handle inheritance and describes temporary use of assigned
privileges. No rights grant,
session reassignment, desktop ACL repair or interactive fallback is permitted.

Classic makes the single AsUser call inside the existing checked standard-user
impersonation scope, so Windows uses the target user's caller context for lookup.
The effective SID and deadline are checked immediately before creation. Ordinary
creation remains direct. Reversion is fail-stop; both returned handles are owned
immediately, and restored collector identity is checked before either success or
assignment-failure publication. The owned job contains the suspended process
before full dispatch/custody revalidation and token/PSS checks permit Resume.
`collectorUnimpersonated` describes checked collector boundaries, excluding the
deliberate profile/query/Classic-creation scopes; it is not continuous thread history.

Classic launch diagnostics query the profile folder and image/cwd access under
the collector and the fresh standard user before the single process-creation
attempt. Profile lookup follows the caller's identity as documented by
[GetAppContainerFolderPath](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-getappcontainerfolderpath).
Only the owned user's Packages subtree may be opened; other returned paths are
hashed without traversal. Diagnostic handles close before dispatch, and identity,
protection, image, cwd and deadline gates are checked again. On API failure, a
bounded ASCII `ctx1` suffix records HRESULTs, access results and file IDs in the
signed launch error. It does not replace that error or retry the application.
Successful launches retain no diagnostic suffix; queries can warm OS state, so a
later success does not identify the cause of an earlier failure.
An `unheld` folder result does not distinguish missing from denied ancestor
access. `outside` leaves access to that returned folder unmeasured, including
when the SYSTEM lookup selects another profile tree.

Collector protection `v0alpha5` records the held primary token's `TOKEN_OWNER`
separately from its user SID. For process/thread security and the primary default
DACL only, Owner Rights resolves to the measured SYSTEM or Administrators owner,
which must be absent from the application user and every application token group.
An individual NT SERVICE SID is recognized only when its complete canonical SID
is present in the held collector groups and absent from that application user and
all of its groups, regardless of group attributes. This recognizes inherited OS
service principals within the trusted collector environment; it does not grant
permissions, change ACLs, or establish protection from those services or brokers.
All 15 file and 14 process/thread denial measurements remain required. Missing
owner/group facts or an unrecognized trustee prevent application creation.
Protection v4 retains its stricter trustee rules and historical results remain
read-only under those rules. Source tests alone do not qualify the v5 path.
Requests use `v0alpha3`; channel bindings/bootstrap use `v0alpha2`. The signature
envelope and progress protocol retain their existing bytes and meaning.
These contracts passed the sampled native controls and workflows below; broader
native acceptance remains open.
Their exact typed Sandbox CLI protocol is part of plan hashing and approval;
preparation selects it from the verified Store package without claiming a live
version observation. Start must observe the same held provider version before
listing or starting sessions. AIW admits canonical four-part versions at or
above `0.8.107.0` and requires the supported wire format. Mixed tuples and
unexpected responses are refused. Native lifecycle qualification comes from
recorded worker tests for the specific provider version. Recovery additionally
requires committed approval and the same persisted plan/session protocol before
querying or stopping anything. Historical generic version-1/version-2/version-3 plans remain
readable with their original hashes but cannot acquire mutation authority,
including locked cleanup/discard. Preserve those runs and prepare a fresh
versioned plan; do not relabel or reuse an earlier approval.

## Worker and evidence

A fixed first-party agent reads a bounded read-only request. Source and fixture
mappings are read-only. The fixed elevated WDAG bootstrap holds the request and
agent and creates one fresh local SYSTEM ServiceAccount task with no triggers,
restarts or session override. A protected create-only intent binds one shared
monotonic deadline; the application also retains its stricter declared total
timeout. Only the unchanged, positively idle task can be deleted. Unknown or
active tasks remain for exact owned outer Sandbox cleanup, without Stop or replay.
The SYSTEM collector independently measures its primary identity and token/physical
session 0 before collecting. It stages code/data, establishes
a fresh ordinary user and launches each application directly with that user's
token. Collection stays in the elevated process. No secondary ordinary-user
observer or application-selected helper runs. Before dispatch, all fifteen
individual directory/progress-file mutation opens must return access denied under
the application user. Sharing violations and unknown results block dispatch.
Collection and signing stay in a protected guest-local directory outside every
mapping. Process/thread rights and the creator's primary-token default DACL must
also pass the closed trustee and native denial gates before process creation.
Mapped output is hostile transport. Mapped host ACLs are never changed to
manufacture this boundary.

The collector holds images, creates processes suspended, measures their token,
image, full-width lifetime and exact owned job, and flushes a pre-resume creation
record before resume. Progress records survive missing final completion; retained
reports project them separately as diagnostics. A creation record alone does not
prove application code ran. A final signed terminal, published after all four
raw artifacts are closed, authenticates the complete journal/result/evidence/
receipt against the immutable public local Start anchor. Imported signatures
without that independent anchor establish internal consistency only. See the
[channel requirements and qualification gates](ASSESSMENT-EVIDENCE-CHANNEL.md).

Retain actual image identity, full-width lifetime, root token, raw exit bits,
capture prefixes/completeness/overflow, declared file facts and independent
cleanup errors. Missing observations stay absent. Exit, token or outer Sandbox
boundary alone cannot become application success or an enforcement verdict.
Full descendant token/image, DLL/memory, registry and network-denial coverage
remain unmeasured; plans requiring unavailable evidence are blocked explicitly.

Retain failed and partial observations. Strict request/artifact admission precedes
report projection. Cleanup, functional assertions and driver completeness stay
distinct. Cancellation and exact-session recovery never replay an application.
Retained reopen/export never acquires a provider or executes an application.

## Package and comparison

Replay packaging consumes the same validated plan, payload manifest and inputs.
Transporting reviewed external bytes to an explicitly selected administrator
destination does not make them AIW distribution assets. Require closed inventory,
held copies and manifest-last publication. Import revalidates and recompiles the
same semantics, then creates fresh preparation, review, approval and Start.
Packages carry no reusable approval, session or compatibility credit. Assessment
must remain useful when packaging has a capability gap.

In the desktop, preview an assessment with a portable application folder and
select its declared input files. In **Export a portable replay package**, name
the new folder and choose an existing local destination outside the application
folder. Workbench reopens the selected inputs, writes the bundle to a fresh
folder only if the recompiled assessment still matches the preview, and verifies it before displaying the path and manifest SHA-256.
Keep that digest separately and open the new folder in **Review a replay
package** to prepare a fresh run. Export packages the selected inputs; it does
not attest to a previous run, start a worker, or include approval.

The first replay format is a protected directory with exactly `package.json`,
`payload/` and `inputs/`. It contains the same project and compiled workflow,
external application bytes and exact input files. Export uses held copies and
publishes the manifest last. Verification checks the complete inventory and
recompiles the project against actual payload/input hashes. It does not bundle an
agent, provider, runtime installer, approval or an executable launcher.

Comparison admits independently verified source, inputs, workflow, user model,
executor and comparable fresh environments, with only declared policy differences.
Failed baseline, incomplete capture, lost evidence or unknown cleanup cannot be
attributed to isolation. Content agreement and identical container bytes remain
separate claims.

## Acceptance

### Sampled native evidence

On source `315391e`, the same pinned CLI, guest agent and common assessment harness
completed two external workflows in fresh Windows Sandboxes on existing VM107.
Application names, payloads, SQL/arguments and assertions stayed in external run
data; there were no production-code changes or application-specific rebuilds
between fixtures. Both used the same intake, replay export/verification,
preparation, separate approval/Start, retained report and comparison services.

| Declared workflow | Ordinary and Classic results |
| --- | --- |
| Stateless JSON transformation | One launch, three steps and two assertions passed; complete 20-byte stdout, empty stderr |
| Initialize a supplied empty database, insert rows, query in a separate process | Two launches, six steps and five assertions passed; complete 25-byte query output, empty stderr and an 8,192-byte database |

Independent admission verified 29/30 signatures for the JSON runs and 36/37 for
the database runs. Actual root images and Medium standard-user/Low AppContainer
tokens were measured. Every passing trial verified empty owned jobs, account
cleanup, owned AppContainer-profile cleanup where applicable, exact Sandbox stop
and two final empty provider lists. Both retained comparisons admitted identical
project/content/semantic identities with only declared policy selection differing.
Database full-file hashes and extents matched; complete database bytes were not
retained for direct byte comparison.

The first database baseline failed opening its initially absent file. Versioned
CLI source inspection and success with a declared empty seed support an
initial-condition explanation; no native file-open error trace was collected.
That authenticated failure remains retained, without an isolation-incompatibility
claim. A new explicit zero-byte input condition, with
the same executable/SQL/protection options, required fresh plans and approvals.
It did not rewrite or replay the failed run. This demonstrates both truthful
failure reporting and correction through run inputs alone.

Project-owned positive controls passed in both policies. Separate overflow and
timeout controls authenticated incomplete outcomes without workflow success and
verified cleanup. Repeated retained Read returned matching full-report hashes and
lengths for the four passing external runs. Six production sanitized JSON reports/comparisons
were exported from admitted retained bytes without application/provider calls.
This qualifies the declared CLI/root-token scope, not every restriction, native
desktop operation, installer family or arbitrary application. Private raw evidence
and payloads remain outside Git.

### Broader exit criteria

Prove the driver with project-owned controls before vendor trials. Exercise an
unchanged engine with stateless JSON and stateful database external run data.
Retain provenance and source-pinned stage results. Test plan/payload drift,
unsupported operations, unsafe paths, capture overflow, timeouts/cancellation,
interrupted or missing publication, non-replaying recovery, cleanup conflicts,
package round-trip and retained read/export without execution. Complete applicable
checks and independent review before delivering the draft PR.

This slice does not complete the seven-fixture/holdout matrix, every installer or
backend, generic MSIX authoring, W4/W5 or production acceptance. Preserve legacy
receipts and readers; retire superseded execution after equivalent generic
coverage transfers.

### Test an application in its installed context

From a verified **machine or current-user EXE capture** result, select the measured executable (x86 or x64 in the explicit mixed-PE Program Files (x86) and current-user LocalAppData Programs scopes; x64 for the older scopes). Choose **Test installed app** for the measured
executable. Enter the intended task and any
known exact launch arguments; the default window wait and use time are editable.
The next review binds the retained installer, its installer arguments, the prior
capture receipt, selected executable hash/path, and the separate application
launch arguments and limits. It stages a new offline Sandbox and reuses the
retained protected installer and guest agent. If the original enrolled agent is
older and cannot run the new installed-context operation, optionally choose your
current enrolled guest agent and independently recorded SHA-256. Review binds
both the prior agent receipt and the fresh agent pin; the replacement applies
to this test only, not same-agent parity or changes to the prior capture.
Approval and Start remain separate;
the previous capture stays available to export independently.

Install the application inside the new Sandbox (interact with the installer as
needed), then close the installer normally. The worker rechecks the selected
installed executable against the prior measured candidate and launches that
exact executable in place as a fresh ordinary user, not from a portable export.
For both explicit mixed-PE scopes, the worker independently remeasures the installer and chosen installed executable architecture. An x86 installer requires actual I386-on-AMD64 (WOW64) root evidence, and an x86 installed application requires the same actual observation at both process admission and its window; x64 does not require a WOW64 claim. For machine scope, that user is distinct from the installer administrator; for
current-user scope, both roots use the same measured ordinary user, interactive
session and logon identity in the new Sandbox, with no elevation fallback.
The ordinary Medium-integrity broker and installer share that account and
logon: held root, image, token, session and job observations are not tamper-proof
isolation against hostile processes running under the same account.
Use the application's window and
close normally. The result distinguishes installer exit/job observations from
the installed application's root token, window, natural exit and owned-job
completion, and requires temporary ordinary-user and Sandbox cleanup. Reopen
**View installed app test** or the retained EXE installer result later.

No new capture archive or portable export is produced by the test. The original
machine or current-user EXE capture remains available independently for exporting
measured files into the portable workflow.
Manual task completion, dependencies outside the measured scope, installer or
application activity outside each owned job, broader compatibility and effective
isolation are not established.

## Assess a legacy x86 portable application interactively

Choose the normal portable folder or standalone EXE assessment. AIW examines
the selected executable's protected PE header and labels recognized x86 and
x64 executables automatically; no architecture field is added. A measured x86
selection uses **Use it myself** with the same explicit ordinary or Classic
AppContainer mode, task, window, session and optional saved-file verification.

Review binds the measured x86 executable and existing exact source identity.
The disposable x64 Windows guest separately verifies the actual x86 root
through the observed WOW64 process and native machine pair. A requested x86
architecture alone does not establish a successful root measurement. Results
retain the standard window, natural exit, token and cleanup facts; the same task
can be repeated in the other mode. Neither x86 unattended/basic assessment nor executable assessment replay is
supported. Use the [separate EXE installer capture workflow](#capture-files-from-an-offline-exe-installer)
for reviewed mixed-PE candidates from Program Files (x86) or the fresh ordinary
user's LocalAppData\Programs. From settled
operator Results, use **Package this assessed application** to prepare an
unsigned x86 MSIX packaging source. AIW rechecks the held executable and exact
source inventory; the package architecture is measured, not entered by the
administrator. Review the unsigned package identity and requested full-trust
or AppContainer manifest using the same MSIX review and Build controls. The
packaging-only source cannot start a replay; the retained review and Build
receipts can be saved and reopened. Use [Verify a separately signed MSIX](VERIFY-SIGNED-PORTABLE-MSIX.md)
to verify the x86 copy; then use [Prepare test package](SIGNED-MSIX-LIFECYCLE.md)
for the existing separate disposable x64 Windows worker. The retained test
must measure the actual x86-on-AMD64 WOW64 root identity, and for manual use
the same architecture at the owned visible window. Assembly and signature
verification do not establish runtime success. A missing or
unsupported header or runtime observation is
not an isolation verdict or proof of incompatibility.


### Prepare a package source without running the app

From **Assess a portable app or EXE** (including **Assess exported folder** after an installer capture), choose **Build an MSIX without running** before or after inspecting the source. Select its measured x86 or x64 executable, choose the requested Package intent, enter a new source folder name, and select **Prepare package source**. This purpose hides unrelated assessment settings and does not require an enrolled guest agent. AIW remeasures and copies the exact application inventory into a fresh output folder and opens the existing unsigned MSIX Review. No guest agent, application run, compatibility finding, executable replay or signing is required or implied. The package name, Publisher, version and output, and actual FullTrust or AppContainer package mode still need separate explicit Review and Build. Verify an externally signed copy and Test Package on a disposable PC separately as usual.

## Review a standalone EXE

Supply the absolute `.exe` path to both `application plan-assessment` and
`application prepare-assessment` via `--source`. Declare `application.type: exe`,
an independently reviewed SHA-256, `architecture: x64`, and exactly one
entry point with `path: payload.exe`. The fixed entry path is the normalized
filename inside the Sandbox. Put the reviewed argument vector on the entry
point, leave the scenario's launch arguments empty, and specify the working
directory in assessment settings. The working directory is guest scratch space.
Choose the existing Ordinary or offline Classic AppContainer candidate.

Start the scenario with a typed `launch` and use the existing bounded exit
and work-file observations. The compiler inserts `stageExe` at index 0, so the
first launch is index 1 for output assertions. EXE `install`, installer
discovery, silent-install arguments, signer requirements, reboot, update and
uninstall are outside this capability. For a downloaded EXE with metadata
streams, first use `application import --kind exe --archive-download-metadata`
and supply the normalized payload from that intake as `--source`.

Preparation imports the reviewed file into the fresh workspace and binds the
file receipt and hash to the plan. Review and approve the plan before issuing
the separate Start. Start holds and verifies the protected receipt and payload
and maps only the normalized file's directory read-only. The authenticated
guest collector checks the staged image and holds the pinned image for launch.
The retained report and comparison use the same coverage rules as the portable
path. Two fresh VM107 Sandboxes passed the pinned first-party EXE control
under Ordinary and Classic AppContainer. The authenticated reports verified
staging, root policy, exit and captures, and exact cleanup. Descendant policy,
network denial, general compatibility, and effective isolation remain
unmeasured. [Standalone EXE verification](https://github.com/nathanmcnulty/app-isolation-workbench/pull/154).

## Preview a generic assessment in the desktop

Start in **Assess an application**. Choose **Windows installer (.msi)** for the
existing install assessment. For a known x64 portable app, choose **Portable
folder or standalone executable**, select the source, and click **Find executable
choices**. Pick the exact executable and choose the ordinary baseline or
restricted AppContainer. A standalone executable is staged as `payload.exe`.
EXE installation and automatic GUI close are not supported by this check.

**Choose evidence folder, save check and preview** writes ordinary, reusable
`project.json` and `settings.json` files in a new folder without overwriting prior
work. The check launches without arguments and expects exit 0 within 30 seconds
and zero bytes on stderr. An application can write informational stderr or need
operator input; a failed check is not by itself an isolation verdict. The evidence
folder carries forward; saving the check does not approve or start a run.

For different arguments, assertions, or scenarios, select **Advanced: use an
existing project and settings** and choose those files and the source. **Preview assessment**
uses the same planner as `application plan-assessment`. It shows the planned conditions
and steps, or lists the fields that need attention. Paths and arguments are the
requested values for a future worker run. The preview reads the selected inputs.

## Prepare and review a generic assessment in the desktop

After a successful preview, choose the exact file for each declared Work input,
the enrolled guest agent EXE, and an existing evidence parent on a local drive
outside the selected application folder.
Enter the agent's independently recorded SHA-256 and your operator identity.
**Prepare for review** shows when the desktop checks the selected inputs,
stages the protected workspace, and verifies it. When the review is ready,
review the steps, run conditions, plan hash and trust
changes. Type the displayed confirmation and select **Approve plan**. Once the
desktop shows **Approval recorded**, select **Start approved workflow** to run
the application inside a disposable Windows Sandbox. The results show the
recorded workflow, cleanup and coverage gaps. Cancel before Start to leave the
prepared evidence available for inspection.

The final generic preparation receipt uses compact JSON and has a 20 MiB limit
that includes the protected intake receipt and compiled assessment. Preparation
checks the serialized size before creating `preparation.json`. The 16 MiB
portable intake receipt limit and the 1 MiB preparation limits for plan files
and fixed-profile receipts still apply.

While a generic assessment is running, **Cancel owned run** records a request
for that exact run once the runner owns its Sandbox session. You can cancel
while it waits for the guest collector. The desktop waits for the runner's
result, so review the retained cleanup status before retrying.

If the assessment times out before the collector handshake, check the enrolled
guest agent and retained startup diagnostics. If it times out after the
handshake, use the retained authenticated progress to see how far it reached.
Missing workflow observations remain unmeasured in either case.

A preparation-only test on disposable VM107 staged the first-party EXE control
through the desktop service and verified the retained plan and enrolled agent
hash. The run stayed pending approval with no approval, Start intent, or result
record. The before-and-after process inventories showed the same Sandbox server.

A separate VM107 test exercised the desktop service with both approval and
Start. The Ordinary round-trip control produced the expected 37-byte document.
The verifier authenticated the output against the local Start record and
confirmed cleanup. Use an enrolled agent that supports the assessment source
type. An older agent can pass preparation and fail to publish runtime evidence.

The VM107 cancellation test waited for the trusted collector acknowledgement
before requesting cancellation through the desktop controller. The retained
run recorded cancellation and verified exact-session cleanup. The report had
no authenticated workflow outcome.

For a CLI handoff, cancel the desktop workflow before Start and use the
**Evidence root** shown in the retained result. In an interactive PowerShell
7.6 or later terminal on the same host, load its typed run locator and supply
the trusted `aiw.exe` from your measured build or verified desktop package.
Enter its independently verified SHA-256 from that build or package record.

```powershell
$aiwEvidence = Read-Host 'Paste the Evidence root shown in the desktop result'
$run = Get-Content -LiteralPath (Join-Path $aiwEvidence 'application-assessment.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
$aiwCli = (Get-Item -LiteralPath (Read-Host 'Enter the full path to your verified aiw.exe') -ErrorAction Stop).FullName
$aiwCliSha256 = (Read-Host 'Enter the independently verified aiw.exe SHA-256').Trim()
if ($aiwCliSha256 -notmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $aiwCli -Algorithm SHA256).Hash -ine $aiwCliSha256) {
    throw 'The selected AIW CLI differs from its recorded digest.'
}
& $aiwCli run status --root $run.workspace --run-id $run.runId
```

Confirm the run ID and plan hash match the desktop review and the retained
locator's `planSha256`. Read `core.planHash` when `core.status` is
`pendingApproval`, or `core.approval.planHash` when the state is `ready`.
For `pendingApproval`, use the following command to review the persisted plan
and trust changes. A matching `ready` run can go to the separate Start action.
Type `approve <printed-plan-hash>` only if the printed hash and scope match
your review. Cancel the prompt to leave the run pending.

```powershell
$aiwOperator = Read-Host 'Enter your operator identity'
& $aiwCli run review-approval --root $run.workspace --run-id $run.runId "--approved-by=$aiwOperator" --approved-at ([DateTimeOffset]::UtcNow.ToString('o'))
```

For an authorized run, enter the independently enrolled agent hash again and
issue Start as a separate action. The application runs in the disposable Sandbox.
When the operation finishes, open the generic retained assessment with the same
workspace and run ID to review the observations and cleanup.

```powershell
$aiwAgentSha256 = (Read-Host 'Enter the independently enrolled guest agent SHA-256').Trim().ToLowerInvariant()
if ($aiwAgentSha256 -cne $run.agentSha256) { throw 'The enrolled agent digest differs from the prepared run.' }
& $aiwCli run start --root $run.workspace --run-id $run.runId --project $run.projectPath --guest-agent-sha256 $aiwAgentSha256 --timeout-seconds 3600
```

## Open a generic retained assessment in the desktop

Under **Results → Open application results**, the default report kind is
**Generic application assessment**. Choose the original workspace and enter
the run ID returned by preparation. Historical report readers remain available
in the report-kind list; historical fixed-workflow selections are grouped
separately. A completed workflow also opens its result in Results automatically. The desktop reopens the protected record through the shared
assessment verifier and shows recorded cleanup and gaps. Authenticated local
Start evidence also shows the declared workflow outcome and the recorded steps,
including exit codes and timeouts where available.
A verified workflow badge requires authenticated local Start evidence and
verified cleanup. Loading the report performs no provider action.

## Export a generic assessment report from the desktop

From a displayed generic assessment result, select **Export assessment report
JSON…** and choose a new file outside the retained evidence folder. The desktop
reverifies the same retained run before writing. If its report changed, reopen
the run to inspect the latest result before exporting. Existing files are
preserved.

The JSON includes the source and workflow identities, observed results,
historical cleanup and coverage gaps. A cancelled or incomplete run can still
have a report. Missing observations remain unmeasured.

A VM107 proof exported the retained round-trip report and matched its exact
JSON bytes. The export refused changed report data, existing files and
destinations in the evidence folder. Five source records matched their
original hashes after the proof.

## Packaged desktop acceptance with Windows Sort

On December 2, 2026, the unsigned x64 desktop ZIP from revision
`5d624716fc3bba0ffff4f05a17e270fe09b9a825` passed exact inventory verification
after transfer to VM107. The operator used the extracted binaries and supplied
assessment files through the GUI. The worker had no compiler on its PATH.
Windows Sort was outside the repository fixture corpus. The input was the VM's
Microsoft-signed inbox `sort.exe` (version `10.0.26100.1`, 49,152 bytes). The
declared workflow sorted five ASCII CRLF records, including a duplicate, using
`/l C input.txt /o sorted.txt`. [Microsoft Sort reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sort).

Both modes previewed with zero provider calls and zero application executions.
In the GUI, preparation recorded `pendingApproval` without acquiring or mutating
the provider. The operator confirmed the exact plan hash and selected Start as
a separate action. Classic AppContainer ran in Windows Sandbox `0.8.114.0`,
with guest Windows build `26100.9974`. All four steps passed, including launch
with exit code zero and the exact 25-byte output assertion. The report recorded
authenticated local Start, complete stdout and stderr capture, and verified
cleanup. The operator exported the verified report from the GUI to a new file
outside the retained evidence root.

| Evidence | SHA-256 |
| --- | --- |
| Desktop ZIP | `d23f149f0fa5b7811e2d98bbadb77d5ac9af0b0022fed971c4a6051c8ba88916` |
| Package receipt | `e063fee0d495cc48a845672ac7eee8225f2ec7f7791a31298652ee499e0095f9` |
| Windows Sort EXE | `c887e1dab6255d334254817c5b2f51c4aed2d67816c7e55d69c7759acb951c9e` |
| Enrolled guest agent | `4065ed417fd2047bea93eb4bd99fa9f758e975546200f7da3c7fa2054903fd96` |
| Input text | `c4385745a055d6d04a116b5bbbc5e8a3a8fcc9c753a6161f14046887ea2f1734` |
| Observed sorted output | `0fb1f8951da003c502a4497ad6de2f3eb1c19b066260fbf61dadf03efad2c442` |
| Exported report | `08a0c5369d2c9e32256b17c971490c6c4722f8482a400b573316770341be8cbf` |

The evidence for `assessment-1796260667258730900` lives under
`C:\aiw\packaged-sort-20261202-r1\sort-evidence` on VM107. The controller keeps a
verified copy of `sort-report.json` with `verified-handoff.json` under
`C:\aiw\generic-assessment-108\packaged-desktop-5d624716fc3b-r1`. The report's
declared workflow passed. Its broader outcome remains `insufficientEvidence`,
including for descendants, network denial and effective isolation. The R5
fixture matrix and independent holdout remain open.

## Paired Windows Sort CLI control

On December 12, 2026, the locked Windows CLI build from the tested [#203
integration](https://github.com/nathanmcnulty/app-isolation-workbench/actions/runs/49013504100)
ran the same reviewed Sort executable and 25-byte input in fresh Ordinary and
Classic AppContainer Sandboxes. The integration tree matches the #203 merge
(`50e313bc54cbe0596167bc98ec45af18ca11393b`). Both used Windows Sandbox
`0.8.114.0` with guest Windows `10.0.26100.10251`.

Each run verified all four workflow steps, exit code zero, complete stdout and
stderr capture, the expected root-token policy, and exact cleanup. Both
produced the same 25-byte sorted output, SHA-256
`0fb1f8951da003c502a4497ad6de2f3eb1c19b066260fbf61dadf03efad2c442`.
`application compare-assessments` reopened both retained reports and marked
them comparable, with both Start records authenticated.

| Mode | Guest receipt SHA-256 |
| --- | --- |
| Ordinary | `fb6eb75c2437f5228eac4bd8c3fe5e9694a1cba83c9929b55798dfdc081ca89f` |
| Classic AppContainer | `31f6ee176038270e967e32b60be39011e8b639a8bc2f16ea61659387d8366e50` |

This records one standalone EXE workflow and the root process policy. It
does not establish descendant coverage, network-denial behavior, general
compatibility, or effective isolation, and it does not qualify VLC.

## Compare generic retained assessments in the desktop

From a displayed generic assessment report, select **Use as baseline** or
**Use as candidate** to fill that slot in **Results → Compare retained
application assessments**. You can also choose a workspace and enter its
original run ID directly. Put the Ordinary run in the baseline and the Classic
AppContainer run in the candidate. When you select **Compare retained runs**,
the same verifier as `application compare-assessments` reopens and checks both
runs. The table shows each declared workflow result and historical
cleanup. A comparable candidate can still have a failed workflow. The scope
and gap list explains what the comparison covers and what evidence is missing.
Comparing retained runs leaves their evidence unchanged and performs no
provider action.

## CLI service path

All new commands consume administrator-supplied run data; no application recipe
registry or vendor asset manifest selects execution:

- `application plan-assessment`: inspect held portable or standalone EXE content and return the
  compiled plan or capability blockers, with zero provider calls/executions.
- `application prepare-assessment`: protect the exact source, inputs and enrolled
  AIW agent; import the hash-bound plan and return review data. The input map is a
  JSON object from reviewed input IDs to source files.
- `run review-approval` (or the existing explicit approval-record API), followed
  separately by `run start`: reuse the original approval and exact-session
  transaction, cancellation and recovery path.
- `application report-assessment` and `application compare-assessments`: read
  protected retained records, admit receipt/result/progress together, and project
  assertions, coverage and historical cleanup without acquiring a provider.
  Add `--include-replay-provenance` to `application report-assessment`
  for a `replayProvenance` field. A `matched` receipt comes from the
  retained evidence directory and matches the validated run and plan. It
  shows the recorded package manifest digest. The original package is
  needed to verify its bytes independently. Other statuses are `missing`
  for an absent receipt, `mismatched` for a failed identity, format or binding
  check, and `unavailable` when a receipt check cannot be completed.
- `application export-assessment-package`, `verify-assessment-package` and
  `prepare-assessment-package`: copy/verify portable directory data and prepare
  fresh review. Import never reuses execution authority.
- Add `--format review` to `verify-assessment-package` for a compact, read-only
  JSON review bound to the exact `package.json` SHA-256. It shows declared
  inputs, ordered steps, requested run conditions and expected outputs.
  Launch steps show an argument count. Verification reads the package in place.
- `application compare-assessment-packages --baseline <package> --candidate <package>`
  verifies both packages in place and reports manifest identities and changed
  declaration categories. Changes to ordered steps include argument and exit
  expectation changes. The output describes the plans, with no runtime findings.
  Add `--include-candidate-review` to see the candidate's declared inputs, steps,
  requested run conditions and expected outputs alongside the change summary.
  Use `candidateReview.packageManifestSha256` to pin preparation to the candidate
  shown in that combined review.
- After exporting a portable or MSI replay from the desktop, click **Open in
  package review** to carry its exact folder and manifest SHA-256 into the
  existing in-place verifier without selecting either again. A changed
  package is refused; reviewing an export does not prepare, build, or start it.
- In the desktop Workflow view, choose an existing candidate under **Review a
  replay package** to verify it independently. Portable candidates can be
  compared with a baseline, and you can supply an independently recorded
  expected manifest SHA-256. MSI replay requires an expected SHA-256. Under **Prepare the verified replay**, supply the
  enrolled agent path, its independently recorded SHA-256, an existing local
  evidence folder outside the package, and your operator identity. Select
  **Prepare for approval**. The desktop rechecks the reviewed manifest and
  package, prepares a fresh plan, and requires a retained preparation receipt
  before offering review. Approve the new plan and select **Start** separately.
  The result opens in the existing assessment view and can be used in retained
  comparison. The MSI replay still uses a manual CLI handoff.
- To require the exact previously reviewed `package.json` bytes, pass the
  review or comparison's `packageManifestSha256` as
  `--expected-manifest-sha256 <sha256>` to `verify-assessment-package` or
  `prepare-assessment-package`. Preparation checks the pin before it writes
  the workspace. A manifest-only edit requires a new review hash. Pinned
  preparation returns the run locator and `receiptRetention`. A value of
  `retained` means `replay-package-preparation.json` contains the run ID, plan
  hash and verified manifest digest. A value of `failed` means preparation
  completed and the original locator remains usable. This invocation could
  not publish the receipt. If the receipt is required, prepare again
  with the reviewed digest. The existing approval and Start steps still apply.

### Verify CLI replay preparation before a live trial

Desktop review and optional baseline comparison are read-only. A fresh
candidate review supplies the exact manifest SHA-256 for desktop preparation
or the optional CLI path. A changed candidate must pass a new review before it can be prepared
with a new pin.

AIW preparation requires x64 Windows build 26100 or later, available
virtualization, and one trusted x64 `MicrosoftWindows.WindowsSandbox` Store
registration for the same Windows account that will run AIW. Windows Sandbox
`0.8.107.0` is the minimum. AIW verifies the provider file and Store catalog
and binds the exact provider version into the run. Supply the measured AIW CLI, the
independently enrolled guest agent and its recorded SHA-256, the reviewed
package, and an existing local evidence parent.

Check registration from the intended operator account with a read-only query.

```powershell
Get-AppxPackage -Name MicrosoftWindows.WindowsSandbox |
    Select-Object Name, Version, Architecture, Status
```

If the registration is missing, use Microsoft's documented optional-feature
installation and Store upgrade process on an authorized lab host. Check the
resulting version against the minimum before preparing. An update after
preparation requires a fresh plan and approval for the updated provider.
[Microsoft installation guidance](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-install) ·
[Microsoft Store upgrade guidance](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-versions)

1. To verify the alternative CLI path, use PowerShell 7.6 or later and the
   trusted AIW CLI. Supply the same reviewed package and pins:

   ```powershell
   $prepareJson = & $aiwCli application prepare-assessment-package `
       --package $package --expected-manifest-sha256 $manifestSha256 `
       --guest-agent $agent --guest-agent-sha256 $agentSha256 `
       --evidence-parent $evidenceParent --operator $operator
   if ($LASTEXITCODE -ne 0) { throw 'Portable replay preparation failed.' }
   $prepared = ($prepareJson -join [Environment]::NewLine) | ConvertFrom-Json
   ```

   Check that
   `approvalRecorded` and `executionStarted` are false and that
   `run.planSha256` agrees with `proposedApproval.planHash`. For the receipt
   acceptance check, require `receiptRetention` to be `retained`.
2. Reopen the run using the same trusted CLI and the workspace and run ID
   from the preparation response.

   ```powershell
   $run = $prepared.run
   & $aiwCli run status --root $run.workspace --run-id $run.runId
   & $aiwCli application report-assessment --workspace $run.workspace --run-id $run.runId --include-replay-provenance
   ```

   Confirm `core.status` is `pendingApproval` with the same plan hash, the
   report's `evidenceStatus` is `notRun`, and `replayProvenance.status` is `matched`
   with the reviewed manifest digest and the prepared plan hash.
3. For a separately authorized live trial, review the exact retained plan
   in an interactive terminal. Record approval only after confirming the
   plan and trust changes printed by the CLI. Use the approved operator
   identity from the preparation review.

   ```powershell
   & $aiwCli run review-approval --root $run.workspace --run-id $run.runId --approved-by $prepared.proposedApproval.approvedBy --approved-at ([DateTimeOffset]::UtcNow.ToString("o"))
   ```

   The confirmation is `approve <printed-plan-hash>`. Approval records
   permission for that plan. A separate `run start` supplies the same
   workspace and run ID, `run.projectPath` as the project, and the
   independently enrolled agent hash. Reopen the report after the trial to
   check the observed workflow, evidence gaps and recorded cleanup.

Use `schema assessment-settings`, `compiled-assessment`,
`application-assessment-guest-request`, `application-assessment-result`,
`verified-assessment-evidence` and `generic-application-run-report` for the closed
versioned contracts. Application metadata and exact argv are private run inputs;
sanitized reports omit raw captures, paths, process IDs, SIDs and free-form native
diagnostics. Those remain in protected evidence for diagnosis.

Typed Windows Sandbox preparation failures retain their existing category and
stage through the generic CLI path. Public details are static and omit native
error text; direct service failures do not infer a run ID. Other unclassified
admin failures can still return the generic CLI error. A category identifies the
failed requirement, not its native cause or whether cleanup completed.

The monotonic workflow budget includes setup and prevents late application
dispatch. Synchronous filesystem/profile/native calls can overrun that budget;
the separate outer Sandbox watchdog bounds worker lifetime. This is not a hard
real-time I/O cancellation guarantee. General installer/GUI automation,
broad native acceptance, Benchmark 2 and
W4/W5 remain open.

### Observe package-local settings during Test Package

For a signed package, choose **Use it myself** (or an eligible retained
saved-file task) and optionally **Observe changes in one package data folder**.
Enter one existing or expected relative folder beneath that package's LocalState,
for example AIW/Scenario. The ordinary test PC derives this location from the
exact verified new package registration, never from an absolute caller path. No
directory is created for the observation. AIW measures the baseline after its
reviewed input staging and takes the second snapshot after the held application
root naturally closes, before registration removal. This observes only ordinary
file names, lengths and SHA-256; limits are 64 entries, 8 relative levels, 16 MiB
per file, 64 MiB total and a cooperative 10-second deadline per collection.
Unsafe, unreadable or changing inventories are unavailable, not an unchanged
result. Use non-sensitive test data: metadata itself may be sensitive.

Reopen the returned report against its exact original test package. Results show
folder presence and added, removed or changed file metadata only when both
phases were available. This does not compare package LocalState with portable
AppData, establish app compatibility or isolation, or observe other package
processes, settings outside the selected folder, registry, or data deletion on
uninstall. State-observation completeness is separate from the existing
install/use/cleanup outcome.
