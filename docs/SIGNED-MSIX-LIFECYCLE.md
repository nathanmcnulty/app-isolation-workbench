# Test a separately signed portable MSIX in the development worker

The [portable candidate](PORTABLE-MSIX-CANDIDATE.md) may request full-trust
MSIX delivery or restricted AppContainer execution. Signing and manifest
intent alone do not measure runtime or prove broader isolation. A verified
signed copy has not thereby passed installation or activation.

Use a **separate disposable x64 Windows test PC** with your trusted current
AIW worker and an ordinary signed-in, unelevated interactive user. Workbench
does not install or run the package on the controller, enroll a user, reset
a VM, install certificates, invoke a signer or publish an application. The
generic worker does not use the old fixed application recipes.

An explicitly reviewed restricted package may declare only the standard
`internetClient` capability. Its V4 worker request and result bind that policy
independently of Basic open and close, Use it myself, or a saved-file check.
The worker measures the expected enabled Internet client SID
(`S-1-15-3-1`) on the actual AppContainer root token; for interactive use it
remeasures it at the visible window. Only that exact additional capability
and the optional intrinsic package capability are accepted. A missing,
unexpected or incomplete roster cannot pass. Workbench shows the declared
policy separately from actual recorded token evidence. This does not test
network reachability, inbound/private-network access, or filesystem grants.
A real test of a signed Internet-client control observed the required enabled
SID, its intrinsic package capability, and two additional unattributed
capability SIDs. The root roster failed closed and its registration was removed;
no operator window or network task was verified. Results distinguish the
enabled Internet client observation from the restricted profile mismatch and
retain the raw capability entries. Additional capabilities are not accepted
just because the required SID was present.

## Prepare and run

1. Copy the matching trusted AIW worker executable from your AIW distribution
   to the test PC, run `.\aiw-msix-worker.exe worker-id` in PowerShell and
   copy its ID.
   In Workbench, open the matching Review/Build receipt pair and verify the
   original unsigned file and separately signed copy. Under **Prepare test
   package**, paste that ID and choose an existing local output parent.
   Workbench repeats signed-copy verification and refuses the current
   controller's ID or a changed signed copy, then creates a fresh protected
   folder containing `request.json` and `signed.msix`. Choose **Basic open and close**
   (the default) or **Use it myself** with a single-line intended task and a
   30–600 second window. The task is instructions for you, not an automated
   assertion. The request pin binds that choice; changing it requires a
   fresh test folder. The request pin and ready-to-use worker command are displayed.
   For an exact saved-file check, choose **Verify a file I produce**, an
   optional input file, a local expected reference, and the output filename.
   Workbench measures the reference on the controller and sends only its
   expected extent and SHA-256; no separate reference file is transferred.
   The v3 request binds the task, input, output and expected bytes. The worker
   uses a new `%LOCALAPPDATA%\Packages\<package family>\LocalState\AIW\Scenario` folder
   in the verified package's data directory. Open the optional named input
   there, save the chosen output filename there, and close normally. The
   worker matches the exact bytes after natural root-process exit, removes
   its registration, verifies its fixed candidate transport, and publishes
   a matching `operator-output.bin` only on successful recorded completion.
   Return this file alongside the returned JSON report; Workbench checks its
   exact size and SHA-256 before accepting a saved-file result. This does not
   independently measure other task actions, descendants, all package data
   deletion, or broader isolation.
   When you exported a packaging source from a verified portable saved-file
   test, the matching signed candidate can offer **Reuse reviewed saved-file
   task**. This is optional and never starts a test. The prior task and use
   time, optional staged input leaf and expected output size/hash are shown
   before preparing the new test. The prior reference file path is not reused
   or retained. Workbench reopens the exact receipt-bound prior evidence,
   verifies its held input and matches the independently verified package
   source lineage. The selected signed package, worker ID, new protected
   folder and request pin are still reviewed separately. The worker retains
   its own 30-second admission wait, even if the original Sandbox wait was
   different. Changing source or receipts clears the selection. The new test
   runs in a different execution context; no compatibility or isolation
   equivalence is asserted, and the earlier result is not reused as a verdict.
   Keep this controller folder
   and copy it to the disposable test PC. No installation or start occurs
   during preparation.

   For CLI use instead, supply the chosen PC ID printed by the worker
   and keep the original file and matching receipt pair. Example:

   ```powershell
   aiw package prepare-signed-msix-test --receipts C:\Transfer\receipts.json --unsigned C:\Transfer\original.msix --signed-copy C:\Transfer\signed.msix --worker-id <test-pc-id> > C:\FreshTest\request.json
   if ($LASTEXITCODE -ne 0) { throw 'Preparation refused' }
   (Get-FileHash C:\FreshTest\request.json -Algorithm SHA256).Hash.ToLowerInvariant()
   ```

   For operator use, add both `--operator-seconds 240` and
   `--operator-task "Open a sample document and close the app normally"` to
   that command, and specify the chosen worker ID. The existing basic request
   (v1) is unchanged; operator requests use v2 with an explicit task and limit.

   The CLI's omitted worker ID is retained only for the original development
   bridge; supply your chosen PC ID for a new test. Read the generated request before starting. It contains the signed archive
   digest, reviewed package identity and architecture, requested runtime, exact executable and
   payload inventory. Keep the printed request digest separately from the
   transfer. Preparation repeats the trusted signed-copy verification and
   performs no application execution.

2. Transfer the exact `request.json`, `signed.msix` and optional `operator-input.bin` to a new ordinary
   local folder on the chosen disposable worker and place your current trusted
   `aiw-msix-worker.exe` alongside them. Use a folder only trusted operators
   can write. Select the interactive test user's ordinary unelevated session.
   Preparation refuses the controller's identity; the worker separately
   refuses a different PC, elevated session, changed request, or changed
   signed archive. Start the explicitly reviewed run in the interactive
   session (not an SSH session-zero process):

   ```powershell
   C:\FreshTest\aiw-msix-worker.exe candidate-lifecycle C:\FreshTest\request.json <request-sha256> C:\FreshTest\signed.msix
   ```

   The worker reserves two new files beside the handoff before starting:
   `signed-msix-lifecycle-started.json` and
   `signed-msix-lifecycle-result.json`. It refuses to overwrite them;
   never rerun a started handoff blindly. Inspect the retained result and
   registration first, then use a fresh request folder for another test.
   The worker materializes only its own compiled script in that folder, holds
   and checks its identity/bytes through invocation, then independently removes
   the exact file. A script cleanup warning is distinct from application
   registration cleanup.

3. Copy the returned `signed-msix-lifecycle-result.json` back to the controller.
   In Workbench, under **Open a test result**, select the original test package
   folder you retained here and the returned report. Workbench rechecks the local
   request and original signed package digests and matches the report to the
   exact request, signed package, plan and worker. It shows the recorded outcome,
   observed root mode and exit, and registration cleanup independently. An x86
   request shows the requested architecture separately from the actual held root
   WOW64 observation (I386 on native AMD64); for operator use, Results also
   shows the measurement at the owned visible window. Missing or inconsistent
   architecture observations cannot establish a successful x86 run. The
   report is the worker's recorded statement, not a signed attestation.
   Earlier fixed-worker reports can lack separate actual PC or mode summary
   fields; Workbench labels those historical observations and requires the
   raw measured ordinary full-trust token rather than assuming the mode.

## What the retained result means

- Installation checks this user's registration first and refuses *any*
  existing package of the selected name, including a conflicting publisher.
  It then measures the exact new registration, manifest, logo and reviewed
  payload bytes. No package name or executable is selected by a recipe.
- Activation uses Windows' packaged `IApplicationActivationManager` with
  the installed package family's `!App` identity and no arguments. It does
  **not** directly launch an executable. It retains the returned PID promptly,
  measures the actual process's package, image, token and session when
  possible. For x86 it additionally requires actual I386-on-AMD64 WOW64 from
  the held process, not a filename or manifest claim. It observes natural exit
  or asks its positively bound window to
  close. The worker never terminates a process by name or unbound PID. A
  bounded timeout may stop only a process already proved to be this activation;
  that is a failed basic open-and-close check, not a successful one.
  **Use it myself** additionally requires a visible owned window belonging
  to the already matched process within 30 seconds. The reviewed operator
  clock starts only when that window is observed, not during install.
  Perform the intended task and close normally; the worker does not send
  a close message in this mode. A missing window, timeout, or forced stop
  is not a successful operator test. The retained result records the window
  owner and bounded elapsed times, but does not independently measure your
  interactions, created files or task outcome. Use only disposable test data
  appropriate to the actual requested full-trust or restricted mode.
- A quick exit can make process identity unavailable even when Windows
  accepted the activation request. This is **inconclusive**, not measured
  root-token runtime success. The result separately records activation,
  observed runtime, exit and registration cleanup.
- Uninstallation is attempted only for the exact registration established
  by this run. A successful registration absence readback is not a claim of
  complete data or global system residue removal. Partial failures retain
  diagnostics; if exact ownership was not established, cleanup remains
  unverified, and the worker does not guess which registration to remove.
- The requested full-trust mode requires an actual matching medium-integrity,
  non-AppContainer token; restricted mode requires an actual primary
  AppContainer token, Low integrity, an AppContainer SID matching the
  Windows-derived package-family SID, and no observed additional capabilities.
  Windows may include its intrinsic package capability: only the exact enabled
  SID derived from the same package-family SID is accepted. The raw capability
  entries and attributes remain in the retained token observation; the result
  separately classifies the intrinsic and additional counts. An observed empty
  roster also qualifies; a missing roster, duplicate, or any other entry does not.
  Both require the same user, package, installed image and interactive
  session, without elevation or enabled administrators. Hidden, incomplete or
  contradictory token observations do not pass. The receipt labels requested
  mode and measured root-token mode separately. A matched root token,
  successful clean exit and exact registration removal can pass the basic check. Inconclusive and
  failed results return a nonzero command status. The worker has a bounded
  operation deadline. A started record without a terminal result requires
  inspection and recovery, not automatic replay.

This is an initial install/activation/uninstall capability, not full
application compatibility, scenario, update, residue, App Silo, descendant,
capability denial or broad isolation validation. Observed AppContainer root
token evidence is not proof of file/network/registry denial or child coverage. Its evidence records the worker's
same-user observations, not a hardened attestation against hostile code
already controlling that user or worker.
