# Test a separately signed portable MSIX in the development worker

The [portable candidate](PORTABLE-MSIX-CANDIDATE.md) is a full-trust MSIX
delivery package, not an AppContainer or App Silo candidate. A verified
signed copy has not thereby passed installation or activation.

The standalone development bridge uses the **existing enrolled disposable
VM107** and its local signed-in, unelevated ordinary-user session. It does not
run the package on the controller, enroll a user, reset the VM, install
certificates, invoke a signer, or publish an application. It does not invoke
the old fixed application recipe. The desktop supplies the same saved
Review/Build receipt pair; this bridge is not yet a desktop Test Package
button.

## Prepare and run

1. On the controller, save the Workbench receipt pair, keep the original
   unsigned file, and select the externally signed copy. Reverify and prepare
   the typed handoff, writing it to a **fresh local folder**. Example in
   PowerShell (use exact local paths and the current AIW executable):

   ```powershell
   aiw package prepare-signed-msix-test --receipts C:\Transfer\receipts.json --unsigned C:\Transfer\original.msix --signed-copy C:\Transfer\signed.msix > C:\FreshTest\request.json
   if ($LASTEXITCODE -ne 0) { throw 'Preparation refused' }
   (Get-FileHash C:\FreshTest\request.json -Algorithm SHA256).Hash.ToLowerInvariant()
   ```

   Read the generated request before starting. It contains the signed archive
   digest, reviewed package identity, full-trust runtime, exact executable and
   payload inventory. Keep the printed request digest separately from the
   transfer. Preparation repeats the trusted signed-copy verification and
   performs no application execution.

2. Transfer the exact `request.json`, `signed.msix` and current trusted
   `aiw-msix-worker.exe` to a new ordinary local folder on the enrolled
   disposable worker. Use a folder only trusted operators can write. Select
   the interactive test user's ordinary unelevated session. This command
   refuses the controller's identity, a different worker UUID, elevated
   session, changed request, or changed signed archive. Start the explicitly
   reviewed run in the interactive session (not an SSH session-zero process):

   ```powershell
   C:\FreshTest\aiw-msix-worker.exe candidate-lifecycle C:\FreshTest\request.json <request-sha256> C:\FreshTest\signed.msix
   ```

   The worker reserves two new files beside the handoff before starting:
   `signed-msix-lifecycle-started.json` and
   `signed-msix-lifecycle-result.json`. It refuses to overwrite them;
   never rerun a started handoff blindly. Inspect the retained result and
   registration first, then use a fresh request folder for another test.

## What the retained result means

- Installation checks this user's registration first and refuses *any*
  existing package of the selected name, including a conflicting publisher.
  It then measures the exact new registration, manifest, logo and reviewed
  payload bytes. No package name or executable is selected by a recipe.
- Activation uses Windows' packaged `IApplicationActivationManager` with
  the installed package family's `!App` identity and no arguments. It does
  **not** directly launch an executable. It retains the returned PID promptly,
  measures the actual process's package, image, token and session when
  possible, observes natural exit or asks its positively bound window to
  close. The worker never terminates a process by name or unbound PID. A
  bounded timeout may stop only a process already proved to be this activation;
  that is a failed basic open-and-close check, not a successful one.
- A quick exit can make process identity unavailable even when Windows
  accepted the activation request. This is **inconclusive**, not measured
  full-trust runtime success. The result separately records activation,
  observed runtime, exit and registration cleanup.
- Uninstallation is attempted only for the exact registration established
  by this run. A successful registration absence readback is not a claim of
  complete data or global system residue removal. Partial failures retain
  diagnostics; if exact ownership was not established, cleanup remains
  unverified, and the worker does not guess which registration to remove.
- Only a matching observed ordinary-user full-trust runtime, successful clean
  exit and registration removal can pass the basic check. Inconclusive and
  failed results return a nonzero command status. The worker has a bounded
  operation deadline. A started record without a terminal result requires
  inspection and recovery, not automatic replay.

This is an initial install/activation/uninstall capability, not full
application compatibility, scenario, update, residue, AppContainer, App
Silo, descendant or isolation validation. Its evidence records the worker's
same-user observations, not a hardened attestation against hostile code
already controlling that user or worker.
