App Isolation Workbench
Windows x64 assessment preview

Use AIW to assess an application you supply. The generic desktop assessment
starts with a portable x64 application folder or a supported standalone x64
EXE that does not need installation. You declare the steps, test inputs, and
expected results. AIW does not select behavior based on the application name.

Before you start
----------------
- Use an authorized x64 Windows 11 lab host (24H2/build 26100 or later) with
  virtualization and a trusted Windows Sandbox Store registration (version
  0.8.107.0 or later) for the Windows account running AIW. Use a disposable
  Sandbox and non-sensitive inputs. Do not test on a production endpoint.
- The desktop requires Microsoft Edge WebView2 Evergreen Runtime on the
  host. It is normally present on Windows 11. The AIW ZIP does not include
  it. If it is missing, obtain the Evergreen Runtime from Microsoft:
  https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution#deploying-the-evergreen-webview2-runtime
- Verify the preview archive and the AIW publisher signatures against the
  release's verified inventory and provenance. Obtain the expected SHA-256
  of the signed aiw-guest-agent.exe independently from the trusted release
  record or your administrator. A digest computed only from an EXE you just
  received does not establish its identity. Stop if the identities disagree.
- Supply an assessment project and settings, the app, and any declared test
  files. Keep a local evidence folder outside the app or replay package.
  Repository verification scripts and the optional CLI handoff use stable
  x64 PowerShell Core 7.6 or later; the generic desktop steps below do not
  require entering those handoff commands.

Prepare, review, and run
------------------------
1. Open aiw-desktop.exe. In "Prepare an application assessment", choose the
   project file, its settings, and the app folder or standalone EXE. Select
   "Preview assessment". Read the requested steps, conditions, and blockers.
   Preview reads the selected inputs; it does not run the app.
2. Choose each declared Work input, the enrolled guest-agent EXE, and the
   existing local evidence folder. Enter the independently recorded guest
   agent SHA-256 and your operator identity. Select "Prepare for review".
3. Review the workflow, run conditions, plan hash, and trust changes. Type
   the displayed confirmation and select "Approve plan" only if it matches.
   After "Approval recorded", select "Start approved workflow" separately
   to run the approved assessment in the disposable Windows Sandbox.
4. Check the observed outcome, gaps, and cleanup. If needed, use "Cancel
   owned run" once the runner owns the Sandbox, and wait for the retained
   cleanup result before retrying. Keep the original workspace and run ID
   to reopen the report. Where comparable, compare the same workflow under
   Ordinary and Classic AppContainer. A failed baseline or missing evidence
   does not show that isolation caused a failure.

If the desktop window does not open, capture the startup error dialog if
one appears. If it shows a Diagnostics path, preserve that log:
%LOCALAPPDATA%\AppIsolationWorkbench\Diagnostics\startup-*.txt
The log is not guaranteed; a failure before AIW starts may leave none.

Replay and limits
-----------------
"Review a replay package" verifies a supplied portable replay directory.
Review the exact manifest, then use "Prepare the verified replay" for a
fresh plan. It needs the enrolled agent and independently recorded digest,
the evidence folder outside the package, and an operator identity. Replay
never carries previous approval; you must review, approve, and Start
again. The optional CLI route uses PowerShell; MSI replay remains a
separate manual CLI handoff, not part of generic desktop assessment.

The preview is AIW-only. It does not ship, download, or license your app,
build a deployable app package, or qualify installer, GUI automation, or
production compatibility. A data-only replay directory is not a deployment
package; it can contain external app files and inputs. Keep it and retained
evidence private unless you have reviewed the contents and have permission
to share them. Export only to a new path outside the evidence folder, and
review the resulting report before sharing. Missing observations remain
unmeasured. A pass is not a safety or isolation guarantee.

Assessment setup and optional PowerShell handoff:
https://github.com/nathanmcnulty/app-isolation-workbench/blob/main/docs/APPLICATION-ASSESSMENT.md#prepare-and-review-a-generic-assessment-in-the-desktop
Portable replay review and CLI details:
https://github.com/nathanmcnulty/app-isolation-workbench/blob/main/docs/APPLICATION-ASSESSMENT.md#cli-service-path
