# Working state

Start with `scripts/work-status.ps1`. The original recovery issue
[#108](https://github.com/nathanmcnulty/app-isolation-workbench/issues/108)
is closed. The [roadmap](ROADMAP.md#current-delivery-sequence) carries the
remaining delivery gates, and the
[stabilization ledger](https://github.com/nathanmcnulty/app-isolation-workbench/issues/143)
records merged revisions, checks and issue dispositions.

## Measured scope

- [Portable MSIX candidate assembly](PORTABLE-MSIX-CANDIDATE.md) takes a verified portable replay package to a reviewed pre-sign output. Full-trust delivery only: no app launch, signing, installation or isolation verdict.
  Workbench can review and explicitly build an unsigned candidate directly. Its embedded shared assembler consumes an independently reverified replay, not a sibling CLI or separate script checkout.

- A verified desktop ZIP ran the generic Windows Sort workflow through the GUI
  on VM107. The operator reviewed the plan, approved it, started the Sandbox,
  and exported the verified JSON. The exact output hash and cleanup passed.
  [Packaged desktop acceptance](APPLICATION-ASSESSMENT.md#packaged-desktop-acceptance-with-windows-sort).

- The generic corpus matrix tracks the 7-Zip portable comparison, VLC MSI
  replay and portable intake, and Notepad++ MSI edit-and-save controls.
  VM107 verified protected intake of the complete VLC 3.0.24 portable tree
  after the R1 refusals. Portable execution remains unmeasured.
  [Corpus results](INSTALLER-CORPUS.md#measured-generic-corpus-results).
  The [large MSI control and LibreOffice trial](INSTALLER-CORPUS.md#large-msi-control-and-libreoffice-install-discovery)
  recorded a completed control installation and a LibreOffice guest timeout.

- Two fresh VM107 Sandboxes verified the benign standalone EXE under Ordinary
  and Classic AppContainer. Both retained authenticated staging, root, exit,
  capture and cleanup evidence. Broader coverage remains unmeasured.
  [EXE proof](APPLICATION-ASSESSMENT.md#review-a-standalone-exe).

- The same pinned portable CLI and guest agent completed two external workflows
  under Ordinary and Classic AppContainer in four fresh Sandboxes. Retained
  comparisons preserve the coverage gaps and the earlier failed database
  baseline remains in the record. [Portable evidence](APPLICATION-ASSESSMENT.md#sampled-native-evidence).
- Offline MSI install discovery, reviewed launches and the native VLC desktop
  replay handoff have sampled evidence. Preparation, approval and Start remain
  separate. The retained trials include the original VLC timeout and successful
  follow-up. Current requested-close plans require a posted close request
  before exit can satisfy the step. [MSI evidence](APPLICATION-ASSESSMENT.md#review-a-machine-msi-install),
  [close controls](https://github.com/nathanmcnulty/app-isolation-workbench/issues/143#issuecomment-7246423730).
- Stabilization merged replay handoff and wrong-pin preparation fixes, MSI report
  attribution and close observation, and PowerShell and hosted owner-context
  verification.
  [Merged evidence](https://github.com/nathanmcnulty/app-isolation-workbench/issues/143#issuecomment-7246118032).

- The owner-compatible Windows trial independently verified all six immutable
  intake receipts, two each for MSI, EXE and portable inputs. The bounded trace
  matched all 15 intake command roots and observed zero unexpected children or
  known installer, application or provider starts. Event loss remains unmeasured.
  Both point-in-time provider inventories were empty.
  [Intake evidence](IMMUTABLE-SOURCE-INTAKE.md#native-result).

- The public discard command and all three staged recovery cases passed on
  VM107 with Windows Sandbox 0.8.114.0. The earlier public CLI trial and the
  final staged trial cover the fixed 19-object golden-probe tree.
  [Public discard evidence](https://github.com/nathanmcnulty/app-isolation-workbench/pull/150).

## Remaining scope

- The current-user mixed-PE EXE installed-context path extends the existing
  same-logon broker and measured x86/x64 lifecycle to a separate reviewed test
  from a settled prior capture. See [the installed-context workflow](APPLICATION-ASSESSMENT.md#test-an-application-in-its-installed-context).

- The desktop can prepare, approve, start, and cancel generic assessments. It can reopen and export retained reports and
  [compare two retained runs](APPLICATION-ASSESSMENT.md#compare-generic-retained-assessments-in-the-desktop).
  [Preparation and review](APPLICATION-ASSESSMENT.md#prepare-and-review-a-generic-assessment-in-the-desktop).
  Results can also reopen [MSI install discovery](APPLICATION-ASSESSMENT.md#reopen-a-reviewed-msi-operator-session-in-the-desktop)
  to show machine registration, scan completeness and the observed executable key paths.

- Reviewed MSI operator plans verified an exact guest-local edit and save on
  VM107. A fresh unchanged control failed and verified cleanup. Reopening
  remains open. [Native document results](APPLICATION-ASSESSMENT.md#native-notepad-edit-and-save-control).
- Broader normal-use workflows, effective descendant and policy measurements,
  the fixture matrix and independent holdout, and retirement of fixed execution
  remain open. Draft #111 stays paused as a
  legacy research record. Its lifetime, image and job-accounting mechanisms
  need generic collector integration and tests before supporting descendant claims.
  [Migration and acceptance gates](APPLICATION-AGNOSTIC-MIGRATION.md#shipped-replacements-and-remaining-work).

Use the [development workflow](DEVELOPMENT-WORKFLOW.md#build-storage) for build
and evidence retention. Installer and application trials stay in disposable
workers. Preserve pinned inputs, retained evidence and blocked cleanup records.
The [prior handoff](https://github.com/nathanmcnulty/app-isolation-workbench/blob/f33320a21a67d3fec0121499b9fd28db09ea1ce7/docs/WORKING-STATE.md)
retains the detailed trial, storage and cleanup references.
