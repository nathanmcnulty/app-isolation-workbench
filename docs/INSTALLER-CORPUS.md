# Installer corpus

The current corpus follows [issue #108](https://github.com/nathanmcnulty/app-isolation-workbench/issues/108)
and [roadmap R5](ROADMAP.md#r5---prove-generality-and-retire-fixed-execution).
Applications are regression data, never an admission list or product-code roadmap.
Users acquire and pin their own inputs; no vendor payloads belong in this repository
or AIW releases. Listing a fixture is not a download, execution or compatibility result.

## Application-neutral recovery corpus

The manifests below were inspected for #108 at Microsoft's
[winget-pkgs commit 041009ec9ce158c716313f615e940e8564a3d141](https://github.com/microsoft/winget-pkgs/tree/041009ec9ce158c716313f615e940e8564a3d141)
on 2026-11-08. Versions identify that research snapshot, not the latest available
version or authorization to use a later payload. Use x64 initially and validate
actual installed architecture separately from installer-wrapper architecture.

| Fixture / exact WinGet ID | Inspected manifest | Declared first workflow and useful variation |
| --- | --- | --- |
| 7-Zip / `7zip.7zip` | [26.06, EXE and MSI](https://github.com/microsoft/winget-pkgs/blob/041009ec9ce158c716313f615e940e8564a3d141/manifests/7/7zip/7zip/26.06/7zip.7zip.installer.yaml) | Create/list/extract controlled archive, verify contents; CLI and output assertions. Existing 26.05 evidence remains separate. |
| GIMP / `GIMP.GIMP` | [3.2.6, Inno EXE](https://github.com/microsoft/winget-pkgs/blob/041009ec9ce158c716313f615e940e8564a3d141/manifests/g/GIMP/GIMP/3.2.6/GIMP.GIMP.installer.yaml) | Open synthetic image, edit, save/export, reopen; GUI, graphics, profile state, user/machine scope. |
| LibreOffice / `TheDocumentFoundation.LibreOffice` | [26.8.2.2, MSI](https://github.com/microsoft/winget-pkgs/blob/041009ec9ce158c716313f615e940e8564a3d141/manifests/t/TheDocumentFoundation/LibreOffice/26.8.2.2/TheDocumentFoundation.LibreOffice.installer.yaml) | Writer open/edit/save and PDF export; multiple entry points and declared VC runtime dependencies. |
| Firefox / `Mozilla.Firefox` | [159.0, Nullsoft EXE](https://github.com/microsoft/winget-pkgs/blob/041009ec9ce158c716313f615e940e8564a3d141/manifests/m/Mozilla/Firefox/159.0/Mozilla.Firefox.installer.yaml) | Fresh profile, project-owned local HTML/assets, navigation/close; multiprocess and first run. |
| Chrome / `Google.Chrome` | [157.0.8103.39, enterprise MSI](https://github.com/microsoft/winget-pkgs/blob/041009ec9ce158c716313f615e940e8564a3d141/manifests/g/Google/Chrome/157.0.8103.39/Google.Chrome.installer.yaml) | Repeat local-content browser workflow; another engine/process model. Installer-created components are not all tested functions. |
| VLC / `VideoLAN.VLC` | [3.0.24, EXE/MSI/portable ZIP](https://github.com/microsoft/winget-pkgs/blob/041009ec9ce158c716313f615e940e8564a3d141/manifests/v/VideoLAN/VLC/3.0.24/VideoLAN.VLC.installer.yaml) | Play/seek/close synthetic local media; include portable-directory input and observable playback checks. |
| Notepad++ / `Notepad++.Notepad++` | [8.9.9, EXE/MSI/portable ZIP](https://github.com/microsoft/winget-pkgs/blob/041009ec9ce158c716313f615e940e8564a3d141/manifests/n/Notepad%2B%2B/Notepad%2B%2B/8.9.9/Notepad%2B%2B.Notepad%2B%2B.installer.yaml) | Open/edit/save/reopen controlled text; regression transfer from the separately pinned 8.9.8 reference. |

The matrix must exercise actual MSI, reviewed EXE, portable, multiprocess and
GUI/operator-assisted capabilities. Attempt every fixture through the same path,
retain useful failed/blocked results, and do not require every isolation candidate
to succeed. A matrix made only of blockers does not prove a useful engine.
Choose an additional holdout after implementation is fixed and complete a declared
normal-use workflow without product-specific production changes or a rebuild for
identity. See [release gates](RELEASE-GATES.md#first-generic-assessment-release).

### Acquisition and test boundary

Record package ID/version, source/manifest revision, final URL, architecture,
locale, installer type/scope, payload SHA-256, signature observations, dependencies
and input-fixture hashes. WinGet supplies acquisition metadata, not execution
permission. Review resolved install behavior; do not trust a manifest command
string, silently install dependencies or enable network access. Chrome's rolling
URLs require exact hash verification; drift requires a newly reviewed record.

Keep acquisition separate from offline execution and record actual payloads from
bootstrappers. Stage portable archives safely into a validated directory; archive
availability does not mean the executor already supports it. Use project-owned
images, documents, HTML and media. No personal accounts or proprietary user data
are required for these initial workflows.

Internet browsing, account sign-in, updates, downloads, printing, extensions,
plugins, shell integration, long-running services and physical devices are separate
coverage. Do not disable browser/application sandboxes to obtain a pass. Existing
Bambu evidence is a regression asset, not another required production product path.
Earlier VS Code/device/bootstrapper interests below remain potential generic data
scenarios; they do not justify new app adapters or restore the old profile sequence.

## Measured generic corpus results

| Fixture | Stages completed | Open coverage |
| --- | --- | --- |
| 7-Zip | The 26.06 Extra portable executable created, listed, and extracted a controlled archive under Ordinary. Classic AppContainer recorded a startup failure. Both runs verified cleanup. [Portable trial](#7-zip-extra-portable-archive-workflow). | Generic installer workflows and the cause of the Classic startup failure. |
| GIMP | Manifest reviewed. | Installer execution and the image editing workflow. |
| LibreOffice | The 26.8.2 x64 MSI reached the approved offline install-only run. The fixed guest process timed out after 300 seconds. The retained report verified cleanup. [Large MSI control and LibreOffice trial](#large-msi-control-and-libreoffice-install-discovery). | Installer completion, registration, executable discovery, Writer editing, and PDF export. |
| Firefox | Manifest reviewed. | Installer execution, local navigation, and multiprocess observations. |
| Chrome | Manifest reviewed. | Installer execution, local navigation, and multiprocess observations. |
| VLC | The 3.0.23 MSI installed and discovered its registered executables. A fresh replay reproduced their identities. A reviewed launch observed the player window, requested close, and verified exit and cleanup. The 3.0.24 portable WAV plan previewed in both modes in R1. After the R1 intake refusals, R2 verified protected intake of the complete vendor tree. [MSI replay trial](APPLICATION-ASSESSMENT.md#vm107-desktop-replay-trial), [portable trial](#vlc-portable-wav-preflight). Both modes later ran the portable remux and produced the same shorter WAV. | Exact PCM preservation, playback, and seek. |
| Notepad++ | The 8.9.9.1 MSI installed and discovered the reviewed editor. A fresh operator session verified an exact guest-local edit and save. A second session refused the unchanged document. Both verified cleanup. [MSI document trial](APPLICATION-ASSESSMENT.md#native-notepad-edit-and-save-control). | Reopen with the saved text, plus the EXE and portable variants. |

The independent holdout and broader isolation measurements remain open.

### 7-Zip Extra portable archive workflow

On December 2, 2026, the packaged CLI and enrolled guest agent from revision
`5d624716fc3bba0ffff4f05a17e270fe09b9a825` used the same data-only 7-Zip project
in two freshly prepared Windows Sandboxes on VM107. Both previews compiled the
same nine steps with zero provider calls and zero executions. Each approved
run staged the standalone x64 `7za.exe` as a one-file portable source, then
attempted to create, list and extract a synthetic archive. The selected 26.06
executable had no Authenticode signature. The 1,758,340-byte Extra archive
matched the publisher's asset digest before and after transfer.
[7-Zip 26.06 release assets](https://github.com/ip7z/7zip/releases/expanded_assets/26.06).

| Candidate | Retained run | Observed workflow | Cleanup |
| --- | --- | --- | --- |
| Ordinary | `assessment-1796261836315173200` | All nine steps passed. The captured listing showed exactly one 37-byte member, `input.txt`. The extracted file matched its expected bytes. | Verified |
| Classic AppContainer | `assessment-1796261853231826300` | All three processes were created and exited with `0xC0000142` (`STATUS_DLL_INIT_FAILED`). Exit and file assertions failed. No archive or extracted output was verified. | Verified |

Both reports authenticated local Start. The retained CLI comparison marked the
runs comparable. The Classic exit status identifies a startup failure and
leaves the failing component unmeasured. The assessment covers the declared CLI
workflow and measured root policy. Descendants, denial controls and effective
isolation remain unmeasured. The EXE and MSI installer cases remain open in the
generic matrix. [Microsoft NTSTATUS values](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55).

| Evidence | SHA-256 |
| --- | --- |
| Publisher's 7-Zip Extra archive | `396c180f12d2247c24b0b1fcd482c6fc2a2700f61211ffede1061dd971f5e104` |
| Selected x64 executable | `dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa` |
| Portable source manifest | `f8da2898886d9f02484bb6437a935d92ef819cde035915446b43f94b4a4d5da5` |
| Input and extracted text | `ce8603bd1d2d7422bacec27f024f3f5476d39eee6fcc64d77138b82082923f08` |
| Ordinary report | `38346271bdaf0e6697a8d552186bdc5e971bfbd3cdd93c5a5c30d8116b806c9b` |
| Classic report | `1ae45ec522c1de69244880f09b361873f3c423585c467130810bd22288044270` |
| Retained comparison | `b6d0e8c5001b4057a8812f05f7bc421a9d67d2b97a5b847a8f25f77c715a56d2` |

The protected evidence lives under `C:\aiw\r5-sevenzip-20261202-r1` on VM107.
The controller keeps the declarative project, settings, input, previews,
sanitized reports, comparison, and `worker-handoff.md` under
`C:\aiw\generic-assessment-108\r5-sevenzip-extra-2606`.

### Large MSI control and LibreOffice install discovery

On December 3, 2026, VM107 used Windows Sandbox 0.8.114.0 and the CLI and
guest agent from `d46906e6152d3e04f3fd521a80bf9ae9cea94928`. The earlier CLI
refused the 135,417,856-byte project-owned MSI at its 128 MiB preview limit.
The 512 MiB generic MSI path imported and independently verified that same
package, then prepared the offline install-only plan. The control contains an
unused 129 MiB inert stream to exercise package staging. Installed expansion
remains unmeasured.

After separate approval and Start, `large-msi-control-r1` recorded natural
installer exit 0. Machine registration for `{41E071FD-54DA-4EFF-9C99-BDC2BAE3770F}`
changed from `notRegistered` to `installed`. The registered executable
key-path scan completed with zero candidates, and exact cleanup verified.
Effective isolation remains unmeasured.

The vendor input was `LibreOffice_26.8.2_Win_x86-64.msi` (375,934,976 bytes).
Acquisition recorded a valid Authenticode signature from The Document Foundation.
The pinned WinGet manifest identifies version 26.8.2.2.
[Publisher MSI](https://download.documentfoundation.org/libreoffice/stable/26.8.2/win/x86_64/LibreOffice_26.8.2_Win_x86-64.msi),
[pinned manifest](https://github.com/microsoft/winget-pkgs/blob/041009ec9ce158c716313f615e940e8564a3d141/manifests/t/TheDocumentFoundation/LibreOffice/26.8.2.2/TheDocumentFoundation.LibreOffice.installer.yaml).

The separately approved offline run `libreoffice-2682-discovery-r1` retained
an `unsuccessfulAttempt`. The guest diagnostic reported that the fixed guest
process timed out after 300 seconds. Exact cleanup verified. The report contained no installer exit code,
registration observations, executable candidates or failure-progress evidence.
The cause remains undetermined. Writer editing and PDF export remain unmeasured.

| Artifact | SHA-256 |
| --- | --- |
| Project-owned control MSI | `3574eacd2b4fa2aa4a2e9531c3ccaa5b1209e7909a7670e61b92f4e7c69f7d7f` |
| Control report JSON | `0a878cc5282504cc8dc3875d65d6087e1acd1c341a3c799a2499b00fdceaba86` |
| LibreOffice x64 MSI | `ff4b911403b67ee9e6249f820f9782c44bb32c94fdaa45b0da53a8e419e5307a` |
| LibreOffice report JSON | `301c7713ed912a2bec857cb4640cf2434a907e0c55b07bea777756af5e86af50` |

VM107 retains the run records under `C:\aiw\r5-large-msi-control-20261203-r1`
and `C:\aiw\r5-libreoffice-26.8.2-r1`. On the controller, each exported
`records\start\report.stdout.json` is under `C:\aiw\generic-assessment-108`
in `r5-large-msi-control-20261203-r1` or `r5-libreoffice-26.8.2-install-only-r1`.

### VLC portable WAV preflight

#### R1 preview and intake refusals

On December 3, 2026, VM107 extracted the official VLC 3.0.24 Windows x64 ZIP.
The archive matched the publisher's SHA-256
`fcf30850371ad10c9373cc4f0f4501e7dee49e3e9ae9f20c72fb2661a1ca6323`.
The extracted `vlc.exe` had a valid VideoLAN Authenticode signature and SHA-256
`63d0d02df6e466d642b824dc66be6b5a134bf98b26747ffac8ec0d879dc180d7`.
[VideoLAN release files](https://downloads.videolan.org/videolan/vlc/3.0.24/win64/).

NTFS created 566 short-name aliases in the new extraction. Passive inspection
refused that tree. A dry run found zero affected registry keys. The operator
removed the aliases from this disposable copy and verified that every file's
path, size, and SHA-256 matched the pre-change inventory. Passive inspection
then admitted all 845 entries. [Microsoft short-name tooling](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-8dot3name).

Ordinary and Classic AppContainer both previewed the same four-step plan with
zero provider calls and zero application executions. The plan would remux a
synthetic mono PCM WAV to a new file and check its expected 16,044 bytes and
SHA-256. Ordinary preparation stopped before protected intake. A separate
intake-only probe returned `AIW_PORTABLE_IMPORT_REJECTED` and created no intake
directory. The only source component outside the protected leaf grammar was
the vendor locale directory `ca@valencia`. No Sandbox started, and media
processing, playback, and seek remain unmeasured.
[VideoLAN file conversion documentation](https://docs.videolan.me/vlc-user/desktop/3.0/en/advanced/transcode/transcode_and_save.html).

VM107 retains the vendor archive, compared inventories, previews, rejected
intake diagnostic, and incomplete workspace under
`C:\aiw\r5-vlc-portable-20261203-r1`.

#### R2 protected intake

VM107 extracted the same pinned official VLC 3.0.24 Windows x64 ZIP into a
fresh directory and left the NTFS short names in place. The CLI at
`cca7f1185dd13607149d5cd72b2a1fa61f0263f2` imported the complete tree.
Reopening the protected receipt verified all 845 entries, including 584 files
totaling 197,063,123 bytes, against the same source manifest. The original
`LIBVLC~1.DLL` short name still resolved on the source after import. The
protected copy passed strict destination verification, including the literal
locale path in the table below. [Portable intake change](https://github.com/nathanmcnulty/app-isolation-workbench/pull/184), [immutable intake contract](IMMUTABLE-SOURCE-INTAKE.md#coverage-at-the-reviewed-revision).

| Evidence | SHA-256 |
| --- | --- |
| Portable source manifest | `33c1f5b2fe451f1fd68fa9c336a3f0fdf332fd679a6a55495571f25ec84d5c93` |
| `locale/ca@valencia/LC_MESSAGES/vlc.mo` | `d8d13f74b23d61f733ca7cddbf3f570b3ed5b89968168f298d9486ee36428a4c` |
| Emitted CLI `receipt.json` | `94e52523d09328759e775f9e956edde225347028cbf222743e68616abd8aca60` |
| Emitted CLI `verify.json` | `7d08b0f1a89fd5a0f9e18aa3c78f2be5b29afdc51cd7aeb6d0e73fa28e1e70e7` |

The protected intake and original CLI records remain in the lab evidence archive.

### December 12 matched portable VLC run

The [cleanup fix from #203](https://github.com/nathanmcnulty/app-isolation-workbench/pull/203)
was tested with the complete protected 3.0.24 x64 tree above and the same
synthetic mono PCM input in two fresh, network-disabled Windows Sandbox
guests (26100.10251). Both plans first started VLC with its dummy interface
and quit, then launched it again for a local WAV remux. The input, commands,
deadlines, and exact output assertion were the same in both plans. No
VLC-specific logic was added to AIW.

| Windows mode | Launches and root-process checks | Actual WAV | Output assertion | Cleanup |
| --- | --- | ---: | --- | --- |
| Ordinary | Both exited 0; expected token verified | 15,244 bytes | Failed | Verified |
| Classic AppContainer | Both exited 0; expected token verified | 15,244 bytes | Failed | Verified, including AppContainer profile deletion |

Both output hashes were identical:
`5fc8011ef720b2c78a5e26d539afd29f72dc6c3d8c5d62a25425c41433c096fe`.
The unchanged assertion expected 16,044 bytes and SHA-256
`f6df04271b82a93a65bd760a6d65b1af3eaebb9bf9c9e2e9b005db3e0b914a77`.
The measured hash matches a canonical mono WAV containing 7,600 samples
from the periodic 8,000-sample input: 50 ms short. The periodic test signal
does not identify which samples are absent. The
[VideoLAN WAV demuxer](https://github.com/videolan/vlc/blob/3.0.24/modules/demux/wav.c#L521-L536)
processes PCM in 50 ms blocks, but that alone does not establish the cause.
AIW reopened both authenticated receipts but withheld a formal comparison
because the baseline workflow did not pass. Matching measured output is not a
successful waveform-preservation test or a difference attributable to
AppContainer.

| Retained AIW receipt | SHA-256 |
| --- | --- |
| Ordinary | `e57dc99ea58fd7c56bab34c9d14b2c96ba3479c6d30db2aabc13062be6eff371` |
| Classic AppContainer | `49671fb89ab22cba1d7c1c37a83a10986daae59085dc961360c71bb9e47e2cb9` |

## Historical local inventory and plans

The remainder preserves the 2026-09-07 inventory and later scoped observations.
Its profile sequencing and later future-tense instructions are historical; the
recovery corpus above and current roadmap set implementation order.

Read-only inventory on 2026-09-07 of the user-supplied `%USERPROFILE%\Downloads\installers` folder. No installer was executed, downloaded, unblocked, copied, or modified. These are candidate fixtures, not supported application profiles or successful installation results. Passive fingerprints below are not protected intake receipts.

Subsequent [Bambu feasibility trials](BAMBU-STUDIO-PROFILE.md) and [signed public acceptance](BAMBU-PUBLIC-ACCEPTANCE.md) supersede the inventory's original untested status. Approved standard-user local STL-to-3MF export, reporting, package assembly/replay and cleanup have retained acceptance evidence. The original installers were not executed on the host.

| File | MiB | Observed classification | Proposed coverage |
|---|---:|---|---|
| `Bambu_Studio_win-v02.08.02.60.exe` | 409.16 | Large EXE; bundled payload candidate, offline install unverified | Local model import/slice/save workflow first; printer/cloud integration separate |
| `ChatGPT Installer.exe` | 1.37 | Microsoft Store Installer wrapper | Store/download acquisition case; installed application not present in this file |
| `DriveManager-C3.2.0-windows-installer-x64.exe` | 24.68 | SK hynix signed EXE; offline install unverified | Install/UI/close and hardware-unavailable reporting; not a normal-user positive control |
| `npp.8.9.8.Installer.x64.exe` | 6.63 | Notepad++ EXE | First EXE-profile candidate using the existing document scenario |
| `npp.8.9.8.Installer.x64.msi` | 7.45 | Notepad++ MSI; matches existing live payload hash | Known MSI control |
| `Signal Private Messenger Installer.exe` | 0.78 | Microsoft Store Installer wrapper | Acquire direct desktop payload for an offline install/UI test; linking/messaging separate |
| `vs_BuildTools.exe` | 4.25 | Visual Studio 2022 bootstrapper | Pinned workload/layout acquisition and dependency-heavy installation later |

## Planned addition: Visual Studio Code

Requested 2026-10-11. VS Code is distinct from the Visual Studio Build Tools
bootstrapper above; no VS Code payload has been acquired or accepted by this record.
Microsoft supplies [user/system installers and ZIP archives](https://code.visualstudio.com/docs/setup/windows)
and documents [portable mode](https://code.visualstudio.com/docs/setup/portable).
Pin one x64 release and its exact payload/signature before any disposable-worker trial.

First compare an offline ZIP baseline with a user-install scenario: open a tiny
project-owned folder, edit/save a UTF-8 file, close/reopen and verify exact bytes,
settings location, process tree and cleanup. Keep portable and installed modes
separate because they place user data differently. Run as an observed standard
user; preserve Chromium sandboxing and record unsupported launch behavior.
Then add one fixed project-owned integrated-terminal command to test child
inheritance, deadlines and closure. Marketplace extensions, account sign-in,
Settings Sync, remote development and agent workflows require separate scenarios.
This candidate follows the current MSIX lifecycle and isolation-comparison gates;
it does not replace the existing comparison workflow or establish VS Code support.

## Installer distinctions

Signal and ChatGPT both expose `Store Installer` / `StoreInstaller.exe` version resources and Microsoft signer identities. Their small files are acquisition wrappers; installed app bytes and versions must be measured after acquisition. Signal's [official download page](https://signal.org/download/) offers direct Windows and Microsoft Store routes. Its [desktop installation guidance](https://support.signal.org/hc/en-us/articles/360008216551-Installing-Signal) requires linking to a phone for actual use. An install/first-window test must not imply messaging was tested, and no personal account linking or message sending is part of the initial fixture.

The DriveManager file is signed by SK hynix. Its [C3.2.0 manual](https://ssd.skhynix.com/download/driver_manager/Drive_Manager_Easy_Kit_Manual_C3.2.0_ENG.pdf) describes SSD monitoring, firmware updates, and drive erase, and requires administrator access for installation and use. Installation/window/close may be small tests, but physical-device functionality is a separate dependency. Missing hardware or denied device access in a worker must be reported explicitly. Physical host disks, firmware changes, erase, and hardware passthrough are outside this fixture's scope.

Bambu's accepted local export is a richer offline workflow. Slicing, cloud login,
printer discovery and hardware interactions remain separate unmeasured functions.

Visual Studio supports explicit workload selection and an offline layout, documented by [Microsoft](https://learn.microsoft.com/en-us/visualstudio/install/create-an-offline-installation-of-visual-studio?view=visualstudio). Pin the acquired payload/workload set rather than treating the bootstrapper hash as the final application identity. This inventory does not create that layout.

Every inspected EXE's PE wrapper header reports x86 (`0x14c`), including files named x64. That is the installer/loader architecture, not proof of installed application architecture. Payload architecture must be measured separately.

## Intake behavior exposed by this corpus

The initial native `application inspect` path accepted only `vs_BuildTools.exe`, including a cache-only embedded signature observation. It rejected the other six before signature inspection because their named streams violated the then-current unnamed-stream-only policy. All six contain `SmartScreen`; the two Notepad++ files and Signal also contain `Zone.Identifier`. Stream names do not establish that their contents are authentic or safe.

Separate passive Windows version-resource/signature observations reported valid signatures for Bambu (Shanghai Lunkuo Technology), DriveManager (SK hynix), and the Signal/ChatGPT/VS wrappers (Microsoft). Those observations do not satisfy AIW's protected intake authority or bind the eventual downloaded payload. Raw stream contents, referrer URLs, and browsing history were not exported.

### Validated metadata intake (2026-09-08)

All seven originals subsequently passed `application inspect`, explicit `application import --archive-download-metadata`, and independent `application verify-import`. The [download metadata policy](DOWNLOAD-METADATA-INTAKE.md) archives exact supported stream bytes as protected sidecars, binds them in the receipt, and creates a normalized unnamed-stream payload for later approved Sandbox execution. The six affected files produced v0alpha3 receipts; the streamless VS bootstrapper retained v0alpha2.

Before/after inspection confirmed unchanged source file identities, payload hashes, metadata names, lengths, and hashes for every original. Raw metadata bytes are retained only in local protected sidecars; reports contain hashes, not origin URLs. This establishes intake, not installer execution or application compatibility. Unknown streams remain rejected, and default import still requires unnamed-stream-only sources.

The local proof is `aiw-download-intake-20260907-235847` under the testing user's temporary directory: `summary.json`, per-file external receipts and inspections, and protected `intakes/fixture-00` through `fixture-06`. No installers were downloaded for this validation.

## Profile sequence

1. Establish the standard-user MSI baseline now that source metadata intake is implemented. Add the Notepad++ EXE path to isolate installer-profile changes while reusing the document workflow.
2. Add DriveManager install/UI/close as an elevation/device-dependency case; add Bambu's bounded local-file workflow as the richer positive candidate. Neither is assumed compatible with AppContainer.
3. Acquire and pin a direct Signal desktop payload for install/first-run coverage. Treat authenticated messaging as a separately declared scenario requiring dedicated test identities.
4. Add Store-wrapper and Visual Studio acquisition profiles after the offline worker path. Acquisition and application execution are separate stages with separate network policies and payload identities. A downloader blocked offline is not evidence that the application is incompatible.

## Observed payload fingerprints

Rehash and perform authoritative intake verification before any future approved execution. Filenames and passive version resources are descriptive only.

| File | SHA-256 of unnamed data stream |
|---|---|
| `Bambu_Studio_win-v02.08.02.60.exe` | `cd2f8f2c789a22efee1300e993827cfdb047f27cfb0b8f5dd7395fbafadef4c7` |
| `ChatGPT Installer.exe` | `7ff5d38df475749e8b311d8e465b8777638ecd9fc53686385a68d89a10a58a58` |
| `DriveManager-C3.2.0-windows-installer-x64.exe` | `c5f5c82e52612562ba5d06dff7b8d4cb7939ae5fcddcfdbd06432225ae45fb41` |
| `npp.8.9.8.Installer.x64.exe` | `7b2a949bf460fb37a3888c9048698f43222a185a48323023df1c51e78a3ca1c2` |
| `npp.8.9.8.Installer.x64.msi` | `c29cbe1a9aaef322cc3f316ceeabe8a8071b18441a5e3c3ec348069739e59e80` |
| `Signal Private Messenger Installer.exe` | `d27d55012c906a2b9c684b25e991c421e4505486defdcefc0d5e8cb184aab988` |
| `vs_BuildTools.exe` | `ce7bb977accae1748191233d05ee6832a4b61a319419627bfcdbd818de5bfd68` |
