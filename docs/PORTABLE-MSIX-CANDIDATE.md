# Assemble a portable app as a pre-sign MSIX candidate

Use this when you already have a verified **portable assessment replay package or x86 packaging-only source** and want a first Windows delivery candidate. It does not run the application, install anything, or prove the app works in MSIX. It does not convert an MSI or package test inputs. If you only need to repeat an isolated assessment, keep using the replay package.

From a settled portable operator result (including a standalone EXE), **Package this assessed application** prepares that same verified retained source and no-argument entry and opens package review. It copies the reviewed application inventory only, without adding separately staged test input/output. x64 uses the existing replay format; a measured x86 source is packaging-only and cannot prepare executable replay. The requested assessment mode is the initial package selection, not a measured package runtime. See [portable operator results](APPLICATION-ASSESSMENT.md#use-a-portable-application-yourself).

**From Workbench:** choose **Review a replay or packaging source → Portable assessment → Verify and review**. Compare its manifest hash with your trusted export record. For a replay with a suitable no-argument executable, expand **Build an unsigned MSIX**. Choose the executable, execution mode, intended identity and a new output in a local folder where only trusted operators can write. Select **Review package plan**, inspect the file map, package identity and requested execution mode, then select **Approve and build unsigned package**. Cancel leaves no package. Changing any selection invalidates the review. Workbench verifies the replay again and requires the exact reviewed plan before building. It uses the same assembler as the CLI, compiled into the desktop binary with its helpers and logo; no source checkout, CLI, downloaded script or app-specific code is run. Missing or mismatched pinned SDK fails package review only. The runtime still requires supported machine PowerShell and MakeAppx, and the development PowerShell handoff remains available in an inner details section.

**Direct PowerShell:** on Windows, open x64 PowerShell 7.6 or newer. Supply your trusted AIW CLI and the package manifest SHA-256 you recorded when you reviewed or exported the package. Choose a local output file that doesn't exist. Use a folder where only trusted operators can write. The first invocation is read-only:

```powershell
$candidate = @{
    Aiw = 'C:\Tools\AIW\aiw.exe'
    Package = 'C:\Assessments\editor-replay'
    PackageSha256 = '<64 lowercase hexadecimal characters from your review>'
    Executable = 'bin/editor.exe'
    Name = 'Example.Editor'
    Publisher = 'CN=Example Organization, O=Example Organization, C=US'
    Version = '1.0.0.0'
    Output = 'C:\Packages\editor-1.0.0.0.msix'
}
$review = .\scripts\New-AiwPortableMsix.ps1 @candidate
$review.plan | ConvertTo-Json -Depth 8
```

Check the selected executable, incoming file list, destination paths, publisher, version, execution mode and output. If they match your intent, **separately** approve the displayed hash:

```powershell
.\scripts\New-AiwPortableMsix.ps1 @candidate -ApprovePlanSha256 $review.planSha256
```

A changed plan requires another review. A changed source, wrong SDK or existing output is refused. Choose an existing folder on a local fixed drive rather than a mapped or substituted drive or redirected directory. Workbench holds the validated output ancestry during the build; both paths check existing directories from the drive root and resolve existing short aliases before applying the replay-folder exclusion. Only verified replay payload files are included under `App/`; replay inputs are not application files. The selected PE must be x64 or x86 and match a reviewed no-argument launch. The package plan records the held measured architecture; x86 requires the packaging-only source rather than an executable replay. Subdirectories with no files have no MSIX representation. The initial file-name subset is ASCII letters, digits, spaces and `_+().-`. Existing protected intake also refuses ambiguous names and NTFS short-name aliases. An accepted character is not a promise that every NTFS volume admits that source.

**Execution mode:** Keep **Full trust** (the default) for an ordinary desktop process. Choose **Restricted AppContainer** (PowerShell: add `PackageMode = 'AppContainer'` to `$candidate` before review) to request a [Windows desktop AppContainer](https://learn.microsoft.com/windows/msix/msix-container) with no declared capabilities. Changing the mode requires a new approval. The verifier checks the actual archived entry point and capabilities; it never switches a failed restricted build to full trust. The full-trust lifecycle check cannot test this restricted mode. A restricted candidate is not evidence that the app can launch, run correctly, or was observed inside AppContainer.

Both modes use one desktop entry point, neutral AIW placeholder artwork, no custom protocol/file associations, and no application-specific changes. Simple common publisher DNs are supported, not arbitrary certificate name encodings. The publisher is kept as entered; there is no special unsigned-install identity. Install the [Windows SDK 10.0.28000.3231](https://learn.microsoft.com/windows/apps/windows-sdk/downloads) packaging tools before MSIX review. In the installer select **Windows SDK for UWP Managed Apps** and **Windows SDK Signing Tools for Desktop Apps** (the former includes the Store Apps Tools containing MakeAppx). You do not need the full C++ SDK. Both Workbench and PowerShell resolve MakeAppx from the machine's registered Windows Kits root (standard Program Files location when unregistered). They prefer 10.0.28000.3231 (bin\10.0.28000.0\x64, SHA-256 82ab8af0d40180615ec443ad7fa0b04845135e1cf326b26441803bc60686db37). Only when that executable is absent may the already qualified 10.0.26100.7705 (bin\10.0.26100.0\x64, SHA-256 00fff202b71c1266b8c3899701e42b5468ea153b2b33a0a47215fe27695f16d0) be used during the transition. A present but wrong or redirected preferred tool is refused. Review displays the selected version, and its existing V1 plan binds the exact tool digest, so changing the selected tool requires another review. In PowerShell the version is returned as review metadata ($review.makeAppxVersion). Keep the SDK's accompanying DLLs and manifests installed together. Unverified versions, including a tool from the replay or PATH, are not used. A missing or mismatched tool only blocks candidate creation, not assessment or replay.

The result includes the SHA-256 of the exact output **and** a content SHA-256 over logical paths and reviewed bytes. Independent checks reopen the archive, normalize OPC entry names, reject missing/unexpected/duplicate entries, and verify the archived manifest against your identity, executable and capability selections. MakeAppx may produce different ZIP bytes for two equivalent candidate builds. Keep the exact output hash for any later signing handoff. Installation, signing, updating, activation, uninstallation, and effective isolation are untested by this action.

**Native developer smoke test (manual):** this requires an installed, exact-hash Windows SDK executable; ordinary hosted CI does not guarantee that SDK revision. `.\scripts\test-portable-msix-candidate.ps1 -Aiw <trusted-aiw.exe> -ControlExe <project-owned-x64-exe>` uses scratch files only and never invokes the control. It assembles two default candidates and a restricted AppContainer candidate through the administrator entry point. Optional `-WorkbenchNativeControl <compiled portable-msix-native-control.exe>` runs the native Workbench backend against the same independently verified logical package content and checks cancelled review, wrong digest, changed version and changed source. A separate real MakeAppx control checks a literal plus filename, normalized duplicates, missing payload and wrong manifest intent, independently of the volume's short-name policy.

If your organization signs a copy, [verify the signed MSIX against the original receipts](VERIFY-SIGNED-PORTABLE-MSIX.md). Verification supports both x64 and x86; x86 packaged runtime testing remains unavailable.
