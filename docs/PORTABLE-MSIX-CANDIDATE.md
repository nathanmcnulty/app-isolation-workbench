# Assemble a portable app as a pre-sign MSIX candidate

Use this when you already have a verified **portable assessment replay package** and want a first Windows delivery candidate. It does not run the application, install anything, or prove the app works in MSIX. It does not convert an MSI or package test inputs. If you only need to repeat an isolated assessment, keep using the replay package.

**From Workbench (development handoff):** choose **Review a replay package → Portable assessment → Verify and review**. Compare its manifest hash with your trusted export record. For a replay with a suitable no-argument executable, expand **Build an unsigned MSIX**. Choose the executable, intended identity, a trusted AIW source checkout and CLI, and a new output file. Generate the command and paste it into your trusted machine x64 PowerShell 7.6+ session. Review the full file map, publisher and output; pressing Enter cancels without creating a package. Only typing BUILD approves the displayed plan. This is a development bridge, not an in-app build. The packaged desktop does not yet distribute the assembler. Native integration should ship this same assembler and its helpers/artwork in the verified desktop distribution, resolve the trusted sibling CLI and pinned SDK, and offer narrowly typed review/build operations for the same plan, rather than accepting arbitrary scripts.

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

Check the selected executable, incoming file list, destination paths, publisher, version, full-trust declaration and output. If they match your intent, **separately** approve the displayed hash:

```powershell
.\scripts\New-AiwPortableMsix.ps1 @candidate -ApprovePlanSha256 $review.planSha256
```

A changed plan requires another review. A changed source, wrong SDK or existing output is refused. Only verified replay payload files are included under `App/`; replay inputs are not application files. The selected PE must be x64 and match a reviewed no-argument launch. Subdirectories with no files have no MSIX representation. The initial file-name subset is ASCII letters, digits, spaces and `_+().-`. Existing protected intake also refuses ambiguous names and NTFS short-name aliases. An accepted character is not a promise that every NTFS volume admits that source.

The package declares one full-trust desktop entry point, neutral AIW placeholder artwork, no custom protocol/file associations, and no application-specific changes. Simple common publisher DNs are supported, not arbitrary certificate name encodings. The publisher is kept as entered; there is no special unsigned-install identity. MakeAppx is the pinned x64 Windows SDK tool used in [the earlier native assembly](NOTEPAD-MSIX-LIFECYCLE.md), not a tool supplied by the source package.

The result includes the SHA-256 of the exact output **and** a content SHA-256 over logical paths and reviewed bytes. Independent checks reopen the archive, normalize OPC entry names, reject missing/unexpected/duplicate entries, and verify the archived manifest against your identity, executable and capability selections. MakeAppx may produce different ZIP bytes for two equivalent candidate builds. Keep the exact output hash for any later signing handoff. Installation, signing, updating, activation, uninstallation, and effective isolation are untested by this action.

**Native developer smoke test (manual):** this requires an installed, exact-hash Windows SDK executable; ordinary hosted CI does not guarantee that SDK revision. `.\scripts\test-portable-msix-candidate.ps1 -Aiw <trusted-aiw.exe> -ControlExe <project-owned-x64-exe>` uses scratch files only and never invokes the control. It assembles two candidates through the administrator entry point. A separate real MakeAppx control checks a literal plus filename, normalized duplicates, missing payload and wrong manifest intent, independently of the volume's short-name policy.
