# Per-user Windows Installer control

This test fixture installs a caller-supplied first-party AIW control executable
as a file under the installing account's LocalAppData. The registry value in
HKCU is the component key path, as Windows Installer ICE38 requires for
components installed into the user's profile. It is deliberately not an
executable file key path. The installer does not launch the payload, request
administrator privileges, or contain custom actions.

Build on Windows with WiX v4 or later and an existing x64
`aiw-control-fixture.exe`. Keep outputs outside the checkout and do not publish
the generated MSI as an AIW product artifact.

```powershell
wix build -arch x64 -d "ControlExecutable=$controlExe" -o $outputMsi fixtures/per-user-msi/PerUserMsi.wxs
```

Use one disposable test session. As the intended ordinary user, install the
control quietly with `msiexec /i <fixture.msi> /qn /norestart` and record its
natural exit status. Independently verify that the product is installed in the
same user's unmanaged MSI context, the HKCU marker exists, and
`AiwPerUserMsiControl\aiw-control-fixture.exe` under that user's LocalAppData
matches the input SHA-256. Verify the same ProductCode is absent in the
machine context and in a different clean user's unmanaged context. An existing
Program Files file-key-path machine MSI is the positive control for the current
AIW discovery path. Remove the fixture as the installing user or discard the
disposable session.

AIW's existing machine-scoped request is **not** the ordinary-user install
control. An HKCU key path provides no executable path; the fixture must not be
used to treat an unverified filesystem hit as a reviewed launch candidate.

## Direct capture control (separate fixture)

`PerUserMsiCapture.wxs` has its own UpgradeCode and installs the first-party
`control.exe` plus `companion.txt` under the fresh user's
`LocalAppData\Programs\AIW-PerUserMsiCapture`. Its component key path is still
HKCU; it has no custom actions, machine scope, elevation, or executable launch.
Build separately with WiX and the first-party x64 control executable:

```powershell
$companion = (Resolve-Path fixtures/per-user-msi/capture-companion.txt).Path
wix build -arch x64 -d "ControlExecutable=$controlExe" -d "CompanionFile=$companion" -o $outputMsi fixtures/per-user-msi/PerUserMsiCapture.wxs
Get-FileHash $outputMsi, $controlExe, $companion -Algorithm SHA256
```

Only run the MSI in an approved disposable Windows Sandbox. Choose current-user
MSI capture with the relative directory `AIW-PerUserMsiCapture`, approve the exact
review and Start. After successful same-user registration, capture and teardown,
choose the independently measured `control.exe` from the capture roster, not
from a Windows Installer executable component key path. Retain and independently
verify the exact archive/file hashes. Do not run this MSI or publish the fixture
from the host. The existing `PerUserMsi.wxs` remains unchanged for registration-only
controls.
