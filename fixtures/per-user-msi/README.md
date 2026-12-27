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
