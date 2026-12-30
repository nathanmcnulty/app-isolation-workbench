# EXE installer capture qualification control (test-only)

This is a harmless, first-party, offline synthetic installer for a disposable
Windows Sandbox guest. It is not an app recipe, part of Workbench, a public
release, or a general installer. Do not run it on the engineering host.

Build with stable x64 MSVC Rust tooling in a fresh local scratch directory;
the executable uses only Windows' built-in kernel32/user32 imports. From
this fixture directory, in PowerShell:

```powershell
$scratch = Join-Path $env:TEMP ('AIW-ExeInstallerFixture-' + [guid]::NewGuid())
New-Item -ItemType Directory $scratch | Out-Null
$flags = @('+stable','--edition','2024','--target','x86_64-pc-windows-msvc',
  '-C','panic=abort','-C','opt-level=z','-C','lto=fat','-C','codegen-units=1',
  '-C','debuginfo=0','-C','strip=symbols','-C','link-arg=/NODEFAULTLIB',
  '-C','link-arg=/ENTRY:fixture_entry','-C','link-arg=/SUBSYSTEM:WINDOWS',
  '-C','link-arg=/Brepro','-C','link-arg=/DEBUG:NONE')
rustc @flags -o (Join-Path $scratch 'control.exe') .\control.rs
if ($LASTEXITCODE) { throw 'Control build failed' }
$env:AIW_FIXTURE_PAYLOAD = Join-Path $scratch 'control.exe'
try {
  rustc @flags -o (Join-Path $scratch 'installer.exe') .\installer.rs
  if ($LASTEXITCODE) { throw 'Installer build failed' }
} finally { Remove-Item Env:\AIW_FIXTURE_PAYLOAD }
Get-FileHash (Join-Path $scratch 'control.exe'), (Join-Path $scratch 'installer.exe')
```

Review the exact built installer bytes in the generic EXE install-capture
workflow: x64, no arguments, explicit new Program Files child
`AIW-ExeInstallerControl`. AIW stages its reviewed copy to
`C:\AIW\ExeInstallCapture\installer.exe`. Only that staged pathname passes
the fixture's sanity check; this is **not** a test for actual guest identity.
Select the visible **Install** button inside the fresh guest. It creates
a new `C:\Program Files\AIW-ExeInstallerControl` directory, writes
`control.exe` (the exact embedded build) and `companion.txt` (37 ASCII bytes,
`AIW EXE installer capture companion` plus CRLF), then exits zero. Cancel or
window close exits nonzero without installing. Existing directory/file
names are refused, never overwritten. An incomplete write can leave only
a non-successful prefix in the disposable guest, which the provider tears
down; it must not be accepted as an exported captured payload.

The captured control executable opens a harmless ordinary GUI message box
and exits when dismissed. The installer never launches it. Verify the
captured executable and companion SHA-256/size against the original build
and companion bytes independently of the visible click. No signing,
registry, service, network, or installation outside the disposable guest
is needed.
