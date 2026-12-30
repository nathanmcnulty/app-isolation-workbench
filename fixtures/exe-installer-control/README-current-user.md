# Current-user EXE installer qualification control (test-only)

This is the ordinary-account companion to the machine [fixture](README.md).
Do not run the test-only installer on the host. Build using the same README
flags and exact control.rs payload; for the final command use
current-user-installer.rs rather than installer.rs. No signing or guest
agent build is needed to create the fixture.

In a fresh offline Windows Sandbox use **Current user (LocalAppData Programs)**,
no installer arguments, reviewed relative root AIW-ExeInstallerUserControl.
The installer uses the actual ordinary account's FOLDERID_LocalAppData;
it creates only Programs if missing, and one fresh child
AIW-ExeInstallerUserControl directory. No machine Program Files write,
registry, services, network, privileges, or automatic application launch.

The visible **AIW current-user EXE installer fixture** window requires the
actual operator to click **Install**; Cancel or X exits nonzero without
installation. It writes exact control.exe (embedded same build) and
companion.txt (37 ASCII bytes: AIW EXE installer capture companion plus
CRLF), then naturally exits zero. Existing child directory or file is refused,
not overwritten. The ordinary installer root/token, job, captured bytes and
account/profile/environment cleanup are measured by AIW separately. Browsing
the fixture source or this README is not runtime evidence.
