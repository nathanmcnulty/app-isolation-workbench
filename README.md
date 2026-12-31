# App Isolation Workbench

App Isolation Workbench (AIW) is a free, open-source testing workbench for Windows applications. Its goal is to help administrators evaluate an application they supply, compare ordinary and isolated behavior, and understand what would be needed to adapt, package, and validate it.

The workbench is intended to be application-agnostic. It is not an application store or a collection of repackaged third-party applications.

## Goals

- Observe installation and real application use, including requirements and failures.
- Compare the same workflow with and without selected isolation restrictions.
- Keep results understandable, backed by inspectable evidence, and explicit about what was not tested.
- Provide useful assessment before optional adaptation, launch profiles, or packaging.

Users obtain applications from their publishers and keep installers, application files, and generated packages outside this repository. AIW does not grant redistribution rights for those applications.

## Current state

AIW is experimental alpha software with a Windows desktop app and CLI.

- **Assess a Windows installer.** [Start with an MSI in Workbench](docs/APPLICATION-ASSESSMENT.md#start-with-an-msi-in-workbench), choose a known x64 MSI and its intended install scope, then review and approve the plan. A separate **Start** runs the installation. **View install results** reopens verified evidence without rerunning the installer. Registration-only is the default for current-user assessment; choose **Capture installed files** to capture a reviewed subtree. For an x86 machine MSI, [capture one new Program Files (x86) subtree](docs/APPLICATION-ASSESSMENT.md#capture-a-machine-x86-msi) and choose a measured executable from the verified result.
- **Export a reviewed replay.** A verified machine install with an eligible executable can [export a replay bundle](docs/APPLICATION-ASSESSMENT.md#package-and-replay-a-reviewed-msi) using the original MSI. Choose the built-in open-and-close check or supply your own project. Export does not run the check, and the bundle is not an installable MSIX.
- **Use a portable application yourself.** [Assess a measured x86 or x64 portable executable](docs/APPLICATION-ASSESSMENT.md#use-a-portable-application-yourself) on a disposable x64 Windows test PC in ordinary or Classic AppContainer mode. Review the exact task, then use and close the application; compare the retained observations.
- **Compare a portable app.** The [application-neutral CLI](docs/APPLICATION-ASSESSMENT.md) takes an administrator-supplied x64 portable application, offline workflow and test inputs. It records bounded process and output evidence, reopens retained reports, and can create data-only replay packages.

- **Capture a current-user MSI.** Choose an x64 per-user MSI and a known new directory under LocalAppData\Programs for the fresh ordinary user. For an Intel x86 per-user MSI, [use the explicit mixed-PE capture scope](docs/APPLICATION-ASSESSMENT.md#capture-a-current-user-x86-msi). After verified registration, capture and cleanup, select a measured executable and export the files into the existing portable assessment and packaging workflow.

- **Package first.** Choose **Build an MSIX without running** for a portable source (including an exported installer capture), select a measured x86 or x64 executable, and [prepare a data-only MSIX packaging source](docs/APPLICATION-ASSESSMENT.md#prepare-a-package-source-without-running-the-app) without running the app. Package Review and Build, signing and Test Package are separate.
- **Assess an offline EXE installer.** Choose an installer, its explicit argument vector and one expected fresh application directory, or explicitly discover new machine installation locations first when the directory is unknown. Use x64 installers for Program Files or current-user LocalAppData\Programs; [separate Program Files (x86) machine and LocalAppData\Programs mixed-PE user capture scopes](docs/APPLICATION-ASSESSMENT.md#capture-files-from-an-offline-exe-installer) measure x86 or x64 installer architecture and candidate executables. Review before Start in a disposable offline Windows Sandbox. After the installer completes, verified captured files can be exported into a protected portable candidate for separate ordinary/restricted assessment and optional packaging. A verified machine capture (including Program Files (x86)) or legacy x64 current-user capture can instead [test the selected executable in its installed context](docs/APPLICATION-ASSESSMENT.md#test-an-application-in-its-installed-context) in a fresh reviewed Sandbox.

Broader installer mechanisms and GUI automation remain in development. The EXE installer workflow does not convert an installer or infer registry, services, drivers, or dependencies outside its captured directory. The current desktop no longer offers named fixed-application bundles or new legacy trials. The CLI has retired named Notepad++/Bambu authoring and the old named preview builder; shared MSI flows and paired/7-Zip developer controls remain. Historical report readers, verified document export and exact recorded-worker recovery retain their original scope; some require the matching historical package. The [roadmap](docs/ROADMAP.md) tracks remaining fixed runtime and CLI migration code; no automated Bambu or Notepad++ workflow parity is claimed. Application names do not select behavior in the generic paths, and approvals bind exact inputs. [Repository scope](docs/REPOSITORY-SCOPE.md) records what AIW distributes.

Testing has included Notepad++, Bambu Studio, and 7-Zip. These are historical test subjects, not products distributed or endorsed by this project and not a supported-application catalog. Previous results apply only to their recorded versions, inputs, and workflows.

Testing targets Windows 11 24H2 or later on x64. Execution requires explicit approval and disposable Windows workers. There is no automatic telemetry. A passing workflow is not proof that an application is safe or that every isolation boundary is effective.

Repository scripts and the PowerShell module require stable x64 PowerShell Core 7.6 or later. See the [development guide](docs/DEVELOPMENT-WORKFLOW.md) for runtime selection and validation.

## Learn more

- [Roadmap](docs/ROADMAP.md): intended administrator journey, staged recovery, and acceptance criteria.
- [Documentation guide](docs/README.md): current plans and historical evidence.
- [Architecture](docs/ARCHITECTURE.md) and [threat model](docs/THREAT-MODEL.md): design and security boundaries.
- [Development guide](docs/DEVELOPMENT-WORKFLOW.md) and [contributing](CONTRIBUTING.md): working on the project.
- [Security policy](SECURITY.md): reporting vulnerabilities privately.

## License

Project-owned code and assets are released under the [Unlicense](LICENSE). Third-party dependencies retain their own licenses. This does not relicense external applications, their content, or earlier releases; see the [license scope](docs/REPOSITORY-SCOPE.md#license-scope).
