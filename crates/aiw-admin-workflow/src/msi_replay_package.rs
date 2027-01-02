//! Exact data-only packages for the generic MSI workflow. No authority is exported.
use super::*;
use aiw_probe::PortableContentEntryKind;
use aiw_provider_wsb::{
    MsiReviewedEntryPoint, compile_generic_msi_install, compile_reviewed_msi_capture,
    compile_reviewed_msi_launch,
};
use aiw_windows_platform::{
    CreatedWorkspaceDirectory, HeldApplicationFile, HeldPortableDirectory, WorkspaceError,
};

const SCHEMA: &str = "aiw.dev/msi-replay-package/v0alpha1";
// Fixed 8.3 names survive ordinary Windows copies without NTFS short-name aliases.
const INSTALLER: &str = "app.msi";
const INSTALL_PROJECT: &str = "install.jsn";
const LAUNCH_PROJECT: &str = "launch.jsn";
const MANIFEST: &str = "package.jsn";
const INTAKE: &str = "installer";
const MAX_JSON: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsiReplayManifest {
    schema_version: String,
    installer_size_bytes: u64,
    install_project_sha256: String,
    launch_project_sha256: String,
    install_scenario: String,
    launch_scenario: String,
    original_selection: MsiReviewedEntryPoint,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MsiReplayReview {
    pub package: PathBuf,
    pub manifest_sha256: String,
    pub manifest: MsiReplayManifest,
    pub approval_included: bool,
    pub application_executions: u32,
}

pub struct VerifiedMsiReplay {
    review: MsiReplayReview,
    install_project: Project,
    launch_project: Project,
    held: HeldPortableDirectory,
}

/// Shared retained installer inputs; this path binds a current-user MSI capture.
pub type InstalledCurrentUserMsiOperatorPrepareInput<'a> =
    crate::exe_install_capture::InstalledExeOperatorPrepareInput<'a>;

pub struct PreparedCurrentUserMsiInstalledOperator {
    pub review: ApprovalReview,
    pub project: PathBuf,
}

pub fn prepare_installed_current_user_msi_operator(
    input: InstalledCurrentUserMsiOperatorPrepareInput<'_>,
) -> Result<PreparedCurrentUserMsiInstalledOperator> {
    if input.operator.trim().is_empty() || !valid_sha256(input.guest_agent_sha256) {
        bail!("Enter the operator identity and independently enrolled guest-agent SHA-256.");
    }
    let current_agent = match (input.current_guest_agent, input.current_guest_agent_sha256) {
        (None, None) => None,
        (Some(path), Some(pin)) if valid_sha256(pin) => Some((path, pin)),
        _ => bail!(
            "Choose a current guest-agent file and its independently enrolled SHA-256 together."
        ),
    };
    let fresh_pin = current_agent.map_or(input.guest_agent_sha256, |(_, pin)| pin);
    let prior = aiw_runner::report_windows_sandbox_msi_capture(
        input.workspace,
        input.run_id,
        input.project,
        input.guest_agent_sha256,
    )?;
    let verified = match &prior {
        aiw_runner::WsbMsiCaptureRunReport::CompletedCurrentUserCapture(prior) => {
            prior.recorded_cleanup_verified
                && prior.receipt_sha256 == input.receipt_sha256
                && prior.evidence_root_hash == input.evidence_root_hash
                && prior
                    .current_user_capture
                    .candidates
                    .iter()
                    .any(|candidate| candidate.relative_path == input.selected_entrypoint)
        }
        aiw_runner::WsbMsiCaptureRunReport::CompletedCurrentUserX86Capture(prior) => {
            prior.recorded_cleanup_verified
                && prior.receipt_sha256 == input.receipt_sha256
                && prior.evidence_root_hash == input.evidence_root_hash
                && prior
                    .current_user_x86_capture
                    .capture
                    .candidates
                    .iter()
                    .any(|candidate| candidate.relative_path == input.selected_entrypoint)
        }
        _ => bail!("Choose a verified completed current-user MSI capture."),
    };
    if !verified {
        bail!("Reopen the verified MSI capture and select its measured executable again.");
    }
    let task = input.task.trim();
    let project = aiw_runner::installed_current_user_msi_operator_project(input.project, task)?;
    let run_id = format!("msi-installed-operator-{}", nonce());
    let root = CreatedWorkspaceDirectory::create_protected(input.evidence_parent, &run_id)?;
    let evidence_root = root.final_path().to_path_buf();
    let project_path = evidence_root.join("project.json");
    {
        let mut file = root.create_file_new("project.json")?;
        serde_json::to_writer_pretty(file.as_file_mut(), &project)?;
        file.as_file_mut().sync_all()?;
    }
    root.revalidate()?;
    drop(root);
    let prepared = aiw_runner::prepare_verified_current_user_msi_installed_operator(
        aiw_runner::WsbCurrentUserMsiInstalledOperatorPrepareInput {
            workspace: input.workspace,
            run_id: input.run_id,
            project: input.project,
            expected_agent: input.guest_agent_sha256,
            current_agent,
            receipt_sha256: input.receipt_sha256,
            evidence_root_hash: input.evidence_root_hash,
            selected_entrypoint: input.selected_entrypoint,
            task,
            arguments: input.arguments,
            window_wait_seconds: input.window_wait_seconds,
            operator_session_seconds: input.operator_session_seconds,
            workspace_parent: &evidence_root,
            new_run_id: &run_id,
            new_project: &project,
            created_at: &now_rfc3339(),
        },
    )?;
    let workspace = PathBuf::from(&prepared.receipt.workspace.root.final_path);
    aiw_runner::import_windows_sandbox_preparation(
        &workspace,
        &project,
        fresh_pin,
        &now_rfc3339(),
    )?;
    let scenario = &prepared
        .receipt
        .msi
        .as_ref()
        .ok_or_else(|| anyhow!("Prepared MSI workflow is missing."))?
        .scenario;
    let contract = scenario
        .current_user_installed_operator
        .as_ref()
        .ok_or_else(|| anyhow!("Fresh review is not a current-user installed-app test."))?;
    let recipe = serde_json::json!({
        "schemaVersion":"aiw.dev/msi-current-user-installed-operator-review/v0alpha1",
        "contract":contract,
        "guestAgentSha256":fresh_pin,
        "installTimeoutSeconds":scenario.install_timeout_seconds,
        "mappings":prepared.wsb_plan.mappings,
    });
    let review = ApprovalReview {
        run_id,
        workspace,
        evidence_root,
        recipe,
        proposed_approval: ApprovalRecord::for_plan(
            &prepared.run_plan,
            input.operator.trim(),
            prepared.receipt.created_at,
        )?,
        plan: prepared.run_plan,
    };
    Ok(PreparedCurrentUserMsiInstalledOperator {
        review,
        project: project_path,
    })
}
fn exact_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Clone, Copy)]
enum MsiPreparationKind {
    NewInstall,
    Replay,
    GuidedLaunch,
    Capture,
    CurrentUserCapture,
    MachineX86Capture,
    CurrentUserX86Capture,
}

impl MsiPreparationKind {
    fn project_leaf(self) -> Option<&'static str> {
        match self {
            Self::NewInstall
            | Self::CurrentUserCapture
            | Self::MachineX86Capture
            | Self::CurrentUserX86Capture => Some(INSTALL_PROJECT),
            Self::Replay => None,
            Self::GuidedLaunch | Self::Capture => Some(LAUNCH_PROJECT),
        }
    }
}

/// Resolve the deterministic generated desktop MSI project location from the
/// typed retained preparation profile. This is a locator only: the caller must
/// hold the exact file and independently verify the report/project/agent.
pub fn retained_desktop_msi_project_path(
    workspace: &Path,
    run_id: &str,
    scenario: &aiw_provider_wsb::CompiledMsiScenario,
) -> Result<PathBuf> {
    // Reuse the existing run-ID validator before constructing a path component.
    let _layout = aiw_orchestrator::RunLayout::new(workspace, run_id)?;
    let parent = workspace
        .parent()
        .ok_or_else(|| anyhow!("Retained MSI workspace parent missing."))?;
    if scenario.is_current_user_installed_operator() {
        return Ok(parent.join("project.json"));
    }
    let kind = if scenario.is_generic_install_only() {
        MsiPreparationKind::NewInstall
    } else if scenario.is_reviewed_launch() {
        MsiPreparationKind::GuidedLaunch
    } else if scenario.is_reviewed_capture() {
        MsiPreparationKind::Capture
    } else if scenario.is_current_user_capture() {
        MsiPreparationKind::CurrentUserCapture
    } else if scenario.is_machine_x86_capture() {
        MsiPreparationKind::MachineX86Capture
    } else if scenario.is_current_user_x86_capture() {
        MsiPreparationKind::CurrentUserX86Capture
    } else {
        bail!("This retained MSI profile has no generated desktop project locator.");
    };
    let leaf = kind
        .project_leaf()
        .ok_or_else(|| anyhow!("Missing generated MSI project leaf."))?;
    Ok(parent.join(format!("{run_id}-inputs")).join(leaf))
}

fn incomplete_preparation(
    kind: MsiPreparationKind,
    run_id: &str,
    inputs: &Path,
    state: &str,
    cause: &str,
) -> AiwError {
    let intake = inputs.join(INTAKE);
    let detail = format!(
        "Protected inputs location: {}. Installer intake location: {}. {state} {cause}",
        inputs.display(),
        intake.display(),
    );
    let (code, summary, stage) = match kind {
        MsiPreparationKind::NewInstall => (
            "AIW_MSI_PREPARATION_INCOMPLETE",
            "MSI install preparation did not complete",
            "msiPreparation",
        ),
        MsiPreparationKind::Replay => (
            "AIW_MSI_REPLAY_PREPARATION_INCOMPLETE",
            "MSI replay preparation did not complete",
            "msiReplayPreparation",
        ),
        MsiPreparationKind::Capture
        | MsiPreparationKind::CurrentUserCapture
        | MsiPreparationKind::MachineX86Capture
        | MsiPreparationKind::CurrentUserX86Capture => (
            "AIW_MSI_CAPTURE_PREPARATION_INCOMPLETE",
            "MSI capture preparation did not complete",
            "msiCapturePreparation",
        ),
        MsiPreparationKind::GuidedLaunch => (
            "AIW_MSI_LAUNCH_PREPARATION_INCOMPLETE",
            "MSI launch preparation did not complete",
            "msiLaunchPreparation",
        ),
    };
    AiwError {
        code: code.into(), summary: summary.into(), stage: stage.into(),
        run_id: Some(run_id.into()),
        retryable: false,
        remediation: "Preserve the reported paths and inspect their receipts before retrying. Do not approve or start an incomplete preparation.".into(),
        detail: detail.into(),
    }
}

fn validate_projects(
    manifest: &MsiReplayManifest,
    install: &Project,
    launch: &Project,
) -> Result<()> {
    if manifest.schema_version != SCHEMA
        || !exact_hex(&manifest.install_project_sha256)
        || !exact_hex(&manifest.launch_project_sha256)
    {
        bail!("MSI replay manifest is unsupported");
    }
    validate_installer_size(manifest.installer_size_bytes)?;
    let source = &manifest.original_selection;
    if aiw_orchestrator::project_revision_hash(install)? != source.source_project_revision_sha256 {
        bail!("MSI install project does not match the measured source revision");
    }
    let install = compile_generic_msi_install(install, &manifest.install_scenario, None, true)
        .map_err(|e| anyhow!("MSI replay install scenario is unsupported: {e}"))?;
    let check_id = if source.source_run_id == "msi-replay-shape" {
        "msi-replay-shape-check"
    } else {
        "msi-replay-shape"
    };
    compile_reviewed_msi_launch(launch, &manifest.launch_scenario, check_id, source)
        .map_err(|e| anyhow!("MSI replay launch scenario is unsupported: {e}"))?;
    if install.application_sha256 != source.installer_sha256 {
        bail!("MSI replay projects and source selection bind different installers");
    }
    Ok(())
}

fn validate_installer_size(size_bytes: u64) -> Result<()> {
    if !(1..=MAX_GENERIC_MSI_BYTES).contains(&size_bytes) {
        bail!(
            "MSI replay installer size is {size_bytes} bytes. The permitted range is 1 to {MAX_GENERIC_MSI_BYTES} bytes."
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum InstallScope {
    Machine,
    CurrentUser,
    MachineX86Capture,
    CurrentUserX86Capture,
}

/// The package declaration is not the executable or installer process architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MsiPackagePlatform {
    Intel,
    X64,
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsiIntakeInspection {
    pub sha256: String,
    pub package_template: String,
    pub platform: MsiPackagePlatform,
}

fn classify_msi_template(template: &str) -> MsiPackagePlatform {
    // Keep the existing exact Intel language/platform grammar authoritative.
    if aiw_provider_wsb::validate_machine_x86_msi_template(template).is_ok() {
        return MsiPackagePlatform::Intel;
    }
    if aiw_provider_wsb::validate_x64_msi_template(template).is_ok() {
        return MsiPackagePlatform::X64;
    }
    MsiPackagePlatform::Unsupported
}

fn hold_new_installer(source: &Path) -> Result<HeldApplicationFile> {
    if !source
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("msi"))
    {
        bail!("Choose an MSI file for the selected scope.");
    }
    let held =
        HeldApplicationFile::open_bounded_with_download_metadata(source, MAX_GENERIC_MSI_BYTES)?;
    validate_installer_size(held.observation().size_bytes)?;
    Ok(held)
}

fn inspect_held_msi(held: &HeldApplicationFile) -> Result<MsiIntakeInspection> {
    let package_template = aiw_windows_platform::read_msi_template(held)
        .map_err(|error| anyhow!("Could not read the MSI package declaration: {error}"))?;
    let platform = classify_msi_template(&package_template);
    Ok(MsiIntakeInspection {
        sha256: held.observation().sha256.clone(),
        package_template,
        platform,
    })
}

/// Read-only guided intake; no provider, workspace or install is opened.
pub fn inspect_msi_intake(source: &Path) -> Result<MsiIntakeInspection> {
    inspect_held_msi(&hold_new_installer(source)?)
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GuidedMsiScope {
    Machine,
    CurrentUser,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GuidedMsiPurpose {
    InstallOnly,
    Capture,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuidedMsiSelection {
    pub inspection: MsiIntakeInspection,
    pub scope: GuidedMsiScope,
    pub purpose: GuidedMsiPurpose,
    pub capture_root_relative_path: Option<String>,
}

impl GuidedMsiSelection {
    fn route(&self, measured: &MsiIntakeInspection) -> Result<InstallScope> {
        if &self.inspection != measured {
            bail!(
                "The selected MSI changed after inspection. Choose the MSI again to inspect its current bytes."
            );
        }
        use {GuidedMsiPurpose::*, GuidedMsiScope::*, MsiPackagePlatform::*};
        if matches!(self.purpose, Capture) != self.capture_root_relative_path.is_some() {
            bail!("Choose the capture purpose and one new relative folder together.");
        }
        match (measured.platform, self.scope, self.purpose) {
            (X64, Machine, InstallOnly) => Ok(InstallScope::Machine),
            (X64, CurrentUser, _) => Ok(InstallScope::CurrentUser),
            (Intel, Machine, Capture) => Ok(InstallScope::MachineX86Capture),
            (Intel, CurrentUser, Capture) => Ok(InstallScope::CurrentUserX86Capture),
            (Intel, _, InstallOnly) => bail!(
                "This Intel MSI currently supports installed-file capture only. Choose Capture installed files."
            ),
            (X64, Machine, Capture) => bail!(
                "Assess the machine MSI installation first, then select a measured installed executable in Results to capture its files."
            ),
            (Unsupported, _, _) => bail!(
                "This MSI's declared package platform is unsupported or unknown; no guided installation is available."
            ),
        }
    }
}

/// Measure the selected MSI again and use the same held file through staging.
/// Its exact inspection must agree before the provider or any output is opened.
pub fn prepare_guided_install(
    source: &Path,
    selection: &GuidedMsiSelection,
    agent: &Path,
    pin: &str,
    parent: &Path,
) -> Result<(
    aiw_runner::PreparedWsbArtifacts,
    PathBuf,
    String,
    InstallScope,
)> {
    let installer = hold_new_installer(source)?;
    let measured = inspect_held_msi(&installer)?;
    let scope = selection.route(&measured)?;
    let (prepared, path, hash) = prepare_held_install(
        &installer,
        scope,
        agent,
        pin,
        parent,
        selection.capture_root_relative_path.as_deref(),
        Some(measured.package_template),
    )?;
    Ok((prepared, path, hash, scope))
}

fn install_project(
    installer_sha256: &str,
    version: &str,
    provider_sha256: &str,
    scope: InstallScope,
) -> Result<Project> {
    let mut project: Project = serde_json::from_value(serde_json::json!({
        "schemaVersion":"aiw.dev/v0alpha2", "kind":"AppIsolationProject",
        "metadata":{"name":"msi-install","displayName":"MSI install-only assessment","owner":"workbench"},
        "application":{"type":"msi","path":"app.msi","sha256":installer_sha256,"architecture":"x64"},
        "isolationIntent":{"runtimeBoundary":"windowsSandbox","network":"blocked"},
        "executionProviders":[{"type":"windowsSandbox","id":"sandbox","version":version,"executableSha256":provider_sha256}],
        "candidates":[{"type":"isolationSession","id":"sandbox","config":{"type":"windowsSandbox","providerId":"sandbox","network":"blocked"}}],
        "scenarios":[{"id":"install","description":"Assess installation without launching an application.","required":true,"steps":[{"type":"install"}]}]
    }))?;
    if matches!(scope, InstallScope::MachineX86Capture) {
        let aiw_schema::ApplicationSource::Msi(application) = &mut project.application else {
            unreachable!("authored MSI source");
        };
        application.architecture = aiw_schema::ApplicationArchitecture::X86;
        project.scenarios[0].description="Capture one new Program Files (x86) directory after a reviewed machine MSI install without launching an installed app.".into();
        return Ok(project);
    }
    let standard = compile_generic_msi_install(&project, "install", None, true)?;
    if matches!(
        scope,
        InstallScope::CurrentUser | InstallScope::CurrentUserX86Capture
    ) {
        project.scenarios[0].steps = vec![aiw_schema::ScenarioStep::InstallMsiForCurrentUser {
            timeout_seconds: standard.install_timeout_seconds,
        }];
        if matches!(scope, InstallScope::CurrentUserX86Capture) {
            let aiw_schema::ApplicationSource::Msi(application) = &mut project.application else {
                unreachable!("authored MSI source");
            };
            application.architecture = aiw_schema::ApplicationArchitecture::X86;
            project.scenarios[0].description = "Capture one new LocalAppData Programs directory after a reviewed ordinary-user Intel MSI install without launching an installed app.".into();
        } else {
            aiw_provider_wsb::compile_current_user_msi_install(&project, "install")?;
        }
    }
    Ok(project)
}

/// Measure the selected file once, save its generated project, and enter the same
/// protected install preparation used by replay. No approval or Start is implied.
pub fn prepare_new_install(
    source: &Path,
    scope: InstallScope,
    agent: &Path,
    pin: &str,
    parent: &Path,
) -> Result<(aiw_runner::PreparedWsbArtifacts, PathBuf, String)> {
    prepare_new_install_inner(source, scope, agent, pin, parent, None)
}

/// Prepare one fresh ordinary-user MSI install and bounded installed-file capture.
pub fn prepare_new_current_user_capture(
    source: &Path,
    root_relative_path: &str,
    agent: &Path,
    pin: &str,
    parent: &Path,
) -> Result<(aiw_runner::PreparedWsbArtifacts, PathBuf, String)> {
    prepare_new_install_inner(
        source,
        InstallScope::CurrentUser,
        agent,
        pin,
        parent,
        Some(root_relative_path),
    )
}

/// Explicit machine x86 package capture; no guessed platform or prior discovery.
pub fn prepare_new_machine_x86_capture(
    source: &Path,
    root_relative_path: &str,
    agent: &Path,
    pin: &str,
    parent: &Path,
) -> Result<(aiw_runner::PreparedWsbArtifacts, PathBuf, String)> {
    prepare_new_install_inner(
        source,
        InstallScope::MachineX86Capture,
        agent,
        pin,
        parent,
        Some(root_relative_path),
    )
}
/// Explicit current-user Intel package capture, with no elevation fallback.
pub fn prepare_new_current_user_x86_capture(
    source: &Path,
    root_relative_path: &str,
    agent: &Path,
    pin: &str,
    parent: &Path,
) -> Result<(aiw_runner::PreparedWsbArtifacts, PathBuf, String)> {
    prepare_new_install_inner(
        source,
        InstallScope::CurrentUserX86Capture,
        agent,
        pin,
        parent,
        Some(root_relative_path),
    )
}
fn prepare_new_install_inner(
    source: &Path,
    scope: InstallScope,
    agent: &Path,
    pin: &str,
    parent: &Path,
    capture_root: Option<&str>,
) -> Result<(aiw_runner::PreparedWsbArtifacts, PathBuf, String)> {
    let installer = hold_new_installer(source)?;
    prepare_held_install(&installer, scope, agent, pin, parent, capture_root, None)
}

fn prepare_held_install(
    installer: &HeldApplicationFile,
    scope: InstallScope,
    agent: &Path,
    pin: &str,
    parent: &Path,
    capture_root: Option<&str>,
    measured_template: Option<String>,
) -> Result<(aiw_runner::PreparedWsbArtifacts, PathBuf, String)> {
    if !valid_sha256(pin) {
        bail!("An independently enrolled guest agent SHA-256 is required.");
    }
    let hash = installer.observation().sha256.clone();
    let package_template = if matches!(
        scope,
        InstallScope::MachineX86Capture | InstallScope::CurrentUserX86Capture
    ) {
        if capture_root.is_none() {
            bail!("Choose one new directory under the explicit reviewed capture scope.");
        }
        Some(match measured_template {
            Some(template) => template,
            None => {
                aiw_windows_platform::read_msi_template(installer).map_err(anyhow::Error::msg)?
            }
        })
    } else {
        None
    };
    // Building the project only needs the local provider identity, not another
    // live readiness/session probe. The shared runner still validates preparation.
    let identity =
        aiw_windows_platform::inspect_windows_sandbox_static().map_err(anyhow::Error::msg)?;
    let project = install_project(
        &hash,
        &identity.package.version,
        &identity.provider.sha256,
        scope,
    )?;
    let (id, kind) = if let Some(root) = capture_root {
        if matches!(
            scope,
            InstallScope::MachineX86Capture | InstallScope::CurrentUserX86Capture
        ) {
            let contract = aiw_provider_wsb::IntelMsiCaptureContract {
                root_relative_path: root.into(),
                installer_architecture: aiw_schema::ApplicationArchitecture::X86,
                package_template: package_template
                    .ok_or_else(|| anyhow!("MSI template was not measured."))?,
            };
            if matches!(scope, InstallScope::CurrentUserX86Capture) {
                aiw_provider_wsb::compile_current_user_x86_msi_capture(
                    &project, "install", &contract,
                )?;
                (
                    format!("msi-user-x86-capture-{}", nonce()),
                    MsiPreparationKind::CurrentUserX86Capture,
                )
            } else {
                aiw_provider_wsb::compile_machine_x86_msi_capture(&project, "install", &contract)?;
                (
                    format!("msi-machine-x86-capture-{}", nonce()),
                    MsiPreparationKind::MachineX86Capture,
                )
            }
        } else {
            aiw_provider_wsb::compile_current_user_msi_capture(&project, "install", root)?;
            (
                format!("msi-user-capture-{}", nonce()),
                MsiPreparationKind::CurrentUserCapture,
            )
        }
    } else {
        (
            format!("msi-install-{}", nonce()),
            MsiPreparationKind::NewInstall,
        )
    };
    let prepared = stage_install(
        &id,
        installer,
        &project,
        "install",
        None,
        agent,
        pin,
        parent,
        kind,
        None,
        capture_root,
    )?;
    Ok((
        prepared,
        parent.join(format!("{id}-inputs")).join(INSTALL_PROJECT),
        hash,
    ))
}

#[allow(clippy::too_many_arguments)]
fn stage_install(
    run_id: &str,
    installer: &HeldApplicationFile,
    project: &Project,
    scenario_id: &str,
    verified_entry_point: Option<&aiw_runner::VerifiedWsbMsiEntryPoint>,
    guest_agent: &Path,
    guest_agent_sha256: &str,
    evidence_parent: &Path,
    kind: MsiPreparationKind,
    auxiliary_input: Option<&Path>,
    capture_root: Option<&str>,
) -> Result<aiw_runner::PreparedWsbArtifacts> {
    aiw_runner::preflight_windows_sandbox_guest_agent(guest_agent, guest_agent_sha256)?;

    // Intake verification retains a read-only lease on its immediate
    // parent. Workspace creation needs write authority on a different one.
    let intake_parent = match CreatedWorkspaceDirectory::create_protected_with_recovery(
        evidence_parent,
        &format!("{run_id}-inputs"),
    ) {
        Ok(parent) => parent,
        Err(WorkspaceError::PartialWorkspace { path, detail }) => {
            return Err(incomplete_preparation(
                    kind, run_id,
                    Path::new(&path),
                    "The protected inputs directory was created, but validation failed. Installer intake and workspace preparation did not begin.",
                    &detail,
                ).into());
        }
        Err(error) => return Err(error.into()),
    };
    let intake_parent_path = intake_parent.final_path().to_path_buf();

    let retained_inputs = |state: &str, cause: &str| {
        incomplete_preparation(kind, run_id, &intake_parent_path, state, cause)
    };
    if let Some(project_leaf) = kind.project_leaf() {
        let write_project = || -> Result<()> {
            let mut file = intake_parent.create_file_new(project_leaf)?;
            serde_json::to_writer_pretty(file.as_file_mut(), project)?;
            file.as_file_mut().sync_all()?;
            intake_parent.revalidate()?;
            Ok(())
        };
        write_project().map_err(|e| {
            retained_inputs(
                "Saving the generated project failed before import.",
                &e.to_string(),
            )
        })?;
    }
    drop(intake_parent);
    let intake = aiw_windows_platform::import_application_file_with_metadata(
        &intake_parent_path,
        INTAKE,
        ApplicationInspectionKind::Msi,
        installer,
        matches!(
            kind,
            MsiPreparationKind::NewInstall
                | MsiPreparationKind::CurrentUserCapture
                | MsiPreparationKind::MachineX86Capture
                | MsiPreparationKind::CurrentUserX86Capture
        ),
    )
    .map_err(|error| {
        retained_inputs(
            "Installer intake completion is unconfirmed. No preparation workspace was created.",
            &error.to_string(),
        )
    })?;
    let prepared = if matches!(kind, MsiPreparationKind::CurrentUserX86Capture) {
        aiw_runner::prepare_windows_sandbox_current_user_x86_msi_capture(run_id,project,guest_agent,guest_agent_sha256,evidence_parent,&now_rfc3339(),aiw_runner::WsbCurrentUserX86MsiCapturePreparationInput { import_receipt:&intake,scenario_id,capture_root_relative_path:capture_root.ok_or_else(|| anyhow!("Current-user x86 capture requires a relative root."))? })
    } else if matches!(kind, MsiPreparationKind::MachineX86Capture) {
        aiw_runner::prepare_windows_sandbox_machine_x86_msi_capture(run_id,project,guest_agent,guest_agent_sha256,evidence_parent,&now_rfc3339(),aiw_runner::WsbMachineX86MsiCapturePreparationInput { import_receipt:&intake,scenario_id,capture_root_relative_path:capture_root.ok_or_else(|| anyhow!("Machine x86 capture requires a relative root."))? })
    } else if matches!(kind, MsiPreparationKind::CurrentUserCapture) {
        aiw_runner::prepare_windows_sandbox_current_user_msi_capture(
            run_id, project, guest_agent, guest_agent_sha256, evidence_parent, &now_rfc3339(),
            aiw_runner::WsbCurrentUserMsiCapturePreparationInput {
                import_receipt: &intake, scenario_id,
                capture_root_relative_path: capture_root.ok_or_else(|| anyhow!("Current-user capture requires a relative root."))?,
            },
        )
    } else if let Some(capture_root_relative_path) = capture_root {
        aiw_runner::prepare_windows_sandbox_msi_capture(
            run_id, project, guest_agent, guest_agent_sha256, evidence_parent, &now_rfc3339(),
            aiw_runner::WsbMsiCapturePreparationInput {
                import_receipt: &intake, scenario_id,
                reviewed_entry_point: verified_entry_point.ok_or_else(|| anyhow!("Capture requires a verified entry point."))?,
                capture_root_relative_path,
            },
        )
    } else {
        aiw_runner::prepare_windows_sandbox_msi_bundle(
            run_id,
            project,
            guest_agent,
            guest_agent_sha256,
            evidence_parent,
            &now_rfc3339(),
            aiw_runner::WsbMsiPreparationInput {
                import_receipt: &intake,
                scenario_id,
                reviewed_entry_point: verified_entry_point,
                document_input: auxiliary_input,
                launch_profile: None,
            },
        ) }
        .map_err(|error| {
            let recovery_state = if matches!(error, aiw_runner::WsbPreparationError::WorkspacePreserved { .. }) {
                "Installer intake is published. The preserved preparation workspace requires inspection."
            } else {
                "Installer intake is published. No new preparation workspace was reported."
            };
            retained_inputs(recovery_state, &error.to_string())
        })?;
    let workspace = Path::new(&prepared.receipt.workspace.root.final_path);
    aiw_runner::import_windows_sandbox_preparation(
            workspace,
            project,
            guest_agent_sha256,
            &now_rfc3339(),
        )
        .map_err(|error| {
            retained_inputs(
                "Installer intake and preparation are published. Pending-approval import completion is unconfirmed.",
                &format!("Preparation workspace: {}. {error}", workspace.display()),
            )
        })?;
    Ok(prepared)
}

impl VerifiedMsiReplay {
    pub fn into_review(self) -> MsiReplayReview {
        self.review
    }

    /// Prepare discovery by default, or prepare launch from a new matching install.
    pub fn prepare(
        &self,
        guest_agent: &Path,
        guest_agent_sha256: &str,
        evidence_parent: &Path,
        replay_install: Option<(&Path, &str)>,
    ) -> Result<aiw_runner::PreparedWsbArtifacts> {
        if !valid_sha256(guest_agent_sha256) {
            bail!("an independently enrolled guest agent SHA-256 is required");
        }
        self.held.revalidate()?;
        let verified_entry_point = replay_install
            .map(|(root, run_id)| self.verify_fresh_entry_point(root, run_id, guest_agent_sha256))
            .transpose()?;
        let installer = HeldApplicationFile::open_bounded(
            &self.review.package.join(INSTALLER),
            MAX_GENERIC_MSI_BYTES,
        )?;
        let manifest = &self.review.manifest;
        if installer.observation().sha256 != manifest.original_selection.installer_sha256
            || installer.observation().size_bytes != manifest.installer_size_bytes
        {
            bail!("MSI replay installer changed");
        }
        let (project, scenario_id) = if verified_entry_point.is_some() {
            (&self.launch_project, manifest.launch_scenario.as_str())
        } else {
            (&self.install_project, manifest.install_scenario.as_str())
        };
        stage_install(
            &format!("msi-replay-{}", nonce()),
            &installer,
            project,
            scenario_id,
            verified_entry_point.as_ref(),
            guest_agent,
            guest_agent_sha256,
            evidence_parent,
            MsiPreparationKind::Replay,
            None,
            None,
        )
    }

    /// Independently reopen new install-only evidence. The original selection
    /// is data for comparison, never input authority for a replay launch.
    pub fn verify_fresh_selection(
        &self,
        run_root: &Path,
        run_id: &str,
        guest_agent_sha256: &str,
    ) -> Result<MsiReviewedEntryPoint> {
        Ok(self
            .verify_fresh_entry_point(run_root, run_id, guest_agent_sha256)?
            .selection()
            .clone())
    }

    fn verify_fresh_entry_point(
        &self,
        run_root: &Path,
        run_id: &str,
        guest_agent_sha256: &str,
    ) -> Result<aiw_runner::VerifiedWsbMsiEntryPoint> {
        self.held.revalidate()?;
        let original = &self.review.manifest.original_selection;
        let verified = aiw_runner::verify_windows_sandbox_msi_entry_point(
            run_root,
            run_id,
            &self.install_project,
            guest_agent_sha256,
            &original.candidate.relative_path,
        )?;
        let actual = verified.selection();
        compare_fresh_selection(original, actual)?;
        compile_reviewed_msi_launch(
            &self.launch_project,
            &self.review.manifest.launch_scenario,
            if run_id == "replay-launch-shape" {
                "replay-launch-shape-check"
            } else {
                "replay-launch-shape"
            },
            actual,
        )
        .map_err(|e| anyhow!("MSI replay launch scenario is unsupported: {e}"))?;
        self.held.revalidate()?;
        Ok(verified)
    }
}

fn compare_fresh_selection(
    original: &MsiReviewedEntryPoint,
    actual: &MsiReviewedEntryPoint,
) -> Result<()> {
    if actual.source_run_id == original.source_run_id
        || actual.source_receipt_sha256 == original.source_receipt_sha256
        || actual.source_evidence_root_hash == original.source_evidence_root_hash
        || actual.source_project_revision_sha256 != original.source_project_revision_sha256
        || actual.installer_sha256 != original.installer_sha256
        || actual.product_code != original.product_code
        || actual.candidate != original.candidate
    {
        return Err(AiwError {
            code: "AIW_MSI_REPLAY_ENTRY_POINT_MISMATCH".into(),
            summary: "fresh MSI replay evidence does not match the packaged entry point".into(),
            stage: "msiReplayComparison".into(),
            run_id: Some(actual.source_run_id.clone().into()),
            retryable: false,
            remediation: "Review the packaged entry point and the new install-only report before preparing a launch.".into(),
            detail: "The replay launch was not prepared.".into(),
        }
        .into());
    }
    Ok(())
}

pub fn verify_package(path: &Path, expected_manifest_sha256: &str) -> Result<VerifiedMsiReplay> {
    if !exact_hex(expected_manifest_sha256) {
        bail!("an exact reviewed lowercase MSI replay manifest SHA-256 is required");
    }
    let held = HeldPortableDirectory::open_replay_package(path)?;
    let tree = held.manifest();
    let root = PathBuf::from(&tree.root_path);
    let [installer, install_json, launch_json, meta] =
        [INSTALLER, INSTALL_PROJECT, LAUNCH_PROJECT, MANIFEST].map(|name| {
            tree.entries.iter().find(|entry| {
                entry.relative_path == name && entry.kind == PortableContentEntryKind::File
            })
        });
    let (Some(installer), Some(install_json), Some(launch_json), Some(meta)) =
        (installer, install_json, launch_json, meta)
    else {
        bail!("MSI replay package inventory is not exact");
    };
    if tree.entries.len() != 4 || meta.sha256.as_deref() != Some(expected_manifest_sha256) {
        bail!("MSI replay package inventory or manifest hash differs");
    }
    validate_installer_size(installer.size_bytes)?;
    let manifest_bytes = read_file_bounded(&root.join(MANIFEST), MAX_JSON)?;
    if digest(&manifest_bytes) != expected_manifest_sha256 {
        bail!("MSI replay manifest changed");
    }
    let manifest: MsiReplayManifest = serde_json::from_slice(&manifest_bytes)?;
    let install_bytes = read_file_bounded(&root.join(INSTALL_PROJECT), MAX_JSON)?;
    let launch_bytes = read_file_bounded(&root.join(LAUNCH_PROJECT), MAX_JSON)?;
    if installer.size_bytes != manifest.installer_size_bytes
        || installer.sha256.as_deref() != Some(&manifest.original_selection.installer_sha256)
        || install_json.sha256.as_deref() != Some(&manifest.install_project_sha256)
        || launch_json.sha256.as_deref() != Some(&manifest.launch_project_sha256)
        || digest(&install_bytes) != manifest.install_project_sha256
        || digest(&launch_bytes) != manifest.launch_project_sha256
    {
        bail!("MSI replay package payload or project differs");
    }
    let install_project = serde_json::from_slice(&install_bytes)?;
    let launch_project = serde_json::from_slice(&launch_bytes)?;
    validate_projects(&manifest, &install_project, &launch_project)?;
    held.revalidate()?;
    Ok(VerifiedMsiReplay {
        review: MsiReplayReview {
            package: root,
            manifest_sha256: expected_manifest_sha256.into(),
            manifest,
            approval_included: false,
            application_executions: 0,
        },
        install_project,
        launch_project,
        held,
    })
}

pub const BASIC_MSI_LAUNCH_SCENARIO: &str = "open-and-close";
pub const GUIDED_MSI_LAUNCH_SCENARIO: &str = "operator-use";
const OPERATOR_TASK_PREFIX: &str = "Requested operator task (not independently measured): ";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum MsiLaunchCheck {
    OpenAndClose {},
    UseItMyself { timeout_seconds: u32, task: String },
}

impl MsiLaunchCheck {
    fn task(&self) -> Result<Option<&str>> {
        match self {
            Self::OpenAndClose {} => Ok(None),
            Self::UseItMyself {
                timeout_seconds,
                task,
            } => {
                let task = task.trim();
                if !(30..=600).contains(timeout_seconds) {
                    bail!("Choose an interactive session between 30 and 600 seconds.");
                }
                if task.is_empty()
                    || task.chars().count() > 256
                    || task.chars().any(char::is_control)
                {
                    bail!("Describe the intended task in one line (up to 256 characters).");
                }
                Ok(Some(task))
            }
        }
    }
}

/// The operator's requested task is project-bound prose, never a measured
/// action or input argument. Other retained project descriptions are not tasks.
pub fn requested_operator_task(project: &Project) -> Option<&str> {
    use aiw_schema::ScenarioStep;
    let [scenario] = project.scenarios.as_slice() else {
        return None;
    };
    if scenario.id != GUIDED_MSI_LAUNCH_SCENARIO {
        return None;
    }
    let timeout_seconds = match scenario.steps.as_slice() {
        [
            ScenarioStep::Install,
            ScenarioStep::Launch { .. },
            ScenarioStep::WaitForProcess { .. },
            ScenarioStep::WaitForUserClose { timeout_seconds },
            ScenarioStep::ExpectExitCode { value: 0 },
        ]
        | [
            ScenarioStep::Install,
            ScenarioStep::Launch { .. },
            ScenarioStep::WaitForProcess { .. },
            ScenarioStep::WaitForUserClose { timeout_seconds },
            ScenarioStep::VerifyOperatorArtifact { .. },
            ScenarioStep::ExpectExitCode { value: 0 },
        ] => timeout_seconds,
        _ => return None,
    };
    let task = scenario.description.strip_prefix(OPERATOR_TASK_PREFIX)?;
    if !(30..=600).contains(timeout_seconds)
        || task.trim() != task
        || task.is_empty()
        || task.chars().count() > 256
        || task.chars().any(char::is_control)
    {
        return None;
    }
    Some(task)
}

use crate::operator_artifact::measure_operator_selection;
pub use crate::operator_artifact::{
    MAX_OPERATOR_ARTIFACT_BYTES, OperatorArtifactContract, OperatorArtifactSelection,
};
pub use aiw_provider_wsb::{
    MAX_GENERIC_MSI_BYTES, MAX_MSI_CAPTURE_BYTES, MAX_MSI_CAPTURE_ENTRIES,
    OPERATOR_ARTIFACT_GUEST_ROOT,
};
pub use aiw_schema::Project as MsiProject;

/// Describe a basic launch for the exact executable from retained discovery.
/// Export still compiles and verifies this project through the normal path.
pub fn basic_launch_project(
    install: &Project,
    verified: &aiw_runner::VerifiedWsbMsiEntryPoint,
) -> Result<Project> {
    build_basic_launch_project(install, verified.selection())
}

fn build_basic_launch_project(
    install: &Project,
    selection: &MsiReviewedEntryPoint,
) -> Result<Project> {
    Ok(build_reviewed_launch_project(install, selection, &MsiLaunchCheck::OpenAndClose {})?.0)
}

fn build_reviewed_launch_project(
    install: &Project,
    selection: &MsiReviewedEntryPoint,
    check: &MsiLaunchCheck,
) -> Result<(Project, &'static str)> {
    use aiw_schema::{EntryPoint, Scenario, ScenarioStep};
    let task = check.task()?;
    let (scenario_id, display_name, description, close) = match check {
        MsiLaunchCheck::OpenAndClose {} => (
            BASIC_MSI_LAUNCH_SCENARIO,
            "MSI open and close check",
            "Open the selected executable without arguments and close it.".into(),
            ScenarioStep::GracefulClose,
        ),
        MsiLaunchCheck::UseItMyself {
            timeout_seconds, ..
        } => (
            GUIDED_MSI_LAUNCH_SCENARIO,
            "MSI guided use check",
            format!(
                "{OPERATOR_TASK_PREFIX}{}",
                task.expect("validated operator task")
            ),
            ScenarioStep::WaitForUserClose {
                timeout_seconds: *timeout_seconds,
            },
        ),
    };
    const ENTRYPOINT: &str = "reviewed-executable";
    let path = &selection.candidate.relative_path;
    let mut launch = install.clone();
    launch.metadata.display_name = display_name.into();
    let ApplicationSource::Msi(application) = &mut launch.application else {
        bail!("The basic launch check needs an MSI install project");
    };
    application.entry_points = vec![EntryPoint {
        id: ENTRYPOINT.into(),
        path: path.clone(),
        arguments: Vec::new(),
    }];
    launch.scenarios = vec![Scenario {
        id: scenario_id.into(),
        description,
        required: true,
        steps: vec![
            ScenarioStep::Install,
            ScenarioStep::Launch {
                entrypoint: ENTRYPOINT.into(),
                arguments: Vec::new(),
            },
            ScenarioStep::WaitForProcess {
                image: path.rsplit('\\').next().unwrap_or_default().into(),
                timeout_seconds: 30,
            },
            close,
            ScenarioStep::ExpectExitCode { value: 0 },
        ],
    }];
    Ok((launch, scenario_id))
}

/// Prepare a new install-and-launch Sandbox from the exact verified discovery
/// selection and retained installer/agent bytes. This only stages Review.
#[allow(clippy::too_many_arguments)]
pub fn prepare_reviewed_launch(
    source: &Path,
    install: &Project,
    verified: &aiw_runner::VerifiedWsbMsiEntryPoint,
    check: &MsiLaunchCheck,
    agent: &Path,
    pin: &str,
    evidence_parent: &Path,
    artifact: Option<&OperatorArtifactSelection>,
) -> Result<(aiw_runner::PreparedWsbArtifacts, PathBuf)> {
    if !valid_sha256(pin) {
        bail!("An independently enrolled guest agent SHA-256 is required.");
    }
    if aiw_orchestrator::project_revision_hash(install)?
        != verified.selection().source_project_revision_sha256
    {
        bail!("The install project differs from the verified discovery.");
    }
    let installer = HeldApplicationFile::open_bounded(source, MAX_GENERIC_MSI_BYTES)?;
    validate_installer_size(installer.observation().size_bytes)?;
    if installer.observation().sha256 != verified.selection().installer_sha256 {
        bail!(
            "The retained MSI bytes differ from verified discovery. Reopen the original install result."
        );
    }
    let (mut launch, scenario_id) =
        build_reviewed_launch_project(install, verified.selection(), check)?;
    if let Some(selection) = artifact {
        if !matches!(check, MsiLaunchCheck::UseItMyself { .. }) {
            bail!("File verification requires operator use.");
        }
        let contract = measure_operator_selection(selection)?;
        let steps = &mut launch.scenarios[0].steps;
        steps.insert(
            steps.len() - 1,
            aiw_schema::ScenarioStep::VerifyOperatorArtifact { contract },
        );
    }
    let id = format!("msi-launch-{}", nonce());
    // Refuse unsupported plans before creating any new inputs.
    compile_reviewed_msi_launch(&launch, scenario_id, &id, verified.selection())
        .map_err(|e| anyhow!("MSI launch scenario is unsupported: {e}"))?;
    let prepared = stage_install(
        &id,
        &installer,
        &launch,
        scenario_id,
        Some(verified),
        agent,
        pin,
        evidence_parent,
        MsiPreparationKind::GuidedLaunch,
        artifact.and_then(|selection| selection.input.as_deref()),
        None,
    )?;
    Ok((
        prepared,
        evidence_parent
            .join(format!("{id}-inputs"))
            .join(LAUNCH_PROJECT),
    ))
}

/// Prepare exact measured installed-file capture; no application launch.
#[allow(clippy::too_many_arguments)]
pub fn prepare_reviewed_capture(
    source: &Path,
    install: &Project,
    verified: &aiw_runner::VerifiedWsbMsiEntryPoint,
    root_relative_path: &str,
    agent: &Path,
    pin: &str,
    evidence_parent: &Path,
) -> Result<(aiw_runner::PreparedWsbArtifacts, PathBuf)> {
    if !valid_sha256(pin) {
        bail!("An independently enrolled guest agent SHA-256 is required.");
    }
    if aiw_orchestrator::project_revision_hash(install)?
        != verified.selection().source_project_revision_sha256
    {
        bail!("The install project differs from the verified discovery.");
    }
    let installer = HeldApplicationFile::open_bounded(source, MAX_GENERIC_MSI_BYTES)?;
    validate_installer_size(installer.observation().size_bytes)?;
    if installer.observation().sha256 != verified.selection().installer_sha256 {
        bail!("The retained MSI bytes differ from verified discovery.");
    }
    // Retain the exact install-only project semantics, changing only the display
    // and scenario identity for the new explicitly reviewed capture.
    let mut project = install.clone();
    project.metadata.display_name = "MSI installed-file capture".into();
    let scenario = project
        .scenarios
        .iter_mut()
        .find(|s| matches!(s.steps.as_slice(), [aiw_schema::ScenarioStep::Install]))
        .ok_or_else(|| anyhow!("An install-only machine MSI project is required."))?;
    scenario.description =
        "Reinstall without launching; capture one reviewed installed directory.".into();
    let scenario_id = scenario.id.clone();
    let id = format!("msi-capture-{}", nonce());
    compile_reviewed_msi_capture(
        &project,
        &scenario_id,
        &id,
        verified.selection(),
        root_relative_path,
    )?;
    let prepared = stage_install(
        &id,
        &installer,
        &project,
        &scenario_id,
        Some(verified),
        agent,
        pin,
        evidence_parent,
        MsiPreparationKind::Capture,
        None,
        Some(root_relative_path),
    )?;
    Ok((
        prepared,
        evidence_parent
            .join(format!("{id}-inputs"))
            .join(LAUNCH_PROJECT),
    ))
}
/// Reuse a verified source observation to export exact, non-authorizing bytes.
pub struct MsiReplayExport<'a> {
    pub installer: &'a Path,
    pub install_project: &'a Project,
    pub install_scenario: &'a str,
    pub launch_project: &'a Project,
    pub launch_scenario: &'a str,
    pub verified_selection: &'a aiw_runner::VerifiedWsbMsiEntryPoint,
    pub output_parent: &'a Path,
    pub package_id: &'a str,
}

pub fn export_package(input: MsiReplayExport<'_>) -> Result<MsiReplayReview> {
    let source = input.verified_selection.selection();
    let installer = HeldApplicationFile::open_bounded(input.installer, MAX_GENERIC_MSI_BYTES)?;
    if installer.observation().sha256 != source.installer_sha256 {
        bail!("MSI bytes differ from verified source evidence");
    }
    let install_bytes = serde_json::to_vec_pretty(input.install_project)?;
    let launch_bytes = serde_json::to_vec_pretty(input.launch_project)?;
    let manifest = MsiReplayManifest {
        schema_version: SCHEMA.into(),
        installer_size_bytes: installer.observation().size_bytes,
        install_project_sha256: digest(&install_bytes),
        launch_project_sha256: digest(&launch_bytes),
        install_scenario: input.install_scenario.into(),
        launch_scenario: input.launch_scenario.into(),
        original_selection: source.clone(),
    };
    validate_projects(&manifest, input.install_project, input.launch_project)?;
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    if [&install_bytes, &launch_bytes, &manifest_bytes]
        .iter()
        .any(|bytes| bytes.len() as u64 > MAX_JSON)
    {
        bail!("MSI replay package metadata exceeds its bound");
    }
    let root = CreatedWorkspaceDirectory::create_protected(input.output_parent, input.package_id)?;
    let destination = root.final_path().to_path_buf();
    {
        let mut copy = root.create_file_new(INSTALLER)?;
        installer.copy_to(copy.as_file_mut())?;
        copy.as_file_mut().sync_all()?;
        installer.revalidate()?;
    }
    // Publish the manifest last so a partial copy cannot be read as a package.
    for (name, bytes) in [
        (INSTALL_PROJECT, &install_bytes),
        (LAUNCH_PROJECT, &launch_bytes),
        (MANIFEST, &manifest_bytes),
    ] {
        let mut copy = root.create_file_new(name)?;
        copy.as_file_mut().write_all(bytes)?;
        copy.as_file_mut().sync_all()?;
    }
    root.revalidate()?;
    drop(root);
    Ok(verify_package(&destination, &digest(&manifest_bytes))?.review)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_inspection(template: &str) -> MsiIntakeInspection {
        MsiIntakeInspection {
            sha256: "a".repeat(64),
            package_template: template.into(),
            platform: classify_msi_template(template),
        }
    }

    #[test]
    fn guided_msi_template_and_route_match_only_supported_declarations() {
        use {GuidedMsiPurpose::*, GuidedMsiScope::*, MsiPackagePlatform::*};
        for template in ["Intel;1033", ";", "Intel  ;1033,2046"] {
            assert_eq!(classify_msi_template(template), Intel);
        }
        for template in ["x64;1033", "x64;", "x64 ;1033,2046"] {
            assert_eq!(classify_msi_template(template), X64);
        }
        for template in [
            "",
            "Intel",
            "Arm64;1033",
            "Intel64;1033",
            "x64;0001",
            "x64;65536",
            "x64;1033,",
            " x64;1033",
            "Intel;;1033",
            "x64;€",
        ] {
            assert_eq!(classify_msi_template(template), Unsupported, "{template:?}");
        }
        for template in ["Intel;1033", "x64;1033", "Arm64;1033"] {
            let measured = test_inspection(template);
            for scope in [Machine, CurrentUser] {
                for purpose in [InstallOnly, Capture] {
                    let mut selection = GuidedMsiSelection {
                        inspection: measured.clone(),
                        scope,
                        purpose,
                        capture_root_relative_path: matches!(purpose, Capture)
                            .then(|| "Vendor".into()),
                    };
                    let expected = match (measured.platform, scope, purpose) {
                        (Intel, Machine, Capture) => Some(InstallScope::MachineX86Capture),
                        (Intel, CurrentUser, Capture) => Some(InstallScope::CurrentUserX86Capture),
                        (X64, Machine, InstallOnly) => Some(InstallScope::Machine),
                        (X64, CurrentUser, _) => Some(InstallScope::CurrentUser),
                        _ => None,
                    };
                    assert_eq!(selection.route(&measured).ok(), expected);
                    selection.inspection.sha256 = "b".repeat(64);
                    assert!(selection.route(&measured).is_err());
                    selection.inspection = measured.clone();
                    selection.inspection.package_template.push(' ');
                    assert!(selection.route(&measured).is_err());
                    selection.inspection = measured.clone();
                    selection.capture_root_relative_path = if matches!(purpose, Capture) {
                        None
                    } else {
                        Some("Vendor".into())
                    };
                    assert!(selection.route(&measured).is_err());
                }
            }
        }
        assert!(serde_json::from_value::<GuidedMsiSelection>(serde_json::json!({
            "inspection": {"sha256":"a".repeat(64),"packageTemplate":"Intel;1033","platform":"intel"},
            "scope":"machine","purpose":"capture","captureRootRelativePath":"Vendor","authority":"elevate"
        })).is_err());
    }

    #[test]
    #[ignore = "Supply read-only native Intel and x64 MSI controls with AIW_GUIDED_MSI_INTEL and AIW_GUIDED_MSI_X64"]
    fn native_guided_msi_read_only_inspection_and_stale_refusal() {
        let scratch = Fixture::new();
        let malformed = scratch.0.join("malformed.msi");
        std::fs::write(&malformed, b"not an MSI").unwrap();
        assert!(inspect_msi_intake(&malformed).is_err());
        for (env, platform) in [
            ("AIW_GUIDED_MSI_INTEL", MsiPackagePlatform::Intel),
            ("AIW_GUIDED_MSI_X64", MsiPackagePlatform::X64),
        ] {
            let source =
                PathBuf::from(std::env::var_os(env).expect("supply already retained MSI control"));
            let measured = inspect_msi_intake(&source).unwrap();
            assert_eq!(measured.platform, platform);
            assert_eq!(inspect_msi_intake(&source).unwrap(), measured);
            let mut selection = GuidedMsiSelection {
                inspection: measured.clone(),
                scope: GuidedMsiScope::CurrentUser,
                purpose: GuidedMsiPurpose::Capture,
                capture_root_relative_path: Some("Vendor".into()),
            };
            selection.inspection.sha256 = "0".repeat(64);
            let result = prepare_guided_install(
                &source,
                &selection,
                &scratch.0.join("absent.exe"),
                &"a".repeat(64),
                &scratch.0,
            );
            assert!(
                result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("changed after inspection")
            );
            selection.inspection = measured.clone();
            selection.inspection.package_template.push(' ');
            let result = prepare_guided_install(
                &source,
                &selection,
                &scratch.0.join("absent.exe"),
                &"a".repeat(64),
                &scratch.0,
            );
            assert!(
                result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("changed after inspection")
            );
            assert_eq!(inspect_msi_intake(&source).unwrap(), measured);
        }
        assert_eq!(std::fs::read_dir(&scratch.0).unwrap().count(), 1);
    }

    use aiw_schema::ScenarioStep;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn selection() -> MsiReviewedEntryPoint {
        MsiReviewedEntryPoint {
            schema_version: aiw_provider_wsb::MSI_ENTRY_POINT_SELECTION_VERSION.into(),
            source_run_id: "original".into(),
            source_receipt_sha256: "a".repeat(64),
            source_evidence_root_hash: "b".repeat(64),
            source_project_revision_sha256: "c".repeat(64),
            installer_sha256: "d".repeat(64),
            product_code: "{3B0346D3-155D-43E5-9561-B9BE51CF2EB6}".into(),
            candidate: aiw_provider_wsb::MsiLaunchCandidate {
                component_code: "{C673C970-25AE-4659-9621-A1FE0598E9DC}".into(),
                relative_path: r"Example\Tool.exe".into(),
                size_bytes: 1024,
                sha256: "e".repeat(64),
            },
        }
    }

    #[test]
    fn new_install_compiles_only_selected_scope_and_has_no_launch() {
        for scope in [InstallScope::Machine, InstallScope::CurrentUser] {
            let project =
                install_project(&"a".repeat(64), "0.8.0", &"b".repeat(64), scope).unwrap();
            let op = aiw_provider_wsb::compile_imported_msi_scenario(&project, "install").unwrap();
            assert!(op.is_generic_install_only());
            assert!(op.launch_path.is_empty());
            assert_eq!(
                op.is_current_user_msi(),
                matches!(scope, InstallScope::CurrentUser)
            );
            assert_eq!(op.application_sha256, "a".repeat(64));
        }
    }

    #[test]
    fn replay_requires_new_provenance_and_preserves_all_candidate_identity() {
        let original = selection();
        assert!(compare_fresh_selection(&original, &original).is_err());
        let mut fresh = original.clone();
        fresh.source_run_id = "replay".into();
        fresh.source_receipt_sha256 = "1".repeat(64);
        assert!(compare_fresh_selection(&original, &fresh).is_err());
        fresh.source_evidence_root_hash = "2".repeat(64);
        assert!(compare_fresh_selection(&original, &fresh).is_ok());
        let mut drift = fresh.clone();
        drift.candidate.relative_path = r"Example\tool.exe".into();
        assert!(compare_fresh_selection(&original, &drift).is_err());
        drift = fresh.clone();
        drift.candidate.sha256 = "3".repeat(64);
        let error = compare_fresh_selection(&original, &drift)
            .unwrap_err()
            .downcast::<AiwError>()
            .unwrap();
        assert_eq!(&*error.code, "AIW_MSI_REPLAY_ENTRY_POINT_MISMATCH");
        drift = fresh.clone();
        drift.candidate.size_bytes += 1;
        assert!(compare_fresh_selection(&original, &drift).is_err());
        drift = fresh.clone();
        drift.candidate.component_code = "{BD74EE52-17C1-484D-9593-B53377FE00A7}".into();
        assert!(compare_fresh_selection(&original, &drift).is_err());
        drift = fresh;
        drift.product_code = "{BD74EE52-17C1-484D-9593-B53377FE00A7}".into();
        assert!(compare_fresh_selection(&original, &drift).is_err());
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "aiw-msi-test-{}-{}-{}",
                std::process::id(),
                nonce(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            std::fs::create_dir(&root).unwrap();
            Self(root.canonicalize().unwrap())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let result = std::fs::remove_dir_all(&self.0);
            if !std::thread::panicking() {
                result.unwrap();
            }
        }
    }

    fn write_package(package: &Path, install_step: ScenarioStep) -> String {
        write_package_fixture(package, install_step, false)
    }

    fn write_package_fixture(
        package: &Path,
        install_step: ScenarioStep,
        basic_launch: bool,
    ) -> String {
        std::fs::create_dir(package).unwrap();
        let installer = b"inert fixture bytes";
        let mut original_selection = selection();
        original_selection.installer_sha256 = digest(installer);
        let sample = include_str!("../../../examples/notepad-plus-plus-msi.aiw.yaml");
        let mut launch: Project = serde_yaml::from_str(sample).unwrap();
        let ApplicationSource::Msi(application) = &mut launch.application else {
            panic!("expected an MSI project fixture");
        };
        application
            .sha256
            .clone_from(&original_selection.installer_sha256);
        application.entry_points[0]
            .path
            .clone_from(&original_selection.candidate.relative_path);
        let ScenarioStep::WaitForProcess { image, .. } = &mut launch.scenarios[0].steps[2] else {
            panic!("expected a window readiness step");
        };
        *image = "Tool.exe".into();
        let mut install = if basic_launch {
            install_project(
                &original_selection.installer_sha256,
                "0.8.0",
                &"b".repeat(64),
                InstallScope::Machine,
            )
            .unwrap()
        } else {
            launch.clone()
        };
        install.scenarios[0].steps = vec![install_step];
        original_selection.source_project_revision_sha256 =
            aiw_orchestrator::project_revision_hash(&install).unwrap();
        let launch = if basic_launch {
            build_basic_launch_project(&install, &original_selection).unwrap()
        } else {
            launch
        };
        let install_bytes = serde_json::to_vec(&install).unwrap();
        let launch_bytes = serde_json::to_vec(&launch).unwrap();
        let manifest = serde_json::to_vec(&MsiReplayManifest {
            schema_version: SCHEMA.into(),
            installer_size_bytes: installer.len() as u64,
            install_project_sha256: digest(&install_bytes),
            launch_project_sha256: digest(&launch_bytes),
            install_scenario: install.scenarios[0].id.clone(),
            launch_scenario: launch.scenarios[0].id.clone(),
            original_selection,
        })
        .unwrap();
        for (name, bytes) in [
            (INSTALLER, installer.as_slice()),
            (INSTALL_PROJECT, &install_bytes),
            (LAUNCH_PROJECT, &launch_bytes),
            (MANIFEST, &manifest),
        ] {
            std::fs::write(package.join(name), bytes).unwrap();
        }
        digest(&manifest)
    }

    #[test]
    fn generated_basic_launch_is_reviewable_and_bound_to_the_selected_executable() {
        let fixture = Fixture::new();
        let package = fixture.0.join("package");
        let pin = write_package_fixture(&package, ScenarioStep::Install, true);
        let verified = verify_package(&package, &pin).unwrap();
        let manifest = &verified.review.manifest;
        assert_eq!(manifest.launch_scenario, BASIC_MSI_LAUNCH_SCENARIO);
        assert!(!verified.review.approval_included);
        assert_eq!(verified.review.application_executions, 0);
        assert_eq!(
            verified.install_project.scenarios[0].steps,
            vec![ScenarioStep::Install]
        );
        let operation = compile_reviewed_msi_launch(
            &verified.launch_project,
            &manifest.launch_scenario,
            "replay",
            &manifest.original_selection,
        )
        .unwrap();
        assert!(operation.launch_path.ends_with(r"\Example\Tool.exe"));
        assert_eq!(operation.process_image, "Tool.exe");
        assert_eq!(operation.process_wait_timeout_seconds, 30);
        assert!(operation.launch_arguments.is_empty());
        assert!(operation.graceful_close_timeout_seconds > 0);
        assert!(operation.interactive_session_seconds.is_none());
        let mut changed = manifest.original_selection.clone();
        changed.candidate.relative_path = r"Example\Different.exe".into();
        assert!(
            compile_reviewed_msi_launch(
                &verified.launch_project,
                &manifest.launch_scenario,
                "replay",
                &changed,
            )
            .is_err()
        );
    }

    #[test]
    fn generated_guided_launch_binds_measured_entry_task_and_bounded_operator_wait() {
        let fixture = Fixture::new();
        let package = fixture.0.join("package");
        let pin = write_package_fixture(&package, ScenarioStep::Install, true);
        let verified = verify_package(&package, &pin).unwrap();
        let install = &verified.install_project;
        let selection = &verified.review.manifest.original_selection;
        let task = "Inspect menus and try a new document; $literal task";
        let (launch, scenario) = build_reviewed_launch_project(
            install,
            selection,
            &MsiLaunchCheck::UseItMyself {
                timeout_seconds: 120,
                task: task.into(),
            },
        )
        .unwrap();
        assert_eq!(scenario, GUIDED_MSI_LAUNCH_SCENARIO);
        assert_eq!(requested_operator_task(&launch), Some(task));
        let mut multi_scenario = launch.clone();
        multi_scenario.scenarios.push(install.scenarios[0].clone());
        assert_eq!(requested_operator_task(&multi_scenario), None);
        let mut wrong_steps = launch.clone();
        wrong_steps.scenarios[0].steps = install.scenarios[0].steps.clone();
        assert_eq!(requested_operator_task(&wrong_steps), None);
        let mut malformed = launch.clone();
        malformed.scenarios[0].description = format!("{OPERATOR_TASK_PREFIX}bad\nline");
        assert_eq!(requested_operator_task(&malformed), None);
        let operation =
            compile_reviewed_msi_launch(&launch, scenario, "guided-fresh", selection).unwrap();
        assert!(operation.launch_path.ends_with(r"\Example\Tool.exe"));
        assert_eq!(operation.interactive_session_seconds, Some(120));
        assert!(operation.launch_arguments.is_empty());
        assert_eq!(operation.graceful_close_timeout_seconds, 0);
        assert!(operation.document_exercise.is_none());
        assert!(operation.is_reviewed_operator_session());
        let mut changed = selection.clone();
        changed.candidate.relative_path = r"Example\Different.exe".into();
        assert!(compile_reviewed_msi_launch(&launch, scenario, "guided-fresh", &changed).is_err());
        assert!(
            compile_reviewed_msi_launch(&launch, scenario, &selection.source_run_id, selection)
                .is_err()
        );
        for (seconds, task) in [
            (29, "Try it"),
            (601, "Try it"),
            (60, ""),
            (60, "Task\nAnother"),
        ] {
            assert!(
                build_reviewed_launch_project(
                    install,
                    selection,
                    &MsiLaunchCheck::UseItMyself {
                        timeout_seconds: seconds,
                        task: task.into(),
                    }
                )
                .is_err()
            );
        }
        let (different_task, _) = build_reviewed_launch_project(
            install,
            selection,
            &MsiLaunchCheck::UseItMyself {
                timeout_seconds: 120,
                task: "Different intended task".into(),
            },
        )
        .unwrap();
        assert_ne!(
            aiw_orchestrator::project_revision_hash(&launch).unwrap(),
            aiw_orchestrator::project_revision_hash(&different_task).unwrap()
        );
    }

    #[test]
    fn package_review_rejects_a_wrong_pin_and_changed_payloads() {
        let root = Fixture::new();
        let package = root.0.join("package");
        let pin = write_package(
            &package,
            ScenarioStep::InstallMsiForDiscovery {
                timeout_seconds: 900,
            },
        );
        assert!(verify_package(&package, &"0".repeat(64)).is_err());
        let verified = verify_package(&package, &pin).unwrap();
        assert_eq!(verified.review.manifest_sha256, pin);
        drop(verified);

        for name in [INSTALLER, INSTALL_PROJECT, LAUNCH_PROJECT, MANIFEST] {
            let path = package.join(name);
            let original = std::fs::read(&path).unwrap();
            let mut changed = original.clone();
            changed[0] ^= 1;
            std::fs::write(&path, changed).unwrap();
            assert!(verify_package(&package, &pin).is_err(), "{name}");
            std::fs::write(&path, original).unwrap();
        }
    }

    #[test]
    fn replay_wrong_guest_agent_pin_does_not_publish_intake() {
        let root = Fixture::new();
        let package = root.0.join("package");
        let verified =
            verify_package(&package, &write_package(&package, ScenarioStep::Install)).unwrap();
        let guest_agent = root.0.join("agent.exe");
        std::fs::write(&guest_agent, b"inert guest-agent fixture").unwrap();
        let evidence = root.0.join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        let wrong_pin = digest(b"different guest-agent fixture");
        assert!(valid_sha256(&wrong_pin));

        for _ in 0..2 {
            let error = verified
                .prepare(&guest_agent, &wrong_pin, &evidence, None)
                .unwrap_err();
            assert!(
                matches!(
                    error.downcast_ref::<aiw_runner::WsbPreparationError>(),
                    Some(aiw_runner::WsbPreparationError::GuestAgent(detail))
                        if detail.contains("does not match the expected guest-agent identity")
                ),
                "{error:#}",
            );
            assert!(evidence.read_dir().unwrap().next().is_none());
        }
    }

    #[test]
    fn replay_inputs_preserve_errors_before_directory_creation() {
        let root = Fixture::new();
        let occupied = root.0.join("existing");
        std::fs::create_dir(&occupied).unwrap();
        assert!(matches!(
            CreatedWorkspaceDirectory::create_protected_with_recovery(&root.0, "existing"),
            Err(WorkspaceError::AlreadyExists)
        ));
        assert!(matches!(
            CreatedWorkspaceDirectory::create_protected_with_recovery(
                &root.0.join("missing"),
                "inputs"
            ),
            Err(WorkspaceError::InvalidParent)
        ));
        assert_eq!(root.0.read_dir().unwrap().count(), 1);
    }

    #[test]
    fn fresh_intake_refuses_wrong_agent_without_writes_and_preserves_project_after_import() {
        let root = Fixture::new();
        let path = root.0.join("unknown.msi");
        let bytes = b"inert installer fixture";
        std::fs::write(&path, bytes).unwrap();
        let source =
            HeldApplicationFile::open_bounded_with_download_metadata(&path, MAX_GENERIC_MSI_BYTES)
                .unwrap();
        let agent = root.0.join("agent.exe");
        let agent_bytes = b"inert guest agent";
        std::fs::write(&agent, agent_bytes).unwrap();
        let evidence = root.0.join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        let mut project = install_project(
            &digest(bytes),
            "0.8.114.0",
            &"a".repeat(64),
            InstallScope::CurrentUser,
        )
        .unwrap();
        // Force the planner to refuse without probing or acquiring a Sandbox.
        project.schema_version.clear();
        let stage = |pin: &str| {
            stage_install(
                "fresh-intake",
                &source,
                &project,
                "install",
                None,
                &agent,
                pin,
                &evidence,
                MsiPreparationKind::NewInstall,
                None,
                None,
            )
        };
        assert!(stage(&"0".repeat(64)).is_err());
        assert_eq!(evidence.read_dir().unwrap().count(), 0);
        let err = stage(&digest(agent_bytes))
            .unwrap_err()
            .downcast::<AiwError>()
            .unwrap();
        assert_eq!(&*err.code, "AIW_MSI_PREPARATION_INCOMPLETE");
        assert!(err.detail.contains("Installer intake is published"));
        assert!(!err.retryable);
        let inputs = evidence.join("fresh-intake-inputs");
        assert_eq!(
            std::fs::read(inputs.join(INSTALL_PROJECT)).unwrap(),
            serde_json::to_vec_pretty(&project).unwrap()
        );
        assert!(inputs.join(INTAKE).join("intake.json").is_file());
        assert_eq!(evidence.read_dir().unwrap().count(), 1);
    }

    #[test]
    fn replay_reports_published_intake_when_planning_fails() {
        let root = Fixture::new();
        let package = root.0.join("package");
        let mut verified =
            verify_package(&package, &write_package(&package, ScenarioStep::Install)).unwrap();
        // Force the runner's planning validator to fail before inspecting Sandbox readiness.
        verified.install_project.schema_version.clear();
        let guest_agent = root.0.join("agent.exe");
        let agent_bytes = b"inert guest-agent fixture";
        std::fs::write(&guest_agent, agent_bytes).unwrap();
        let evidence = root.0.join("evidence");
        std::fs::create_dir(&evidence).unwrap();

        let error = verified
            .prepare(&guest_agent, &digest(agent_bytes), &evidence, None)
            .unwrap_err()
            .downcast::<AiwError>()
            .unwrap();
        assert_eq!(&*error.code, "AIW_MSI_REPLAY_PREPARATION_INCOMPLETE");
        assert!(!error.retryable);
        let run_id = error.run_id.as_deref().unwrap();
        let inputs = evidence.join(format!("{run_id}-inputs"));
        let intake = inputs.join(INTAKE).canonicalize().unwrap();
        assert!(intake.join("intake.json").is_file());
        let intake = intake.to_str().unwrap().trim_start_matches(r"\\?\");
        assert!(error.detail.contains(intake));
        assert!(error.detail.contains("Installer intake is published"));
        assert!(error.detail.contains("project is not valid for planning"));
        assert!(
            error
                .detail
                .contains("No new preparation workspace was reported")
        );
        assert_eq!(evidence.read_dir().unwrap().count(), 1);
    }
}
