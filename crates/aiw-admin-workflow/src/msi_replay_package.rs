//! Exact data-only packages for the generic MSI workflow. No authority is exported.
use super::*;
use aiw_probe::PortableContentEntryKind;
use aiw_provider_wsb::{
    MAX_GENERIC_MSI_BYTES, MsiReviewedEntryPoint, compile_generic_msi_install,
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

fn exact_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn incomplete_preparation(
    fresh: bool,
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
    let (code, summary, stage) = if fresh {
        (
            "AIW_MSI_PREPARATION_INCOMPLETE",
            "MSI install preparation did not complete",
            "msiPreparation",
        )
    } else {
        (
            "AIW_MSI_REPLAY_PREPARATION_INCOMPLETE",
            "MSI replay preparation did not complete",
            "msiReplayPreparation",
        )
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

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum InstallScope {
    Machine,
    CurrentUser,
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
    let standard = compile_generic_msi_install(&project, "install", None, true)?;
    if matches!(scope, InstallScope::CurrentUser) {
        project.scenarios[0].steps = vec![aiw_schema::ScenarioStep::InstallMsiForCurrentUser {
            timeout_seconds: standard.install_timeout_seconds,
        }];
        aiw_provider_wsb::compile_current_user_msi_install(&project, "install")?;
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
    if !source
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("msi"))
    {
        bail!("Choose an x64 MSI file.");
    }
    if !valid_sha256(pin) {
        bail!("An independently enrolled guest agent SHA-256 is required.");
    }
    let installer =
        HeldApplicationFile::open_bounded_with_download_metadata(source, MAX_GENERIC_MSI_BYTES)?;
    validate_installer_size(installer.observation().size_bytes)?;
    let hash = installer.observation().sha256.clone();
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
    let id = format!("msi-install-{}", nonce());
    let prepared = stage_install(
        &id, &installer, &project, "install", None, agent, pin, parent, true,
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
    fresh: bool,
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
                    fresh, run_id,
                    Path::new(&path),
                    "The protected inputs directory was created, but validation failed. Installer intake and workspace preparation did not begin.",
                    &detail,
                ).into());
        }
        Err(error) => return Err(error.into()),
    };
    let intake_parent_path = intake_parent.final_path().to_path_buf();

    let retained_inputs = |state: &str, cause: &str| {
        incomplete_preparation(fresh, run_id, &intake_parent_path, state, cause)
    };
    if fresh {
        let write_project = || -> Result<()> {
            let mut file = intake_parent.create_file_new(INSTALL_PROJECT)?;
            serde_json::to_writer_pretty(file.as_file_mut(), project)?;
            file.as_file_mut().sync_all()?;
            intake_parent.revalidate()?;
            Ok(())
        };
        write_project().map_err(|e| {
            retained_inputs(
                "Saving the generated install project failed before import.",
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
        fresh,
    )
    .map_err(|error| {
        retained_inputs(
            "Installer intake completion is unconfirmed. No preparation workspace was created.",
            &error.to_string(),
        )
    })?;
    let prepared = aiw_runner::prepare_windows_sandbox_msi_bundle(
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
                document_input: None,
                launch_profile: None,
            },
        )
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
            false,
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
    use aiw_schema::{EntryPoint, Scenario, ScenarioStep};
    const ENTRYPOINT: &str = "reviewed-executable";
    let path = &selection.candidate.relative_path;
    let mut launch = install.clone();
    launch.metadata.display_name = "MSI open and close check".into();
    let ApplicationSource::Msi(application) = &mut launch.application else {
        bail!("The basic launch check needs an MSI install project");
    };
    application.entry_points = vec![EntryPoint {
        id: ENTRYPOINT.into(),
        path: path.clone(),
        arguments: Vec::new(),
    }];
    launch.scenarios = vec![Scenario {
        id: BASIC_MSI_LAUNCH_SCENARIO.into(),
        description: "Open the selected executable without arguments and close it.".into(),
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
            ScenarioStep::GracefulClose,
            ScenarioStep::ExpectExitCode { value: 0 },
        ],
    }];
    Ok(launch)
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
                true,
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
