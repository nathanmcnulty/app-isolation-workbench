use super::application_assessment::{
    AssessmentIntakeReceipt, validate_intake_with_download_policy,
};
use super::exe_capture_intake::WsbExeCaptureStagedPayload;
use super::*;
use aiw_provider_wsb::exe_install_capture::{
    CompiledExeInstallCapture, EXE_INSTALL_CAPTURE_REQUEST_PATH, EXE_INSTALL_CAPTURE_RESULT_PATH,
    ExeInstallCaptureScope, InstalledExeOperatorContract, compile_exe_install_capture_with_state,
};

pub const EXE_INSTALL_LOCATION_DISCOVERY_PREPARATION_SCHEMA: &str =
    "aiw.dev/wsb-preparation/exe-install-capture/v6";
pub const MACHINE_MIXED_INSTALLED_EXE_OPERATOR_PREPARATION_SCHEMA: &str =
    "aiw.dev/wsb-preparation/exe-install-capture/v7";
pub const CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_PREPARATION_SCHEMA: &str =
    "aiw.dev/wsb-preparation/exe-install-capture/v8";
pub const MACHINE_X86_EXE_INSTALL_CAPTURE_PREPARATION_SCHEMA: &str =
    "aiw.dev/wsb-preparation/exe-install-capture/v5";
pub const EXE_INSTALL_CAPTURE_PREPARATION_SCHEMA: &str =
    "aiw.dev/wsb-preparation/exe-install-capture/v1";
pub const CURRENT_USER_INSTALLED_EXE_OPERATOR_PREPARATION_SCHEMA: &str =
    "aiw.dev/wsb-preparation/exe-install-capture/v4";
pub const INSTALLED_EXE_OPERATOR_PREPARATION_SCHEMA: &str =
    "aiw.dev/wsb-preparation/exe-install-capture/v3";
pub const CURRENT_USER_EXE_INSTALL_CAPTURE_PREPARATION_SCHEMA: &str =
    "aiw.dev/wsb-preparation/exe-install-capture/v2";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WsbExeInstallCapture {
    pub scenario_id: String,
    pub compiled: CompiledExeInstallCapture,
    pub intake_receipt: AssessmentIntakeReceipt,
    pub intake_receipt_sha256: String,
    pub staged: WsbExeCaptureStagedPayload,
}

impl WsbExeInstallCapture {
    pub(crate) fn preparation_schema(&self) -> &'static str {
        if self.compiled.scope.is_location_discovery() {
            EXE_INSTALL_LOCATION_DISCOVERY_PREPARATION_SCHEMA
        } else if self.compiled.is_current_user_mixed_installed_operator() {
            CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_PREPARATION_SCHEMA
        } else if self.compiled.is_machine_mixed_installed_operator() {
            MACHINE_MIXED_INSTALLED_EXE_OPERATOR_PREPARATION_SCHEMA
        } else if self.compiled.scope.allows_mixed_pe() {
            MACHINE_X86_EXE_INSTALL_CAPTURE_PREPARATION_SCHEMA
        } else if self.compiled.is_current_user_installed_operator() {
            CURRENT_USER_INSTALLED_EXE_OPERATOR_PREPARATION_SCHEMA
        } else if self.compiled.is_installed_operator() {
            INSTALLED_EXE_OPERATOR_PREPARATION_SCHEMA
        } else if self.compiled.scope.is_current_user() {
            CURRENT_USER_EXE_INSTALL_CAPTURE_PREPARATION_SCHEMA
        } else {
            EXE_INSTALL_CAPTURE_PREPARATION_SCHEMA
        }
    }
    pub(crate) fn start_schema(&self) -> &'static str {
        if self.compiled.scope.is_location_discovery() {
            "aiw.dev/wsb-exe-install-capture-start/v6"
        } else if self.compiled.is_current_user_mixed_installed_operator() {
            "aiw.dev/wsb-exe-install-capture-start/v8"
        } else if self.compiled.is_machine_mixed_installed_operator() {
            "aiw.dev/wsb-exe-install-capture-start/v7"
        } else if self.compiled.scope.allows_mixed_pe() {
            "aiw.dev/wsb-exe-install-capture-start/v5"
        } else if self.compiled.is_current_user_installed_operator() {
            "aiw.dev/wsb-exe-install-capture-start/v4"
        } else if self.compiled.is_installed_operator() {
            "aiw.dev/wsb-exe-install-capture-start/v3"
        } else if self.compiled.scope.is_current_user() {
            "aiw.dev/wsb-exe-install-capture-start/v2"
        } else {
            "aiw.dev/wsb-exe-install-capture-start/v1"
        }
    }
    pub(crate) fn import_schema(&self) -> &'static str {
        if self.compiled.scope.is_location_discovery() {
            aiw_orchestrator::WSB_EXE_INSTALL_LOCATION_DISCOVERY_IMPORT_SCHEMA
        } else if self.compiled.is_current_user_mixed_installed_operator() {
            aiw_orchestrator::WSB_CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_IMPORT_SCHEMA
        } else if self.compiled.is_machine_mixed_installed_operator() {
            aiw_orchestrator::WSB_MACHINE_MIXED_INSTALLED_EXE_OPERATOR_IMPORT_SCHEMA
        } else if self.compiled.scope.allows_mixed_pe() {
            aiw_orchestrator::WSB_MACHINE_X86_EXE_INSTALL_CAPTURE_IMPORT_SCHEMA
        } else if self.compiled.is_current_user_installed_operator() {
            aiw_orchestrator::WSB_CURRENT_USER_INSTALLED_EXE_OPERATOR_IMPORT_SCHEMA
        } else if self.compiled.is_installed_operator() {
            aiw_orchestrator::WSB_INSTALLED_EXE_OPERATOR_IMPORT_SCHEMA
        } else if self.compiled.scope.is_current_user() {
            aiw_orchestrator::WSB_CURRENT_USER_EXE_INSTALL_CAPTURE_IMPORT_SCHEMA
        } else {
            aiw_orchestrator::WSB_EXE_INSTALL_CAPTURE_IMPORT_SCHEMA
        }
    }
    pub(crate) fn validate(
        &self,
        workspace: &WorkspaceBindingEvidence,
    ) -> Result<(), WsbPreparationError> {
        self.compiled
            .validate()
            .map_err(WsbPreparationError::Contract)?;
        let AssessmentIntakeReceipt::Exe(intake) = &self.intake_receipt else {
            return Err(WsbPreparationError::Contract(
                "Installer capture requires one reviewed EXE.".into(),
            ));
        };
        if self.scenario_id != self.compiled.scenario_id
            || intake.sha256 != self.compiled.installer_sha256
            || intake.size_bytes != self.compiled.installer_size_bytes
        {
            return Err(WsbPreparationError::Contract(
                "Installer bytes or scenario differ from capture review.".into(),
            ));
        }
        let manifest = aiw_provider_wsb::assessment::assessment_exe_manifest(
            &self.compiled.installer_sha256,
            self.compiled.installer_size_bytes,
        );
        validate_intake_with_download_policy(
            &self.intake_receipt,
            &self.intake_receipt_sha256,
            workspace,
            true,
            &manifest.manifest_sha256,
            &manifest.entries,
            manifest.total_size_bytes,
            true,
        )?;
        self.staged.validate(workspace, intake)
    }

    pub(crate) fn validate_project(&self, project: &Project) -> Result<(), WsbPreparationError> {
        let expected = compile_exe_install_capture_with_state(
            project,
            &self.scenario_id,
            self.compiled.installer_size_bytes,
            &self.compiled.root_relative_path,
            self.compiled.timeout_seconds,
            self.compiled.scope,
            self.compiled.operator.clone(),
            self.compiled.installation_state_scope.clone(),
        )
        .map_err(WsbPreparationError::Contract)?;
        if self.compiled != expected {
            return Err(WsbPreparationError::Contract(
                "Installer capture differs from reviewed project, arguments or subtree.".into(),
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn open_intake(
        &self,
        workspace: &aiw_windows_platform::HeldRunWorkspace,
    ) -> Result<exe_capture_intake::HeldExeCaptureIntake, WsbPreparationError> {
        self.validate(workspace.evidence())?;
        let AssessmentIntakeReceipt::Exe(receipt) = &self.intake_receipt else {
            return Err(WsbPreparationError::Contract(
                "installer capture intake missing".into(),
            ));
        };
        let intake =
            exe_capture_intake::HeldExeCaptureIntake::open(workspace, receipt, &self.staged)?;
        if self.compiled.scope.allows_mixed_pe() {
            intake
                .verify_execution_architecture(self.compiled.installer_execution_architecture())?;
        }
        Ok(intake)
    }

    pub(crate) fn capture_sha256(&self) -> Result<String, WsbPreparationError> {
        canonical_hash(&(&self.compiled, &self.staged))
    }
}

#[cfg(windows)]
pub struct WsbExeInstallCapturePreparationInput<'a> {
    pub source: &'a Path,
    pub scenario_id: &'a str,
    pub root_relative_path: &'a str,
    pub timeout_seconds: u32,
    pub scope: ExeInstallCaptureScope,
    pub installation_state_scope: Option<aiw_schema::OperatorStateScope>,
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub fn prepare_windows_sandbox_exe_install_capture(
    workspace_parent: &Path,
    run_id: &str,
    project: &Project,
    agent_source: &Path,
    agent_sha256: &str,
    created_at: &str,
    input: WsbExeInstallCapturePreparationInput<'_>,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    prepare_windows_sandbox_exe_install_capture_operation(
        workspace_parent,
        run_id,
        project,
        agent_source,
        agent_sha256,
        created_at,
        input,
        None,
    )
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_windows_sandbox_exe_install_capture_operation(
    workspace_parent: &Path,
    run_id: &str,
    project: &Project,
    agent_source: &Path,
    agent_sha256: &str,
    created_at: &str,
    input: WsbExeInstallCapturePreparationInput<'_>,
    operator: Option<InstalledExeOperatorContract>,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    use aiw_windows_platform::HeldRunWorkspace;
    validate_request_contract(run_id, project, created_at)?;
    let source = exe_capture_intake::hold_exe_install_capture_source(input.source)?;
    let observed = source.observation();
    let compiled = compile_exe_install_capture_with_state(
        project,
        input.scenario_id,
        observed.size_bytes,
        input.root_relative_path,
        input.timeout_seconds,
        input.scope,
        operator,
        input.installation_state_scope,
    )
    .map_err(WsbPreparationError::Contract)?;
    if observed.sha256 != compiled.installer_sha256
        || observed.size_bytes != compiled.installer_size_bytes
    {
        return Err(WsbPreparationError::Contract(
            "Selected installer differs from reviewed EXE.".into(),
        ));
    }
    if compiled.scope.allows_mixed_pe()
        && source
            .execution_architecture()
            .map_err(WsbPreparationError::Contract)?
            != compiled.installer_execution_architecture()
    {
        return Err(WsbPreparationError::Contract(
            "Measured installer PE architecture differs from reviewed installer.".into(),
        ));
    }
    let mut agent = open_guest_agent_source(agent_source, agent_sha256)?;
    let identity = NativePreparationProviderInspector
        .static_identity()
        .map_err(WsbPreparationError::Readiness)?;
    let trusted = require_static_identity(&identity)?;
    let protocol = aiw_probe::WindowsSandboxCliAdapter::from_version(&identity.package.version)
        .map_err(|e| WsbPreparationError::Readiness(e.into()))?
        .protocol();
    let workspace = HeldRunWorkspace::create(workspace_parent, run_id)
        .map_err(|e| WsbPreparationError::Workspace(e.to_string()))?;
    let preserved = workspace.root_path().to_owned();
    let result = (|| {
        let (writer, agent_identity) = stage_guest_agent(&mut agent, &workspace)?;
        drop(writer);
        let imported = exe_capture_intake::import_installer(&workspace, &source)?;
        let (staged, custody) = exe_capture_intake::stage_installer(&workspace, &imported)?;
        let intake_receipt = AssessmentIntakeReceipt::Exe(Box::new(imported));
        let capture = WsbExeInstallCapture {
            scenario_id: input.scenario_id.into(),
            intake_receipt_sha256: intake_receipt
                .wire_sha256()
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?,
            intake_receipt,
            compiled,
            staged,
        };
        capture.validate(workspace.evidence())?;
        if capture.compiled.scope.allows_mixed_pe() {
            custody.verify_execution_architecture(
                capture.compiled.installer_execution_architecture(),
            )?;
        }
        capture.validate_project(project)?;
        let mut artifacts = build_preparation_identity(
            run_id,
            project,
            workspace.evidence(),
            &agent_identity,
            created_at,
            trusted,
            &identity.schema_version,
            Some(&identity.os_version),
            &protocol,
            true,
        )?;
        artifacts.receipt.schema_version = capture.preparation_schema().into();
        artifacts.wsb_plan = fixed_exe_install_capture_wsb_plan(workspace.evidence(), &capture);
        artifacts.receipt.wsb_plan_sha256 = canonical_hash(&artifacts.wsb_plan)?;
        artifacts.receipt.exe_install_capture = Some(capture);
        artifacts.run_plan = expected_exe_install_capture_run_plan(&artifacts.receipt)?;
        artifacts.receipt.run_plan_sha256 = artifacts
            .run_plan
            .hash()
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        artifacts.validate()?;
        let staged = stage_bundle(&workspace, &artifacts)?;
        source
            .revalidate()
            .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
        custody.revalidate()?;
        application_assessment::require_application_tools(&workspace.tools_path())?;
        complete_bundle(&workspace, &artifacts, staged)?;
        Ok(artifacts)
    })();
    result.map_err(
        |error: WsbPreparationError| WsbPreparationError::WorkspacePreserved {
            workspace_path: provider_path(&preserved.to_string_lossy()),
            detail: error.to_string(),
        },
    )
}

pub(crate) fn fixed_exe_install_capture_wsb_plan(
    workspace: &WorkspaceBindingEvidence,
    capture: &WsbExeInstallCapture,
) -> WindowsSandboxPlan {
    WindowsSandboxPlan {
        schema_version: WINDOWS_SANDBOX_PLAN_SCHEMA_VERSION.into(),
        workspace_root: provider_path(&workspace.root.final_path),
        mappings: vec![
            MappedFolder {
                purpose: MappingPurpose::Tools,
                host_folder: provider_path(&workspace.tools.final_path),
                sandbox_folder: GUEST_TOOLS.into(),
            },
            MappedFolder {
                purpose: MappingPurpose::Input,
                host_folder: provider_path(&capture.staged.directory.final_path),
                sandbox_folder: r"C:\AIW\Input\App".into(),
            },
            MappedFolder {
                purpose: MappingPurpose::Output,
                host_folder: provider_path(&workspace.output.final_path),
                sandbox_folder: GUEST_OUTPUT.into(),
            },
        ],
        probe: GoldenProbe {
            executable: GUEST_AGENT.into(),
            request: Some(EXE_INSTALL_CAPTURE_REQUEST_PATH.into()),
            output: EXE_INSTALL_CAPTURE_RESULT_PATH.into(),
        },
        memory_mb: Some(2048),
    }
}

pub(super) fn expected_exe_install_capture_run_plan(
    receipt: &WsbPreparationReceipt,
) -> Result<RunPlan, WsbPreparationError> {
    let capture = receipt.exe_install_capture.as_ref().ok_or_else(|| {
        WsbPreparationError::Contract("Installer capture preparation absent.".into())
    })?;
    RunPlan::new(
        &receipt.run_id,
        &receipt.project_id,
        &receipt.project_revision_sha256,
        RunLifecycleKind::Assessment,
        &receipt.created_at,
        vec![
            PlannedAction::AssessHost,
            PlannedAction::PrepareWorkspace,
            PlannedAction::ExecuteWindowsSandboxExeInstallCapture {
                current_user: capture.compiled.scope.is_current_user(),
                machine_x86: capture.compiled.scope.is_machine_x86(),
                current_user_mixed_pe: capture.compiled.scope.is_current_user_mixed_pe(),
                location_discovery: capture.compiled.scope.is_location_discovery(),
                installed_operator: capture.compiled.is_installed_operator(),
                provider_protocol: receipt.provider_protocol.clone(),
                sandbox_plan_sha256: receipt.wsb_plan_sha256.clone(),
                provider_sha256: receipt.provider.sha256.clone(),
                guest_agent_sha256: receipt.guest_agent.sha256.clone(),
                workspace: Box::new(receipt.workspace.clone()),
                workspace_identity_sha256: receipt.workspace_identity_sha256.clone(),
                intake_receipt_sha256: capture.intake_receipt_sha256.clone(),
                capture_sha256: capture.capture_sha256()?,
            },
            PlannedAction::CollectEvidence,
        ],
        vec![
            aiw_orchestrator::exe_install_capture_operation_trust_delta(
                capture.compiled.scope.is_current_user(),
                capture.compiled.is_installed_operator(),
                capture.compiled.scope.is_machine_x86(),
                capture.compiled.scope.is_current_user_mixed_pe(),
                capture.compiled.scope.is_location_discovery(),
            )
            .into(),
            TRUST_DELTA_MAPPINGS.into(),
        ],
    )
    .map_err(|e| WsbPreparationError::Contract(e.to_string()))
}

pub(crate) fn validate_exe_install_capture_artifacts(
    artifacts: &PreparedWsbArtifacts,
) -> Result<(), WsbPreparationError> {
    let capture = artifacts
        .receipt
        .exe_install_capture
        .as_ref()
        .ok_or_else(|| {
            WsbPreparationError::Contract("Installer capture preparation absent.".into())
        })?;
    capture.validate(&artifacts.receipt.workspace)?;
    let expected = fixed_exe_install_capture_wsb_plan(&artifacts.receipt.workspace, capture);
    validate_plan(&expected).map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    if artifacts.wsb_plan != expected
        || canonical_hash(&expected)? != artifacts.receipt.wsb_plan_sha256
        || expected_exe_install_capture_run_plan(&artifacts.receipt)? != artifacts.run_plan
        || artifacts
            .run_plan
            .hash()
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?
            != artifacts.receipt.run_plan_sha256
    {
        return Err(WsbPreparationError::Contract(
            "Installer capture plans differ from protected preparation.".into(),
        ));
    }
    Ok(())
}
