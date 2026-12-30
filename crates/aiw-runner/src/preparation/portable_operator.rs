use super::application_assessment::{
    APPLICATION_INTAKE_LEAF, AssessmentIntakeReceipt, validate_intake,
};
use super::*;
use aiw_provider_wsb::operator_execution::{
    OPERATOR_SESSION_REQUEST_PATH, OPERATOR_SESSION_RESULT_PATH,
};
use aiw_provider_wsb::operator_session::{CompiledOperatorSession, compile_operator_session};

pub const PORTABLE_OPERATOR_PREPARATION_SCHEMA: &str =
    "aiw.dev/wsb-preparation/portable-operator-session/v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WsbPortableOperatorSession {
    pub scenario_id: String,
    pub compiled: CompiledOperatorSession,
    pub intake_receipt: AssessmentIntakeReceipt,
    pub intake_receipt_sha256: String,
}
impl WsbPortableOperatorSession {
    pub(crate) fn validate(
        &self,
        workspace: &WorkspaceBindingEvidence,
    ) -> Result<(), WsbPreparationError> {
        self.compiled
            .validate()
            .map_err(|e| WsbPreparationError::Contract(format!("{e:?}")))?;
        validate_intake(
            &self.intake_receipt,
            &self.intake_receipt_sha256,
            workspace,
            self.compiled.standalone_exe,
            &self.compiled.portable_manifest_sha256,
            &self.compiled.portable_entries,
            self.compiled.portable_total_size_bytes,
        )
    }
    pub(crate) fn validate_project(&self, project: &Project) -> Result<(), WsbPreparationError> {
        let manifest = match &self.intake_receipt {
            AssessmentIntakeReceipt::Portable(v) => v.source_manifest.clone(),
            AssessmentIntakeReceipt::Exe(v) => {
                aiw_provider_wsb::assessment::assessment_exe_manifest(&v.sha256, v.size_bytes)
            }
        };
        let expected = compile_operator_session(project, &self.scenario_id, &manifest)
            .map_err(|e| WsbPreparationError::Contract(format!("{e:?}")))?;
        if expected != self.compiled {
            return Err(WsbPreparationError::Contract(
                "operator session differs from reviewed project and intake".into(),
            ));
        }
        Ok(())
    }
    pub(crate) fn session_sha256(&self) -> Result<String, WsbPreparationError> {
        canonical_hash(&serde_json::json!({"scenarioId":self.scenario_id,"compiled":self.compiled}))
    }
}
#[cfg(windows)]
pub struct WsbPortableOperatorPreparationInput<'a> {
    pub source: ApplicationAssessmentPreparationSource<'a>,
    pub scenario_id: &'a str,
}
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub fn prepare_windows_sandbox_portable_operator_session(
    workspace_parent: &Path,
    run_id: &str,
    project: &Project,
    agent_source: &Path,
    agent_sha256: &str,
    created_at: &str,
    input: WsbPortableOperatorPreparationInput<'_>,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    use aiw_windows_platform::HeldRunWorkspace;
    let native_error =
        |e: aiw_windows_platform::WorkspaceError| WsbPreparationError::Workspace(e.to_string());
    validate_request_contract(run_id, project, created_at)?;
    let source = application_assessment::open_assessment_source(project, input.source)?;
    let compiled = compile_operator_session(project, input.scenario_id, &source.manifest())
        .map_err(|e| WsbPreparationError::Contract(format!("{e:?}")))?;
    let mut agent = open_guest_agent_source(agent_source, agent_sha256)?;
    let identity = NativePreparationProviderInspector
        .static_identity()
        .map_err(WsbPreparationError::Readiness)?;
    let trusted = require_static_identity(&identity)?;
    let protocol = aiw_probe::WindowsSandboxCliAdapter::from_version(&identity.package.version)
        .map_err(|e| WsbPreparationError::Readiness(e.into()))?
        .protocol();
    let workspace = HeldRunWorkspace::create(workspace_parent, run_id).map_err(native_error)?;
    let preserved = workspace.root_path().to_owned();
    let result = (|| {
        let (writer, agent_identity) = stage_guest_agent(&mut agent, &workspace)?;
        drop(writer);
        let intake_receipt = source.import(workspace.root_path())?;
        let session = WsbPortableOperatorSession {
            scenario_id: input.scenario_id.into(),
            intake_receipt_sha256: hex::encode(Sha256::digest(
                serde_json::to_vec(&intake_receipt)
                    .map_err(|e| WsbPreparationError::Contract(e.to_string()))?,
            )),
            intake_receipt,
            compiled,
        };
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
        session.validate(workspace.evidence())?;
        session.validate_project(project)?;
        artifacts.receipt.schema_version = PORTABLE_OPERATOR_PREPARATION_SCHEMA.into();
        artifacts.wsb_plan = fixed_operator_wsb_plan(workspace.evidence(), &session);
        artifacts.receipt.wsb_plan_sha256 = canonical_hash(&artifacts.wsb_plan)?;
        let custody = application_assessment::HeldAssessmentIntake::open(&session.intake_receipt)?;
        artifacts.receipt.portable_operator_session = Some(session);
        artifacts.run_plan = expected_operator_run_plan(&artifacts.receipt)?;
        artifacts.receipt.run_plan_sha256 = artifacts
            .run_plan
            .hash()
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        artifacts.validate()?;
        let staged = stage_bundle(&workspace, &artifacts)?;
        source.revalidate()?;
        custody.revalidate()?;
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
pub(crate) fn fixed_operator_wsb_plan(
    workspace: &WorkspaceBindingEvidence,
    session: &WsbPortableOperatorSession,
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
                host_folder: provider_path(&session.intake_receipt.mapped_directory().final_path),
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
            request: Some(OPERATOR_SESSION_REQUEST_PATH.into()),
            output: OPERATOR_SESSION_RESULT_PATH.into(),
        },
        memory_mb: Some(2048),
    }
}
pub(super) fn expected_operator_run_plan(
    receipt: &WsbPreparationReceipt,
) -> Result<RunPlan, WsbPreparationError> {
    let session = receipt
        .portable_operator_session
        .as_ref()
        .ok_or_else(|| WsbPreparationError::Contract("operator preparation absent".into()))?;
    RunPlan::new(
        &receipt.run_id,
        &receipt.project_id,
        &receipt.project_revision_sha256,
        RunLifecycleKind::Assessment,
        &receipt.created_at,
        vec![
            PlannedAction::AssessHost,
            PlannedAction::PrepareWorkspace,
            PlannedAction::ExecuteWindowsSandboxPortableOperatorSession {
                classic_app_container: session.compiled.is_restricted(),
                provider_protocol: receipt.provider_protocol.clone(),
                sandbox_plan_sha256: receipt.wsb_plan_sha256.clone(),
                provider_sha256: receipt.provider.sha256.clone(),
                guest_agent_sha256: receipt.guest_agent.sha256.clone(),
                workspace: Box::new(receipt.workspace.clone()),
                workspace_identity_sha256: receipt.workspace_identity_sha256.clone(),
                intake_receipt_sha256: session.intake_receipt_sha256.clone(),
                source_manifest_sha256: session.compiled.portable_manifest_sha256.clone(),
                session_sha256: session.session_sha256()?,
            },
            PlannedAction::CollectEvidence,
        ],
        vec![
            aiw_orchestrator::portable_operator_trust_delta(session.compiled.is_restricted())
                .into(),
            TRUST_DELTA_MAPPINGS.into(),
        ],
    )
    .map_err(|e| WsbPreparationError::Contract(e.to_string()))
}
pub(crate) fn validate_operator_artifacts(
    artifacts: &PreparedWsbArtifacts,
) -> Result<(), WsbPreparationError> {
    let session = artifacts
        .receipt
        .portable_operator_session
        .as_ref()
        .ok_or_else(|| WsbPreparationError::Contract("operator preparation absent".into()))?;
    session.validate(&artifacts.receipt.workspace)?;
    let expected = fixed_operator_wsb_plan(&artifacts.receipt.workspace, session);
    validate_plan(&expected).map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    if artifacts.wsb_plan != expected
        || canonical_hash(&expected)? != artifacts.receipt.wsb_plan_sha256
        || expected_operator_run_plan(&artifacts.receipt)? != artifacts.run_plan
        || artifacts
            .run_plan
            .hash()
            .map_err(|e| WsbPreparationError::Contract(e.to_string()))?
            != artifacts.receipt.run_plan_sha256
    {
        return Err(WsbPreparationError::Contract(
            "operator plans differ from protected preparation".into(),
        ));
    }
    Ok(())
}
#[cfg(windows)]
pub(super) fn require_operator_workspace(
    root: &Path,
    state: PreparationWorkspaceState,
) -> Result<(), WsbPreparationError> {
    let mut names = vec![
        "output",
        "plan.json",
        "tools",
        "wsb-plan.json",
        APPLICATION_INTAKE_LEAF,
    ];
    if matches!(
        state,
        PreparationWorkspaceState::Prepared
            | PreparationWorkspaceState::Imported
            | PreparationWorkspaceState::Revoking
    ) {
        names.push("preparation.json");
    }
    if matches!(
        state,
        PreparationWorkspaceState::Imported | PreparationWorkspaceState::Revoking
    ) {
        names.push("runs");
    }
    application_assessment::require_exact_names(
        root,
        names.into_iter().map(str::to_owned).collect(),
    )
}
