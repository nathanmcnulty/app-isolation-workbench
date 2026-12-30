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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_artifact_input: Option<WsbStagedAuxiliaryInput>,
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
        )?;
        match (
            self.compiled
                .operator_artifact
                .as_ref()
                .and_then(|contract| contract.input.as_ref()),
            &self.staged_artifact_input,
        ) {
            (None, None) => {}
            (Some(expected), Some(staged))
                if staged.staged_payload.sha256 == expected.sha256
                    && staged.staged_payload.size_bytes == expected.size_bytes
                    && staged.staged_payload.version.is_none()
                    && staged.staged_payload.signature_status == ReadinessState::Unknown
                    && normalized_windows_path(&staged.staged_payload.canonical_path)
                        == format!(
                            "{}\\{}",
                            normalized_windows_path(&workspace.tools.final_path),
                            aiw_provider_wsb::OPERATOR_ARTIFACT_INPUT_FILE
                        )
                    && normalized_windows_path(&staged.staged_identity.final_path)
                        == normalized_windows_path(&staged.staged_payload.canonical_path)
                    && staged.staged_identity.volume_serial_number
                        == workspace.tools.volume_serial_number => {}
            _ => {
                return Err(WsbPreparationError::Contract(
                    "portable operator staged file differs from the reviewed input contract".into(),
                ));
            }
        }
        Ok(())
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
        let mut material =
            serde_json::json!({"scenarioId":self.scenario_id,"compiled":self.compiled});
        if let Some(staged) = &self.staged_artifact_input {
            material["stagedArtifactInput"] = serde_json::to_value(staged)
                .map_err(|error| WsbPreparationError::Contract(error.to_string()))?;
        }
        canonical_hash(&material)
    }
}
#[cfg(windows)]
pub struct WsbPortableOperatorPreparationInput<'a> {
    pub source: ApplicationAssessmentPreparationSource<'a>,
    pub scenario_id: &'a str,
    pub artifact_input: Option<&'a Path>,
}

/// The same host-created protected auxiliary file authority used by MSI
/// binary operator checks. Keep both exact native handles through preparation,
/// execution and retained Repeat/report verification.
#[cfg(windows)]
pub(crate) fn open_staged_operator_artifact_input(
    workspace: &aiw_windows_platform::HeldRunWorkspace,
    operator: &WsbPortableOperatorSession,
) -> Result<
    Option<(
        aiw_windows_platform::BoundWorkspaceFile,
        aiw_windows_platform::HeldApplicationFile,
    )>,
    WsbPreparationError,
> {
    operator.validate(workspace.evidence())?;
    let Some(staged) = &operator.staged_artifact_input else {
        return Ok(None);
    };
    let file = workspace
        .reopen_tools_file_readonly(aiw_provider_wsb::OPERATOR_ARTIFACT_INPUT_FILE)
        .map_err(|e| WsbPreparationError::Workspace(e.to_string()))?;
    let observed = aiw_windows_platform::HeldApplicationFile::open_bounded(
        file.final_path(),
        aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES,
    )
    .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
    if file.identity() != &staged.staged_identity
        || observed.observation().identity != staged.staged_identity
        || observed.observation().sha256 != staged.staged_payload.sha256
        || observed.observation().size_bytes != staged.staged_payload.size_bytes
    {
        return Err(WsbPreparationError::Contract(
            "retained portable operator input identity or content drifted".into(),
        ));
    }
    Ok(Some((file, observed)))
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
    source.require_operator_architecture(&compiled)?;
    let held_artifact_input = input
        .artifact_input
        .map(|path| open_auxiliary_input(path, true))
        .transpose()?;
    match (
        compiled
            .operator_artifact
            .as_ref()
            .and_then(|contract| contract.input.as_ref()),
        &held_artifact_input,
    ) {
        (None, None) => {}
        (Some(expected), Some(actual))
            if actual.observation().sha256 == expected.sha256
                && actual.observation().size_bytes == expected.size_bytes => {}
        _ => {
            return Err(WsbPreparationError::Contract(
                "selected operator input differs from the reviewed hash or size".into(),
            ));
        }
    }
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
        let staged_artifact_input = held_artifact_input
            .as_ref()
            .map(|file| {
                stage_auxiliary_input(
                    file,
                    &workspace,
                    aiw_provider_wsb::OPERATOR_ARTIFACT_INPUT_FILE,
                    true,
                )
            })
            .transpose()?;
        let session = WsbPortableOperatorSession {
            scenario_id: input.scenario_id.into(),
            intake_receipt_sha256: intake_receipt
                .wire_sha256()
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?,
            intake_receipt,
            compiled,
            staged_artifact_input,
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
        custody.require_operator_architecture(&session.compiled)?;
        let staged_input = open_staged_operator_artifact_input(&workspace, &session)?;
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
        if let Some(input) = &held_artifact_input {
            input
                .revalidate()
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        }
        if let Some((file, observed)) = &staged_input {
            file.revalidate().map_err(native_error)?;
            observed
                .revalidate()
                .map_err(|e| WsbPreparationError::Contract(e.to_string()))?;
        }
        require_operator_tools(
            &workspace.tools_path(),
            artifacts
                .receipt
                .portable_operator_session
                .as_ref()
                .ok_or_else(|| {
                    WsbPreparationError::Contract("operator preparation absent".into())
                })?,
        )?;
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

#[cfg(windows)]
pub(super) fn require_operator_tools(
    path: &Path,
    session: &WsbPortableOperatorSession,
) -> Result<(), WsbPreparationError> {
    let mut expected = vec![GUEST_AGENT_FILE.into()];
    if session.staged_artifact_input.is_some() {
        expected.push(aiw_provider_wsb::OPERATOR_ARTIFACT_INPUT_FILE.into());
    }
    application_assessment::require_exact_names(path, expected)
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
    let mut trust_deltas = vec![
        aiw_orchestrator::portable_operator_trust_delta(session.compiled.is_restricted()).into(),
        TRUST_DELTA_MAPPINGS.into(),
    ];
    if session.compiled.operator_artifact.is_some() {
        trust_deltas.push(aiw_orchestrator::PORTABLE_OPERATOR_ARTIFACT_TRUST_DELTA.into());
    }
    if session.compiled.state_scope.is_some() {
        trust_deltas.push(aiw_orchestrator::PORTABLE_OPERATOR_STATE_TRUST_DELTA.into());
    }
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
                measured_file_check: session.compiled.operator_artifact.is_some(),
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
        trust_deltas,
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
    additional_roots: &[&str],
) -> Result<(), WsbPreparationError> {
    let mut names = vec![
        "output",
        "plan.json",
        "tools",
        "wsb-plan.json",
        APPLICATION_INTAKE_LEAF,
    ];
    names.extend_from_slice(additional_roots);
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
