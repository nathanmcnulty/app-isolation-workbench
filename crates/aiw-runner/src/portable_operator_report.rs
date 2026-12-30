//! Read-only receipt-bound portable operator report. This is not signed collector evidence.
use super::*;
use aiw_provider_wsb::{
    WindowsSandboxCompletionVerification,
    operator_execution::{
        OperatorSessionGuestRequest, OperatorSessionObservation, verify_operator_session_evidence,
    },
};
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WsbPortableOperatorSessionReport {
    pub schema_version: String,
    pub run_id: String,
    pub project_revision_sha256: String,
    pub source_manifest_sha256: String,
    pub semantic_sha256: String,
    pub requested_executable: String,
    pub requested_task: String,
    pub requested_use_seconds: u32,
    pub requested_window_wait_seconds: u32,
    pub evidence_status: String,
    pub recorded_cleanup_verified: Option<bool>,
    pub recorded_outcome: Option<RunOutcome>,
    pub receipt_sha256: Option<String>,
    pub evidence_root_hash: Option<String>,
    pub observation: Option<OperatorSessionObservation>,
    pub gaps: Vec<String>,
}
pub(crate) fn configure_completion(expectation: &mut WindowsSandboxCompletionExpectation) {
    expectation.artifacts[0].path = "operator-session-result.json".into();
    expectation.artifacts[0].role = aiw_evidence::ArtifactRole::ScenarioResults;
    expectation.artifacts[0].maximum_bytes = 64 * 1024;
}
pub(crate) fn verify_operator_output(
    output: &Path,
    request: &OperatorSessionGuestRequest,
    verified: &WindowsSandboxCompletionVerification,
) -> Result<Box<OperatorSessionObservation>, RunnerError> {
    let observed: OperatorSessionObservation =
        read_bounded_json(&output.join("operator-session-result.json"), 64 * 1024)?;
    let bytes = read_bounded_bytes(&output.join("evidence.jsonl"), 1024 * 1024)?;
    verify_operator_session_evidence(&bytes, &verified.evidence_root_hash, request, &observed)
        .map_err(RunnerError::Receipt)?;
    if verified.successful != observed.passed() {
        return Err(RunnerError::Receipt(
            "operator session completion disagrees with observed facts".into(),
        ));
    }
    Ok(Box::new(observed))
}
#[cfg(windows)]
pub(crate) fn hold_operator_output(
    output: &Path,
) -> Result<Vec<aiw_windows_platform::HeldApplicationFile>, RunnerError> {
    [
        ("completion.json", 1024 * 1024),
        ("operator-session-result.json", 64 * 1024),
        ("evidence.jsonl", 1024 * 1024),
    ]
    .into_iter()
    .map(|(leaf, bound)| {
        aiw_windows_platform::HeldApplicationFile::open_bounded(&output.join(leaf), bound)
            .map_err(|_| RunnerError::Drift)
    })
    .collect()
}
#[cfg(windows)]
pub fn report_windows_sandbox_portable_operator_session(
    root: &Path,
    run_id: &str,
    project: &Project,
    expected_agent: &str,
) -> Result<WsbPortableOperatorSessionReport, RunnerError> {
    let layout = RunLayout::new(root, run_id).map_err(journal_error)?;
    let before = layout.retained_snapshot().map_err(journal_error)?;
    let (_, receipt) =
        preparation::open_preparation_receipt(root).map_err(|_| RunnerError::Drift)?;
    let held = aiw_windows_platform::HeldRunWorkspace::reopen_bound(&receipt.workspace)
        .map_err(|_| RunnerError::Drift)?;
    if !same_windows_path(
        root.canonicalize().map_err(|_| RunnerError::Drift)?,
        held.root_path(),
    ) {
        return Err(RunnerError::Drift);
    }
    let receipt_file = preparation::hold_matching_preparation_receipt(&held, &receipt)
        .map_err(|_| RunnerError::Drift)?;
    let files = ["plan.json", "wsb-plan.json"]
        .into_iter()
        .map(|leaf| {
            held.reopen_root_file_readonly(leaf)
                .map_err(|_| RunnerError::Drift)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let artifacts = PreparedWsbArtifacts {
        receipt,
        run_plan: read_bounded_json(&root.join("plan.json"), 2 * 1024 * 1024)?,
        wsb_plan: read_bounded_json(&root.join("wsb-plan.json"), 2 * 1024 * 1024)?,
    };
    artifacts
        .validate()
        .map_err(|e| RunnerError::Preparation(e.to_string()))?;
    let operator = artifacts
        .receipt
        .portable_operator_session
        .as_ref()
        .ok_or(RunnerError::ApprovalBinding)?;
    operator
        .validate_project(project)
        .map_err(|e| RunnerError::Preparation(e.to_string()))?;
    let import: WsbPlanningImportReceipt = read_bounded_json(
        &layout.run_dir().join("wsb-planning-import.json"),
        1024 * 1024,
    )?;
    if before.plan != artifacts.run_plan
        || artifacts.receipt.run_id != run_id
        || artifacts.receipt.guest_agent.sha256 != expected_agent
        || artifacts.receipt.project_revision_sha256
            != project_revision_hash(project).map_err(journal_error)?
        || import.preparation_receipt_sha256 != canonical_hash(&artifacts.receipt)?
    {
        return Err(RunnerError::ApprovalBinding);
    }
    let content =
        preparation::application_assessment::HeldAssessmentIntake::open(&operator.intake_receipt)
            .map_err(|_| RunnerError::Drift)?;
    let agent_file = held
        .reopen_tools_file_readonly("aiw-guest-agent.exe")
        .map_err(|_| RunnerError::Drift)?;
    let agent = aiw_windows_platform::HeldApplicationFile::open(agent_file.final_path())
        .map_err(|_| RunnerError::Drift)?;
    if agent.observation().identity != *agent_file.identity()
        || agent.observation().sha256 != expected_agent
        || agent.observation().size_bytes != artifacts.receipt.guest_agent.size_bytes
    {
        return Err(RunnerError::Drift);
    }
    let request = OperatorSessionGuestRequest::new(
        run_id,
        &deterministic_sandbox_id(run_id),
        &render_config(&artifacts.wsb_plan)
            .map_err(|_| RunnerError::Drift)?
            .sha256,
        expected_agent,
        &artifacts.receipt.project_revision_sha256,
        operator.compiled.clone(),
    )
    .map_err(RunnerError::Receipt)?;
    let inspection = session::inspect_for_recovery(&layout)?;
    let mut cleanup = None;
    if let Some(transaction) = &inspection.transaction {
        let recovery = transaction.recovery.as_ref().ok_or(RunnerError::Drift)?;
        if before.approval.is_none()
            || transaction.descriptor_sha256.is_some()
            || transaction.run_id != run_id
            || transaction.plan_hash != before.plan.hash().map_err(journal_error)?
            || transaction.project_revision_hash != request.project_revision_sha256
            || transaction.provider_sha256 != artifacts.receipt.provider.sha256
            || transaction.workspace_identity_sha256 != artifacts.receipt.workspace_identity_sha256
            || transaction.session_id != request.sandbox_id
            || transaction.config_sha256 != request.config_sha256
            || transaction.request_sha256 != request.request_sha256
            || recovery.workspace != artifacts.receipt.workspace
            || recovery.provider_protocol != artifacts.receipt.provider_protocol
            || recovery.request_relative_path != "operator-session-request.json"
        {
            return Err(RunnerError::Drift);
        }
        if !inspection.pending_present()
            && transaction.current_state() == SessionTransactionState::CleanupVerified
            && start_settled(transaction)
            && !recovery_request_present(&held.tools_path().join("operator-session-request.json"))?
            && !recovery_request_present(
                &held
                    .tools_path()
                    .join("operator-session-request.json.pending"),
            )?
        {
            cleanup = Some(true);
        }
    }
    let terminal = if let aiw_orchestrator::RecoveryStatus::Terminal { result, .. } = &before.status
    {
        if result.cleanup_complete && cleanup != Some(true) {
            return Err(RunnerError::Drift);
        }
        if !result.cleanup_complete {
            cleanup = None;
        }
        Some(result)
    } else {
        None
    };
    let scenario = project
        .scenarios
        .iter()
        .find(|s| s.id == operator.scenario_id)
        .ok_or(RunnerError::ApprovalBinding)?;
    let mut report=WsbPortableOperatorSessionReport{
        schema_version:"aiw.dev/wsb-portable-operator-session-report/v1".into(),
        run_id:run_id.into(),project_revision_sha256:request.project_revision_sha256.clone(),
        semantic_sha256:request.session.semantic_sha256.clone(),source_manifest_sha256:request.session.portable_manifest_sha256.clone(),
        requested_executable:request.session.path.clone(),requested_task:scenario.description.clone(),requested_use_seconds:request.session.operator_session_seconds,requested_window_wait_seconds:request.session.window_wait_seconds,
        evidence_status:if inspection.transaction.is_some(){"incompletePublication".into()}else{"notRun".into()},
        recorded_cleanup_verified:cleanup,recorded_outcome:terminal.map(|r|r.outcome),
        receipt_sha256:None,evidence_root_hash:None,observation:None,
        gaps:vec!["Receipt-bound interactive observation, not authenticated signedCollector evidence. Operator task completion, effective isolation and general compatibility are not independently measured.".into(),
            "Sandbox cleanup is historical and does not inspect the current provider.".into()],
    };
    if let Some(result) = terminal.filter(|r| r.cleanup_complete && r.evidence_root.is_some()) {
        let output = held.output_path();
        let custody = hold_operator_output(&output)?;
        let mut expectation = completion_expectation(
            run_id,
            &request.sandbox_id,
            &request.config_sha256,
            expected_agent,
            &request.request_sha256,
        );
        configure_completion(&mut expectation);
        let verified = verify_completion_receipt(&output, &expectation)
            .map_err(|e| RunnerError::Receipt(e.to_string()))?;
        let observed = verify_operator_output(&output, &request, &verified)?;
        if result.evidence_root.as_deref() != Some(verified.evidence_root_hash.as_str())
            || result.outcome
                != (if observed.passed() {
                    RunOutcome::InsufficientEvidence
                } else {
                    RunOutcome::Failed
                })
        {
            return Err(RunnerError::Drift);
        }
        report.evidence_status = "receiptBound".into();
        report.receipt_sha256 = Some(verified.receipt_sha256);
        report.evidence_root_hash = Some(verified.evidence_root_hash);
        report.observation = Some(*observed);
        for file in custody {
            file.revalidate().map_err(|_| RunnerError::Drift)?;
        }
    }
    content.revalidate().map_err(|_| RunnerError::Drift)?;
    agent_file.revalidate().map_err(|_| RunnerError::Drift)?;
    agent.revalidate().map_err(|_| RunnerError::Drift)?;
    for file in std::iter::once(&receipt_file).chain(&files) {
        file.revalidate().map_err(|_| RunnerError::Drift)?;
    }
    held.revalidate().map_err(|_| RunnerError::Drift)?;
    if layout.retained_snapshot().map_err(journal_error)? != before
        || session::inspect_for_recovery(&layout)? != inspection
    {
        return Err(RunnerError::Drift);
    }
    Ok(report)
}
