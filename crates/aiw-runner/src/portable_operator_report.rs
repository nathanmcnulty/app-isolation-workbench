//! Read-only receipt-bound portable operator report. This is not signed collector evidence.
use super::*;
use aiw_provider_wsb::{
    WindowsSandboxCompletionVerification,
    assessment::AssessmentMode,
    operator_execution::{
        OperatorSessionGuestRequest, OperatorSessionObservation, operator_result_max_bytes,
        verify_operator_session_evidence,
    },
};
fn ordinary_mode(mode: &AssessmentMode) -> bool {
    *mode == AssessmentMode::Ordinary
}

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
    #[serde(skip_serializing_if = "ordinary_mode")]
    pub requested_mode: AssessmentMode,
    #[serde(
        skip_serializing_if = "aiw_provider_wsb::operator_session::is_default_operator_architecture"
    )]
    pub requested_architecture: aiw_schema::ApplicationArchitecture,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_artifact: Option<aiw_schema::OperatorArtifactContract>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_state_scope: Option<aiw_schema::OperatorStateScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_changes: Option<aiw_provider_wsb::OperatorStateChanges>,
    pub evidence_status: String,
    pub recorded_cleanup_verified: Option<bool>,
    pub recorded_outcome: Option<RunOutcome>,
    pub receipt_sha256: Option<String>,
    pub evidence_root_hash: Option<String>,
    pub observation: Option<OperatorSessionObservation>,
    pub gaps: Vec<String>,
}

/// Read-only inputs to the existing retained operator verifier.
#[cfg(windows)]
#[derive(Clone, Copy)]
pub struct WsbPortableOperatorReportInput<'a> {
    pub root: &'a Path,
    pub run_id: &'a str,
    pub project: &'a Project,
    pub expected_agent: &'a str,
}

/// Reviewed repeat inputs valid while the original protected intake and agent
/// are held. Only the requested boundary differs; no approval is carried over.
#[cfg(windows)]
pub struct WsbPortableOperatorRepeat {
    pub project: Project,
    pub scenario_id: String,
    pub source: PathBuf,
    pub guest_agent: PathBuf,
    pub guest_agent_sha256: String,
    pub source_manifest_sha256: String,
    pub mode: AssessmentMode,
    pub artifact_input: Option<PathBuf>,
}

/// The exact retained application snapshot, not the operator's input,
/// reference, output, or a new execution authorization.
#[cfg(windows)]
pub struct WsbPortableOperatorPackageSource {
    pub source: PathBuf,
    pub manifest: aiw_probe::PortableContentManifest,
    pub standalone_exe: bool,
    pub executable: String,
    /// From the retained compiled selection and independently held executable.
    pub architecture: aiw_schema::ApplicationArchitecture,
    pub mode: AssessmentMode,
    pub run_id: String,
    pub project_revision_sha256: String,
    pub receipt_sha256: Option<String>,
}

/// Verified retained saved-file task. The only transferable file is the
/// explicitly reviewed staged input, held by the original report verifier.
/// Reference and matched output files are never supplied to the callback.
#[cfg(windows)]
pub struct WsbPortableSavedTask<'a> {
    pub source: WsbPortableOperatorPackageSource,
    pub evidence_root_hash: String,
    pub task: String,
    pub timeout_seconds: u32,
    pub window_wait_seconds: u32,
    pub artifact: aiw_schema::OperatorArtifactContract,
    pub input: Option<&'a aiw_windows_platform::HeldApplicationFile>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WsbPortableOperatorComparison {
    pub ordinary: WsbPortableOperatorSessionReport,
    pub restricted: WsbPortableOperatorSessionReport,
    pub comparable: bool,
    pub context_gaps: Vec<String>,
    pub interpretation: String,
    pub limitation: String,
}
pub(crate) fn configure_completion(
    expectation: &mut WindowsSandboxCompletionExpectation,
    session: &aiw_provider_wsb::operator_session::CompiledOperatorSession,
) {
    expectation.artifacts[0].path = "operator-session-result.json".into();
    expectation.artifacts[0].role = aiw_evidence::ArtifactRole::ScenarioResults;
    expectation.artifacts[0].maximum_bytes = operator_result_max_bytes(session);
}

/// An operator may close normally but fail the measured file check. A failed
/// observation has no mismatched payload publication. Select the exact closed
/// receipt inventory from the held typed observation, then verify its evidence
/// and expected bytes independently before accepting it.
pub(crate) fn verify_operator_completion(
    output: &Path,
    expectation: &WindowsSandboxCompletionExpectation,
    request: &OperatorSessionGuestRequest,
) -> Result<WindowsSandboxCompletionVerification, RunnerError> {
    let mut expectation = expectation.clone();
    if operator_matched_artifact(output, &request.session)?.is_some() {
        expectation.artifacts.push(CompletionArtifactExpectation {
            path: aiw_provider_wsb::OPERATOR_ARTIFACT_OUTPUT_FILE.into(),
            role: aiw_evidence::ArtifactRole::ScenarioResults,
            sensitivity: aiw_evidence::DataSensitivity::Internal,
            media_type: "application/octet-stream".into(),
            maximum_bytes: aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES,
        });
    }
    verify_completion_receipt(output, &expectation).map_err(|e| RunnerError::Receipt(e.to_string()))
}

fn operator_matched_artifact(
    output: &Path,
    session: &aiw_provider_wsb::operator_session::CompiledOperatorSession,
) -> Result<Option<aiw_schema::OperatorArtifactContract>, RunnerError> {
    let observed: OperatorSessionObservation = read_bounded_json(
        &output.join("operator-session-result.json"),
        operator_result_max_bytes(session),
    )?;
    if observed.operator_artifact.as_ref().is_some_and(|matched| {
        session.operator_artifact.as_ref() != Some(matched) || !observed.passed()
    }) {
        return Err(RunnerError::Receipt(
            "operator file result differs from the approved contract or full successful observation".into(),
        ));
    }
    Ok(observed.operator_artifact)
}
pub(crate) fn verify_operator_output(
    output: &Path,
    request: &OperatorSessionGuestRequest,
    verified: &WindowsSandboxCompletionVerification,
) -> Result<Box<OperatorSessionObservation>, RunnerError> {
    let observed: OperatorSessionObservation = read_bounded_json(
        &output.join("operator-session-result.json"),
        operator_result_max_bytes(&request.session),
    )?;
    let bytes = read_bounded_bytes(&output.join("evidence.jsonl"), 1024 * 1024)?;
    verify_operator_session_evidence(&bytes, &verified.evidence_root_hash, request, &observed)
        .map_err(RunnerError::Receipt)?;
    if let Some(matched) = &observed.operator_artifact {
        let bytes = read_bounded_bytes(
            &output.join(aiw_provider_wsb::OPERATOR_ARTIFACT_OUTPUT_FILE),
            aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES,
        )?;
        operator_artifact::verify_bytes(&bytes, &matched.output)?;
    }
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
    session: &aiw_provider_wsb::operator_session::CompiledOperatorSession,
) -> Result<Vec<aiw_windows_platform::HeldApplicationFile>, RunnerError> {
    let mut held = [
        ("completion.json", 1024 * 1024),
        (
            "operator-session-result.json",
            operator_result_max_bytes(session),
        ),
        ("evidence.jsonl", 1024 * 1024),
    ]
    .into_iter()
    .map(|(leaf, bound)| {
        aiw_windows_platform::HeldApplicationFile::open_bounded(&output.join(leaf), bound)
            .map_err(|_| RunnerError::Drift)
    })
    .collect::<Result<Vec<_>, _>>()?;
    // The result is already held above. A reported matching artifact MUST
    // be present and held before any receipt validation; do not select a
    // roster by an existence probe that could race later publication.
    if operator_matched_artifact(output, session)?.is_some() {
        let path = output.join(aiw_provider_wsb::OPERATOR_ARTIFACT_OUTPUT_FILE);
        held.push(
            aiw_windows_platform::HeldApplicationFile::open_bounded(
                &path,
                aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES,
            )
            .map_err(|_| RunnerError::Drift)?,
        );
    }
    Ok(held)
}
#[cfg(windows)]
pub fn report_windows_sandbox_portable_operator_session(
    root: &Path,
    run_id: &str,
    project: &Project,
    expected_agent: &str,
) -> Result<WsbPortableOperatorSessionReport, RunnerError> {
    with_bound_operator_report(
        root,
        run_id,
        project,
        expected_agent,
        false,
        |report, _, _, _, _| report,
    )
}

// Keep the existing verifier as the single authority: the repeat callback
// may prepare a new independent plan while source and agent are held, and
// comparison reads the same independently checked retained observations.
#[cfg(windows)]
fn with_bound_operator_report<T>(
    root: &Path,
    run_id: &str,
    project: &Project,
    expected_agent: &str,
    revalidate_after_use: bool,
    use_report: impl FnOnce(
        WsbPortableOperatorSessionReport,
        &WsbPortableOperatorSession,
        &Path,
        &WsbPreparationReceipt,
        Option<&aiw_windows_platform::HeldApplicationFile>,
    ) -> T,
) -> Result<T, RunnerError> {
    let retained = crate::retained_interactive::RetainedInteractiveRun::open(
        root,
        run_id,
        project,
        expected_agent,
    )?;
    let artifacts = &retained.artifacts;
    let held = &retained.held;
    let operator = artifacts
        .receipt
        .portable_operator_session
        .as_ref()
        .ok_or(RunnerError::ApprovalBinding)?;
    operator
        .validate_project(project)
        .map_err(|e| RunnerError::Preparation(e.to_string()))?;
    let content =
        preparation::application_assessment::HeldAssessmentIntake::open(&operator.intake_receipt)
            .map_err(|_| RunnerError::Drift)?;
    if operator.compiled.architecture == aiw_schema::ApplicationArchitecture::X86 {
        content
            .require_operator_architecture(&operator.compiled)
            .map_err(|_| RunnerError::Drift)?;
    }
    let artifact_input =
        preparation::portable_operator::open_staged_operator_artifact_input(held, operator)
            .map_err(|_| RunnerError::Drift)?;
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
    let (cleanup, terminal) = retained.terminal(
        &request.sandbox_id,
        &request.config_sha256,
        &request.request_sha256,
        "operator-session-request.json",
    )?;
    let scenario = project
        .scenarios
        .iter()
        .find(|s| s.id == operator.scenario_id)
        .ok_or(RunnerError::ApprovalBinding)?;
    let mut report=WsbPortableOperatorSessionReport{
        schema_version:match (operator.compiled.architecture == aiw_schema::ApplicationArchitecture::X86,operator.compiled.is_restricted(),operator.compiled.operator_artifact.is_some(),operator.compiled.state_scope.is_some()) {
            (true,_,_,_) => "aiw.dev/wsb-portable-operator-session-report/v7",
            (false,false,_,true) => "aiw.dev/wsb-portable-operator-session-report/v5",
            (false,true,_,true) => "aiw.dev/wsb-portable-operator-session-report/v6",
            (false,false,false,false) => "aiw.dev/wsb-portable-operator-session-report/v1",
            (false,true,false,false) => "aiw.dev/wsb-portable-operator-session-report/v2",
            (false,false,true,false) => "aiw.dev/wsb-portable-operator-session-report/v3",
            (false,true,true,false) => "aiw.dev/wsb-portable-operator-session-report/v4",
        }.into(),
        run_id:run_id.into(),project_revision_sha256:request.project_revision_sha256.clone(),
        semantic_sha256:request.session.semantic_sha256.clone(),source_manifest_sha256:request.session.portable_manifest_sha256.clone(),
        requested_executable:request.session.path.clone(),requested_task:scenario.description.clone(),requested_use_seconds:request.session.operator_session_seconds,requested_window_wait_seconds:request.session.window_wait_seconds,requested_mode:operator.compiled.mode,requested_architecture:operator.compiled.architecture,requested_artifact:operator.compiled.operator_artifact.clone(),
        requested_state_scope:operator.compiled.state_scope.clone(),state_changes:None,
        evidence_status:if retained.has_transaction(){"incompletePublication".into()}else{"notRun".into()},
        recorded_cleanup_verified:cleanup,recorded_outcome:terminal.map(|r|r.outcome),
        receipt_sha256:None,evidence_root_hash:None,observation:None,
        gaps:vec!["Receipt-bound interactive observation, not authenticated signedCollector evidence. Operator task completion, effective isolation and general compatibility are not independently measured.".into(),
            "Sandbox cleanup is historical and does not inspect the current provider.".into()],
    };
    if report.requested_state_scope.is_some() {
        report.gaps.push("State observation compares two bounded snapshots of only the reviewed guest-user subtrees. Incomplete roots/views and unreached phases cannot establish no change; snapshot changes do not prove application attribution or effective isolation.".into());
    }
    let mut output_custody = Vec::new();
    if let Some(result) = terminal.filter(|r| r.cleanup_complete && r.evidence_root.is_some()) {
        let output = held.output_path();
        let custody = hold_operator_output(&output, &request.session)?;
        let mut expectation = completion_expectation(
            run_id,
            &request.sandbox_id,
            &request.config_sha256,
            expected_agent,
            &request.request_sha256,
        );
        configure_completion(&mut expectation, &request.session);
        let verified = verify_operator_completion(&output, &expectation, &request)?;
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
        report.state_changes = observed
            .state
            .as_ref()
            .map(|state| state.changes())
            .transpose()
            .map_err(RunnerError::Receipt)?
            .flatten();
        report.observation = Some(*observed);
        output_custody = custody;
    }
    let revalidate = || -> Result<(), RunnerError> {
        for file in &output_custody {
            file.revalidate().map_err(|_| RunnerError::Drift)?;
        }
        content.revalidate().map_err(|_| RunnerError::Drift)?;
        if let Some((file, observed)) = &artifact_input {
            file.revalidate().map_err(|_| RunnerError::Drift)?;
            observed.revalidate().map_err(|_| RunnerError::Drift)?;
        }
        retained.revalidate()?;
        Ok(())
    };
    revalidate()?;
    let result = use_report(
        report,
        operator,
        retained.agent_file.final_path(),
        &artifacts.receipt,
        artifact_input.as_ref().map(|(_, file)| file),
    );
    if revalidate_after_use {
        revalidate()?;
    }
    Ok(result)
}

#[cfg(any(windows, test))]
pub(crate) fn opposite_operator_project(
    project: &Project,
    mode: AssessmentMode,
) -> Result<Project, RunnerError> {
    use aiw_schema::{CandidateConfiguration, CandidateType, NetworkIntent};
    let mut opposite = project.clone();
    let [candidate] = opposite.candidates.as_mut_slice() else {
        return Err(RunnerError::ApprovalBinding);
    };
    match mode {
        AssessmentMode::Ordinary => {
            candidate.candidate_type = CandidateType::ClassicAppContainer;
            candidate.config = CandidateConfiguration::ClassicAppContainer {
                network: NetworkIntent::Blocked,
            };
        }
        AssessmentMode::ClassicAppContainer => {
            candidate.candidate_type = CandidateType::UnpackagedBaseline;
            candidate.config = CandidateConfiguration::Baseline;
        }
    }
    Ok(opposite)
}

#[cfg(windows)]
fn retained_operator_manifest(
    operator: &WsbPortableOperatorSession,
) -> aiw_probe::PortableContentManifest {
    use preparation::application_assessment::AssessmentIntakeReceipt;
    match &operator.intake_receipt {
        AssessmentIntakeReceipt::Portable(receipt) => receipt.source_manifest.clone(),
        AssessmentIntakeReceipt::Exe(receipt) => {
            aiw_provider_wsb::assessment::assessment_exe_manifest(
                &receipt.sha256,
                receipt.size_bytes,
            )
        }
    }
}

#[cfg(windows)]
fn retained_operator_source(operator: &WsbPortableOperatorSession) -> PathBuf {
    use preparation::application_assessment::AssessmentIntakeReceipt;
    PathBuf::from(match &operator.intake_receipt {
        AssessmentIntakeReceipt::Portable(receipt) => &receipt.payload_directory.final_path,
        AssessmentIntakeReceipt::Exe(receipt) => &receipt.payload.final_path,
    })
}

/// One projection for the verified packaging source and saved-task handoff.
/// The selected executable remains a no-argument x64/x86 package entry.
#[cfg(windows)]
fn retained_operator_package_source(
    report: &WsbPortableOperatorSessionReport,
    operator: &WsbPortableOperatorSession,
) -> Result<WsbPortableOperatorPackageSource, RunnerError> {
    if !matches!(
        operator.compiled.architecture,
        aiw_schema::ApplicationArchitecture::X64 | aiw_schema::ApplicationArchitecture::X86
    ) {
        return Err(RunnerError::Preparation(
            "Unsigned MSIX packaging requires a supported reviewed x64 or x86 executable".into(),
        ));
    }
    if !operator.compiled.arguments.is_empty() {
        return Err(RunnerError::Preparation(
            "Unsigned MSIX currently supports a reviewed no-argument executable; this session used arguments".into(),
        ));
    }
    Ok(WsbPortableOperatorPackageSource {
        source: retained_operator_source(operator),
        manifest: retained_operator_manifest(operator),
        standalone_exe: operator.compiled.standalone_exe,
        executable: operator.compiled.path.clone(),
        architecture: operator.compiled.architecture,
        mode: operator.compiled.mode,
        run_id: report.run_id.clone(),
        project_revision_sha256: report.project_revision_sha256.clone(),
        receipt_sha256: report.receipt_sha256.clone(),
    })
}

/// Open an existing settled result and expose only its held application
/// input while the exact retained source/plan/agent/report leases remain live.
/// Its requested mode is a packaging suggestion, not proof of package
/// runtime compatibility. A failed completed assessment remains useful.
#[cfg(windows)]
pub fn with_verified_portable_operator_package_source<T>(
    root: &Path,
    run_id: &str,
    project: &Project,
    expected_agent: &str,
    use_source: impl FnOnce(WsbPortableOperatorPackageSource) -> T,
) -> Result<T, RunnerError> {
    with_bound_operator_report(
        root,
        run_id,
        project,
        expected_agent,
        true,
        |report, operator, _, _, _| {
            if report.recorded_outcome.is_none()
                || report.recorded_cleanup_verified != Some(true)
                || report.evidence_status == "notRun"
            {
                return Err(RunnerError::Receipt(
                    "Packaging requires a settled retained attempt with verified historical Sandbox cleanup".into(),
                ));
            }
            Ok(use_source(retained_operator_package_source(
                &report, operator,
            )?))
        },
    )?
}

/// Reuse one settled, verified saved-file task in a separate signed-package
/// review. Neither the prior output nor the reference is copied, and the
/// callback receives no authority to start the new test.
#[cfg(windows)]
pub fn with_verified_portable_saved_task<T>(
    root: &Path,
    run_id: &str,
    project: &Project,
    expected_agent: &str,
    expected_receipt: &str,
    expected_evidence_root: &str,
    use_task: impl FnOnce(WsbPortableSavedTask<'_>) -> T,
) -> Result<T, RunnerError> {
    with_bound_operator_report(
        root,
        run_id,
        project,
        expected_agent,
        true,
        |report, operator, _, _, input| {
            let artifact =
                verified_saved_task_contract(&report, expected_receipt, expected_evidence_root)?
                    .clone();
            if operator.compiled.operator_artifact.as_ref() != Some(&artifact) {
                return Err(RunnerError::ApprovalBinding);
            }
            if !saved_task_input_matches(
                &artifact,
                input.map(|file| {
                    (
                        file.observation().sha256.as_str(),
                        file.observation().size_bytes,
                    )
                }),
            ) {
                return Err(RunnerError::Drift);
            }
            Ok(use_task(WsbPortableSavedTask {
                source: retained_operator_package_source(&report, operator)?,
                evidence_root_hash: report
                    .evidence_root_hash
                    .ok_or(RunnerError::ApprovalBinding)?,
                task: report.requested_task,
                timeout_seconds: report.requested_use_seconds,
                window_wait_seconds: report.requested_window_wait_seconds,
                artifact,
                input,
            }))
        },
    )?
}

#[cfg(any(windows, test))]
fn saved_task_input_matches(
    contract: &aiw_schema::OperatorArtifactContract,
    observed: Option<(&str, u64)>,
) -> bool {
    match (&contract.input, observed) {
        (None, None) => true,
        (Some(expected), Some((sha256, size_bytes))) => {
            expected.sha256 == sha256 && expected.size_bytes == size_bytes
        }
        _ => false,
    }
}

#[cfg(any(windows, test))]
fn verified_saved_task_contract<'a>(
    report: &'a WsbPortableOperatorSessionReport,
    expected_receipt: &str,
    expected_evidence_root: &str,
) -> Result<&'a aiw_schema::OperatorArtifactContract, RunnerError> {
    if !complete_operator_observation(report)
        || report.recorded_outcome != Some(RunOutcome::InsufficientEvidence)
        || report.receipt_sha256.as_deref() != Some(expected_receipt)
        || report.evidence_root_hash.as_deref() != Some(expected_evidence_root)
    {
        return Err(RunnerError::ApprovalBinding);
    }
    let contract = report
        .requested_artifact
        .as_ref()
        .filter(|contract| contract.valid())
        .ok_or_else(|| {
            RunnerError::Receipt("The retained result has no verified saved-file contract.".into())
        })?;
    if report
        .observation
        .as_ref()
        .and_then(|observed| observed.operator_artifact.as_ref())
        != Some(contract)
    {
        return Err(RunnerError::ApprovalBinding);
    }
    Ok(contract)
}

/// Prepare the other mode from the exact retained source and agent, not from
/// the original path or an editable UI selection. The callback must only
/// prepare the new plan; Review, approval and Start remain independent.
#[cfg(windows)]
pub fn with_verified_portable_operator_repeat<T>(
    root: &Path,
    run_id: &str,
    project: &Project,
    expected_agent: &str,
    use_repeat: impl FnOnce(WsbPortableOperatorRepeat) -> T,
) -> Result<T, RunnerError> {
    with_bound_operator_report(
        root,
        run_id,
        project,
        expected_agent,
        true,
        |report, operator, agent, _, _| {
            if report.recorded_outcome.is_none() || report.recorded_cleanup_verified != Some(true) {
                return Err(RunnerError::Receipt(
                "Repeat requires a settled retained attempt and verified historical Sandbox cleanup".into(),
            ));
            }
            let project = opposite_operator_project(project, operator.compiled.mode)?;
            let compiled = aiw_provider_wsb::operator_session::compile_operator_session(
                &project,
                &operator.scenario_id,
                &retained_operator_manifest(operator),
            )
            .map_err(|e| RunnerError::Preparation(format!("{e:?}")))?;
            if compiled.mode == operator.compiled.mode {
                return Err(RunnerError::ApprovalBinding);
            }
            Ok(use_repeat(WsbPortableOperatorRepeat {
                project,
                scenario_id: operator.scenario_id.clone(),
                source: retained_operator_source(operator),
                guest_agent: agent.to_path_buf(),
                guest_agent_sha256: expected_agent.to_owned(),
                source_manifest_sha256: compiled.portable_manifest_sha256.clone(),
                mode: compiled.mode,
                artifact_input: operator
                    .staged_artifact_input
                    .as_ref()
                    .map(|input| PathBuf::from(&input.staged_payload.canonical_path)),
            }))
        },
    )?
}

#[cfg(any(windows, test))]
fn receipt_bound_operator_cleanup(report: &WsbPortableOperatorSessionReport) -> bool {
    report.evidence_status == "receiptBound"
        && report.recorded_cleanup_verified == Some(true)
        && matches!(
            report.recorded_outcome,
            Some(RunOutcome::InsufficientEvidence | RunOutcome::Failed)
        )
        && report.receipt_sha256.is_some()
        && report.evidence_root_hash.is_some()
}

#[cfg(any(windows, test))]
fn complete_operator_observation(report: &WsbPortableOperatorSessionReport) -> bool {
    receipt_bound_operator_cleanup(report)
        && report.observation.as_ref().is_some_and(|o| o.passed())
}

// The existing receipt verifier validates the actual process and profile token
// before an observation can reach this classification. A failed window/close
// check can still be compared if that root and all cleanup were measured.
#[cfg(any(windows, test))]
fn comparable_operator_observations(
    ordinary: &WsbPortableOperatorSessionReport,
    restricted: &WsbPortableOperatorSessionReport,
    context_gaps: &[String],
) -> bool {
    context_gaps.is_empty()
        && ordinary.requested_mode == AssessmentMode::Ordinary
        && restricted.requested_mode == AssessmentMode::ClassicAppContainer
        && complete_operator_observation(ordinary)
        && receipt_bound_operator_cleanup(restricted)
        && restricted.observation.as_ref().is_some_and(|o| {
            o.source_staged
                && o.process.is_some()
                && o.profile_sid.is_some()
                && o.job_empty == Some(true)
                && o.profile_cleanup == Some(true)
                && o.account_cleanup.environment_destroyed == Some(true)
                && o.account_cleanup.profile_unloaded == Some(true)
                && o.account_cleanup.account_deleted == Some(true)
                && o.account_cleanup.errors.is_empty()
        })
}

#[cfg(any(windows, test))]
fn operator_comparison_context_gaps(
    left_provider: &str,
    right_provider: &str,
    left_os: Option<&aiw_probe::WindowsVersionObservation>,
    right_os: Option<&aiw_probe::WindowsVersionObservation>,
) -> Vec<String> {
    let mut gaps = Vec::new();
    if left_provider != right_provider {
        gaps.push("Recorded Sandbox provider SHA-256 differs between attempts.".into());
    }
    match (left_os, right_os) {
        (Some(left), Some(right)) if left == right => {}
        (Some(_), Some(_)) => {
            gaps.push("Recorded host Windows version differs between attempts.".into())
        }
        _ => gaps.push("Recorded host Windows version is missing for one or both attempts.".into()),
    }
    gaps
}

#[cfg(any(windows, test))]
pub(crate) fn same_operator_comparison_contract(
    expected_other: &aiw_provider_wsb::operator_session::CompiledOperatorSession,
    actual_other: &aiw_provider_wsb::operator_session::CompiledOperatorSession,
    left_task: &str,
    right_task: &str,
    left_agent: &str,
    right_agent: &str,
) -> bool {
    expected_other == actual_other && left_task == right_task && left_agent == right_agent
}

#[cfg(windows)]
pub fn compare_windows_sandbox_portable_operator_sessions(
    left: WsbPortableOperatorReportInput<'_>,
    right: WsbPortableOperatorReportInput<'_>,
) -> Result<WsbPortableOperatorComparison, RunnerError> {
    with_bound_operator_report(
        left.root,
        left.run_id,
        left.project,
        left.expected_agent,
        true,
        |left_report, left_operator, _, left_receipt, _| {
            with_bound_operator_report(
                right.root,
                right.run_id,
                right.project,
                right.expected_agent,
                false,
                |right_report, right_operator, _, right_receipt, _| {
                    let opposite =
                        opposite_operator_project(left.project, left_operator.compiled.mode)?;
                    let alternate = aiw_provider_wsb::operator_session::compile_operator_session(
                        &opposite,
                        &left_operator.scenario_id,
                        &retained_operator_manifest(left_operator),
                    )
                    .map_err(|e| RunnerError::Preparation(format!("{e:?}")))?;
                    if left_operator.compiled.mode == right_operator.compiled.mode
                        || !same_operator_comparison_contract(
                            &alternate,
                            &right_operator.compiled,
                            &left_report.requested_task,
                            &right_report.requested_task,
                            left.expected_agent,
                            right.expected_agent,
                        )
                    {
                        return Err(RunnerError::Receipt(
                    "Comparison requires opposite modes with the same reviewed source, executable, arguments, task, time bounds, optional file contract and state scope, and guest-agent SHA-256".into(),
                ));
                    }
                    let (ordinary, restricted) = if left_operator.compiled.is_restricted() {
                        (right_report, left_report)
                    } else {
                        (left_report, right_report)
                    };
                    let context_gaps = operator_comparison_context_gaps(
                        &left_receipt.provider.sha256,
                        &right_receipt.provider.sha256,
                        left_receipt.host_os_version.as_ref(),
                        right_receipt.host_os_version.as_ref(),
                    );
                    let comparable =
                        comparable_operator_observations(&ordinary, &restricted, &context_gaps);
                    let interpretation = match (
                        complete_operator_observation(&ordinary),
                        complete_operator_observation(&restricted),
                        comparable,
                    ) {
                        (_, _, _) if !context_gaps.is_empty() => {
                            "Recorded worker context differs or was not measured; these observations are not a mode comparison."
                        }
                        (true, true, true) => {
                            if ordinary.requested_artifact.is_some() {
                                "Both modes produced complete reviewed runtime and cleanup observations and the same expected file bytes."
                            } else {
                                "Both modes produced complete reviewed launch, window, natural exit and cleanup observations."
                            }
                        }
                        (false, _, _) => {
                            "The ordinary baseline did not produce complete successful runtime observations. This does not establish an isolation failure."
                        }
                        (true, false, true) => {
                            if ordinary.requested_artifact.is_some() {
                                "Ordinary baseline completed; the restricted root and cleanup were measured, but its reviewed runtime or file check did not complete successfully. Inspect the separately retained facts and diagnostics."
                            } else {
                                "Ordinary baseline completed; the restricted root and cleanup were measured, but its window or natural exit check did not complete successfully. Inspect the separately retained facts and diagnostics."
                            }
                        }
                        (true, _, false) => {
                            "Ordinary baseline completed; the restricted attempt lacks complete successful runtime observations. Inspect the separately retained facts and diagnostics."
                        }
                    };
                    let limitation = if ordinary.requested_artifact.is_some() {
                        "Only a receipt-bound matching output establishes the reviewed file check. Other task details, general compatibility and isolation effectiveness remain unmeasured."
                    } else {
                        "The operator task was requested, not independently measured. The two runtime observations do not establish general compatibility, isolation effectiveness or a broad denial guarantee."
                    };
                    Ok(WsbPortableOperatorComparison {
                        ordinary,
                        restricted,
                        comparable,
                        context_gaps,
                        interpretation: interpretation.into(),
                        limitation: limitation.into(),
                    })
                },
            )?
        },
    )?
}

#[cfg(test)]
pub(crate) mod comparison_tests {
    use super::*;
    use aiw_provider_wsb::operator_execution::{
        OPERATOR_SESSION_OBSERVATION_SCHEMA, OperatorProcessObservation,
        RESTRICTED_OPERATOR_SESSION_OBSERVATION_SCHEMA,
    };
    use aiw_token::{ElevationType, IntegrityEvidence, IntegrityLevel, TokenEvidence, TokenType};

    fn retained(mode: AssessmentMode) -> WsbPortableOperatorSessionReport {
        let restricted = mode == AssessmentMode::ClassicAppContainer;
        let sid = "S-1-15-2-1-2-3-4-5-6-7";
        let user = "S-1-5-21-1-2-3-1001";
        let (level, rid) = if restricted {
            (IntegrityLevel::Low, 4096)
        } else {
            (IntegrityLevel::Medium, 8192)
        };
        let token = TokenEvidence {
            schema_version: aiw_token::TOKEN_EVIDENCE_SCHEMA_VERSION.into(),
            process_id: 42,
            token_type: TokenType::Primary,
            impersonation_level: None,
            is_app_container: restricted,
            app_container_sid: restricted.then(|| sid.into()),
            user_sid: user.into(),
            integrity: IntegrityEvidence {
                sid: format!("S-1-16-{rid}"),
                rid,
                level,
            },
            elevation_type: ElevationType::Default,
            is_elevated: false,
            capabilities: vec![],
            restricted_sid_count: 0,
        };
        let observation = OperatorSessionObservation {
            schema_version: if restricted {
                RESTRICTED_OPERATOR_SESSION_OBSERVATION_SCHEMA
            } else {
                OPERATOR_SESSION_OBSERVATION_SCHEMA
            }
            .into(),
            request_sha256: "a".repeat(64),
            source_manifest_sha256: "b".repeat(64),
            semantic_sha256: "c".repeat(64),
            operator_profile: None,
            source_staged: true,
            agent_session_id: Some(1),
            standard_context: Some(aiw_provider_wsb::StandardUserRuntimeContext {
                user_sid: user.into(),
                profile_path: aiw_provider_wsb::STANDARD_USER_PROFILE_PATH.into(),
                roaming_app_data: r"C:\Users\AiwStandardUser\AppData\Roaming".into(),
                local_app_data: r"C:\Users\AiwStandardUser\AppData\Local".into(),
                administrators_enabled: false,
            }),
            process: Some(OperatorProcessObservation {
                process_id: 42,
                creation_time_100ns: "123456".into(),
                process_session_id: 1,
                token_session_id: 1,
                image_sha256: "d".repeat(64),
                image_size_bytes: 3,
                token,
                administrator_group_present: restricted.then_some(false),
                wow64_architecture: None,
            }),
            window_observed: true,
            exit_code: Some(0),
            job_empty: Some(true),
            account_cleanup: aiw_provider_wsb::assessment_observation::AssessmentAccountCleanup {
                environment_destroyed: Some(true),
                profile_unloaded: Some(true),
                account_deleted: Some(true),
                errors: vec![],
            },
            profile_sid: restricted.then(|| sid.into()),
            profile_cleanup: restricted.then_some(true),
            operator_artifact: None,
            sampled_job_members: None,
            state: None,
            error: None,
        };
        WsbPortableOperatorSessionReport {
            schema_version: "synthetic-report".into(),
            run_id: "synthetic-run".into(),
            project_revision_sha256: "e".repeat(64),
            source_manifest_sha256: observation.source_manifest_sha256.clone(),
            semantic_sha256: observation.semantic_sha256.clone(),
            requested_executable: "tool.exe".into(),
            requested_task: "Open and close the application".into(),
            requested_use_seconds: 120,
            requested_window_wait_seconds: 30,
            requested_mode: mode,
            requested_architecture: aiw_schema::ApplicationArchitecture::X64,
            requested_artifact: None,
            requested_state_scope: None,
            state_changes: None,
            evidence_status: "receiptBound".into(),
            recorded_cleanup_verified: Some(true),
            recorded_outcome: Some(RunOutcome::InsufficientEvidence),
            receipt_sha256: Some("f".repeat(64)),
            evidence_root_hash: Some("1".repeat(64)),
            observation: Some(observation),
            gaps: vec![],
        }
    }

    #[test]
    fn retained_saved_task_requires_exact_settled_receipt_and_reviewed_input_only() {
        use aiw_provider_wsb::operator_execution::{
            OPERATOR_ARTIFACT_SESSION_OBSERVATION_SCHEMA,
            RESTRICTED_OPERATOR_ARTIFACT_SESSION_OBSERVATION_SCHEMA,
        };
        use aiw_schema::{OperatorArtifactContract, OperatorArtifactFile};
        let input = OperatorArtifactFile {
            leaf: "input.txt".into(),
            sha256: "2".repeat(64),
            size_bytes: 3,
        };
        let output = OperatorArtifactFile {
            leaf: "saved.txt".into(),
            sha256: "3".repeat(64),
            size_bytes: 4,
        };
        for mode in [
            AssessmentMode::Ordinary,
            AssessmentMode::ClassicAppContainer,
        ] {
            for input_file in [None, Some(input.clone())] {
                let contract = OperatorArtifactContract {
                    input: input_file.clone(),
                    output: output.clone(),
                };
                let mut report = retained(mode);
                let receipt = report.receipt_sha256.clone().unwrap();
                let evidence = report.evidence_root_hash.clone().unwrap();
                assert!(verified_saved_task_contract(&report, &receipt, &evidence).is_err());
                report.requested_artifact = Some(contract.clone());
                let observed = report.observation.as_mut().unwrap();
                observed.schema_version = if mode == AssessmentMode::Ordinary {
                    OPERATOR_ARTIFACT_SESSION_OBSERVATION_SCHEMA
                } else {
                    RESTRICTED_OPERATOR_ARTIFACT_SESSION_OBSERVATION_SCHEMA
                }
                .into();
                observed.operator_artifact = Some(contract.clone());
                assert_eq!(
                    verified_saved_task_contract(&report, &receipt, &evidence).unwrap(),
                    &contract
                );
                assert!(verified_saved_task_contract(&report, &"0".repeat(64), &evidence).is_err());
                assert!(verified_saved_task_contract(&report, &receipt, &"0".repeat(64)).is_err());
                let mut wrong = report.clone();
                wrong.recorded_cleanup_verified = Some(false);
                assert!(verified_saved_task_contract(&wrong, &receipt, &evidence).is_err());
                let mut wrong = report.clone();
                wrong.evidence_status = "incompletePublication".into();
                assert!(verified_saved_task_contract(&wrong, &receipt, &evidence).is_err());
                let mut wrong = report.clone();
                wrong.recorded_outcome = Some(RunOutcome::Failed);
                assert!(verified_saved_task_contract(&wrong, &receipt, &evidence).is_err());
                let mut wrong = report.clone();
                wrong
                    .observation
                    .as_mut()
                    .unwrap()
                    .operator_artifact
                    .as_mut()
                    .unwrap()
                    .output
                    .sha256 = "f".repeat(64);
                assert!(verified_saved_task_contract(&wrong, &receipt, &evidence).is_err());
                let mut wrong = report.clone();
                wrong.requested_artifact.as_mut().unwrap().output.size_bytes =
                    aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES + 1;
                assert!(verified_saved_task_contract(&wrong, &receipt, &evidence).is_err());
                let mut wrong = report.clone();
                wrong.observation.as_mut().unwrap().error = Some("No accepted file".into());
                assert!(verified_saved_task_contract(&wrong, &receipt, &evidence).is_err());
                assert_eq!(
                    saved_task_input_matches(&contract, None),
                    input_file.is_none()
                );
                assert_eq!(
                    saved_task_input_matches(&contract, Some((&input.sha256, input.size_bytes))),
                    input_file.is_some()
                );
                assert!(!saved_task_input_matches(
                    &contract,
                    Some((&output.sha256, output.size_bytes))
                ));
                assert!(!saved_task_input_matches(
                    &contract,
                    Some((&input.sha256, input.size_bytes + 1))
                ));
            }
        }
    }

    #[cfg(windows)]
    pub(crate) fn assert_artifact_receipt_controls(
        root: &Path,
        compiled: &aiw_provider_wsb::operator_session::CompiledOperatorSession,
    ) {
        use aiw_evidence::{ArtifactRole, EvidenceEvent, EvidenceLog};
        use aiw_provider_wsb::{
            CompletionArtifact, CompletionStatus, WindowsSandboxCompletionReceipt,
        };
        let request = OperatorSessionGuestRequest::new(
            "artifact-control",
            "00112233-4455-6677-8899-aabbccddeeff",
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            compiled.clone(),
        )
        .unwrap();
        let mut expectation = completion_expectation(
            &request.run_id,
            &request.sandbox_id,
            &request.config_sha256,
            &request.agent_sha256,
            &request.request_sha256,
        );
        configure_completion(&mut expectation, &request.session);
        let archive = root.join(aiw_provider_wsb::OPERATOR_ARTIFACT_OUTPUT_FILE);
        let publish = |observation: &OperatorSessionObservation, output: Option<&[u8]>| {
            let result = serde_json::to_vec(observation).unwrap();
            fs::write(root.join("operator-session-result.json"), &result).unwrap();
            let mut evidence = EvidenceLog::new();
            evidence
                .append(EvidenceEvent {
                    observed_utc: "fixture-time".into(),
                    kind: aiw_provider_wsb::operator_execution::OPERATOR_SESSION_EVENT.into(),
                    source: "aiw-guest-agent".into(),
                    payload: serde_json::to_value(observation).unwrap(),
                })
                .unwrap();
            let mut evidence_bytes = Vec::new();
            for record in evidence.records() {
                serde_json::to_writer(&mut evidence_bytes, record).unwrap();
                evidence_bytes.push(b'\n');
            }
            fs::write(root.join("evidence.jsonl"), &evidence_bytes).unwrap();
            let artifact = |path: &str, role, media: &str, bytes: &[u8]| CompletionArtifact {
                path: path.into(),
                role,
                media_type: media.into(),
                size_bytes: bytes.len() as u64,
                sha256: hex::encode(Sha256::digest(bytes)),
            };
            let mut artifacts = vec![
                artifact(
                    "operator-session-result.json",
                    ArtifactRole::ScenarioResults,
                    "application/json",
                    &result,
                ),
                artifact(
                    "evidence.jsonl",
                    ArtifactRole::EvidenceLog,
                    "application/x-ndjson",
                    &evidence_bytes,
                ),
            ];
            if let Some(bytes) = output {
                fs::write(&archive, bytes).unwrap();
                artifacts.push(artifact(
                    aiw_provider_wsb::OPERATOR_ARTIFACT_OUTPUT_FILE,
                    ArtifactRole::ScenarioResults,
                    "application/octet-stream",
                    bytes,
                ));
            } else if archive.exists() {
                fs::remove_file(&archive).unwrap();
            }
            let receipt = WindowsSandboxCompletionReceipt {
                schema_version: aiw_provider_wsb::WINDOWS_SANDBOX_COMPLETION_RECEIPT_SCHEMA_VERSION
                    .into(),
                run_id: request.run_id.clone(),
                sandbox_id: request.sandbox_id.clone(),
                config_sha256: request.config_sha256.clone(),
                request_sha256: request.request_sha256.clone(),
                agent_sha256: request.agent_sha256.clone(),
                status: if observation.passed() {
                    CompletionStatus::Succeeded
                } else {
                    CompletionStatus::Failed
                },
                exit_code: if observation.passed() { 0 } else { 1 },
                evidence_root_hash: evidence.manifest().unwrap().root_hash,
                artifacts,
            };
            fs::write(
                root.join("completion.json"),
                serde_json::to_vec(&receipt).unwrap(),
            )
            .unwrap();
        };
        let mut failed = OperatorSessionObservation::empty(&request);
        failed.error = Some("Expected file not produced".into());
        publish(&failed, None);
        let receipt = verify_operator_completion(root, &expectation, &request).unwrap();
        assert_eq!(receipt.artifact_count, 2);
        assert!(!receipt.successful);
        assert_eq!(
            *verify_operator_output(root, &request, &receipt).unwrap(),
            failed
        );
        fs::write(&archive, b"unreviewed bytes").unwrap();
        assert!(verify_operator_completion(root, &expectation, &request).is_err());

        let mut matched = retained(AssessmentMode::Ordinary).observation.unwrap();
        matched.schema_version = OperatorSessionObservation::empty(&request).schema_version;
        matched.request_sha256 = request.request_sha256.clone();
        matched.source_manifest_sha256 = compiled.portable_manifest_sha256.clone();
        matched.semantic_sha256 = compiled.semantic_sha256.clone();
        matched.process.as_mut().unwrap().image_sha256 = compiled.sha256.clone();
        matched.process.as_mut().unwrap().image_size_bytes = compiled.size_bytes;
        matched.operator_artifact = compiled.operator_artifact.clone();
        assert!(matched.passed());
        matched.validate_for(&request).unwrap();
        publish(&matched, Some(b"done"));
        let receipt = verify_operator_completion(root, &expectation, &request).unwrap();
        assert!(receipt.successful);
        assert_eq!(receipt.artifact_count, 3);
        assert_eq!(
            *verify_operator_output(root, &request, &receipt).unwrap(),
            matched
        );
        // Matching bytes in a self-consistent failed receipt do not establish
        // successful artifact evidence. The guest strips any such output.
        for cleanup_failed in [false, true] {
            let mut invalid = matched.clone();
            invalid.error = Some("Later cleanup or custody failed".into());
            if cleanup_failed {
                invalid.account_cleanup.account_deleted = Some(false);
            }
            assert!(!invalid.passed());
            publish(&invalid, Some(b"done"));
            assert!(verify_operator_completion(root, &expectation, &request).is_err());
            assert!(invalid.validate_for(&request).is_err());
            invalid.operator_artifact = None;
            publish(&invalid, None);
            let failure = verify_operator_completion(root, &expectation, &request).unwrap();
            assert_eq!(failure.artifact_count, 2);
            assert!(!failure.successful);
            assert_eq!(
                *verify_operator_output(root, &request, &failure).unwrap(),
                invalid
            );
        }

        // A self-consistent receipt for the wrong bytes cannot stand in for the
        // independent, pre-reviewed expected output.
        publish(&matched, Some(b"bad!"));
        let receipt = verify_operator_completion(root, &expectation, &request).unwrap();
        assert!(verify_operator_output(root, &request, &receipt).is_err());
        let mut changed = matched;
        changed.operator_artifact.as_mut().unwrap().output.sha256 = "f".repeat(64);
        publish(&changed, Some(b"done"));
        assert!(verify_operator_completion(root, &expectation, &request).is_err());
    }

    #[test]
    fn portable_operator_comparison_requires_actual_settled_observations_and_matching_worker_context()
     {
        // Classification only: the retained report verifier independently
        // validates these observations against the approved request.
        let ordinary = retained(AssessmentMode::Ordinary);
        let restricted = retained(AssessmentMode::ClassicAppContainer);
        assert!(comparable_operator_observations(
            &ordinary,
            &restricted,
            &[]
        ));
        let mut measured_failure = restricted.clone();
        measured_failure.recorded_outcome = Some(RunOutcome::Failed);
        let observation = measured_failure.observation.as_mut().unwrap();
        observation.window_observed = false;
        observation.exit_code = None;
        observation.error = Some("Visible window was not observed".into());
        assert!(!observation.passed());
        assert!(comparable_operator_observations(
            &ordinary,
            &measured_failure,
            &[]
        ));
        for incomplete in [
            {
                let mut r = measured_failure.clone();
                r.observation = None;
                r
            },
            {
                let mut r = measured_failure.clone();
                r.observation.as_mut().unwrap().process = None;
                r
            },
            {
                let mut r = measured_failure.clone();
                r.observation.as_mut().unwrap().profile_cleanup = None;
                r
            },
            {
                let mut r = measured_failure.clone();
                r.observation.as_mut().unwrap().job_empty = Some(false);
                r
            },
            {
                let mut r = measured_failure.clone();
                r.observation
                    .as_mut()
                    .unwrap()
                    .account_cleanup
                    .account_deleted = None;
                r
            },
            {
                let mut r = measured_failure.clone();
                r.receipt_sha256 = None;
                r
            },
            {
                let mut r = measured_failure.clone();
                r.evidence_status = "notRun".into();
                r
            },
            {
                let mut r = measured_failure.clone();
                r.recorded_cleanup_verified = None;
                r
            },
        ] {
            assert!(!comparable_operator_observations(
                &ordinary,
                &incomplete,
                &[]
            ));
        }
        let mut baseline_failed = ordinary.clone();
        baseline_failed.recorded_outcome = Some(RunOutcome::Failed);
        baseline_failed.observation.as_mut().unwrap().error = Some("Baseline failed".into());
        assert!(!comparable_operator_observations(
            &baseline_failed,
            &restricted,
            &[]
        ));

        let os = aiw_probe::WindowsVersionObservation {
            major: 10,
            minor: 0,
            build: 26100,
            revision: 2,
            observer_architecture: "x86_64".into(),
        };
        let mut other_os = os.clone();
        other_os.revision += 1;
        assert!(
            operator_comparison_context_gaps("provider", "provider", Some(&os), Some(&os))
                .is_empty()
        );
        for changed in [
            operator_comparison_context_gaps("provider", "other", Some(&os), Some(&os)),
            operator_comparison_context_gaps("provider", "provider", Some(&os), Some(&other_os)),
            operator_comparison_context_gaps("provider", "provider", Some(&os), None),
        ] {
            assert_eq!(changed.len(), 1);
            assert!(!comparable_operator_observations(
                &ordinary,
                &restricted,
                &changed
            ));
        }
    }
}
