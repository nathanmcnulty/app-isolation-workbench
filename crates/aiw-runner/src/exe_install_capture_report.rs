//! Receipt-correlated EXE installer operation. It neither certifies
//! application compatibility nor grants the captured files launch authority.
use super::*;
use aiw_provider_wsb::{
    INSTALLED_CAPTURE_ARCHIVE_LEAF, MAX_INSTALLED_CAPTURE_ARCHIVE_BYTES,
    MAX_INSTALLED_CAPTURE_EVIDENCE_BYTES, MAX_INSTALLED_CAPTURE_RESULT_BYTES,
    WindowsSandboxCompletionVerification,
    exe_install_capture::{
        ExeInstallCaptureGuestRequest, ExeInstallCaptureObservation, ExeInstallCaptureScope,
        verify_exe_install_capture_evidence,
    },
};

fn machine_scope(scope: &ExeInstallCaptureScope) -> bool {
    !scope.is_current_user()
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WsbExeInstallCaptureReport {
    pub schema_version: String,
    pub run_id: String,
    pub project_revision_sha256: String,
    pub installer_sha256: String,
    #[serde(skip_serializing_if = "machine_scope")]
    pub requested_scope: ExeInstallCaptureScope,
    pub requested_root_relative_path: String,
    pub requested_arguments: Vec<String>,
    pub requested_timeout_seconds: u32,
    pub download_metadata_archived: bool,
    pub evidence_status: String,
    pub recorded_cleanup_verified: Option<bool>,
    pub recorded_outcome: Option<RunOutcome>,
    pub receipt_sha256: Option<String>,
    pub evidence_root_hash: Option<String>,
    pub observation: Option<ExeInstallCaptureObservation>,
    pub limitations: Vec<String>,
}

pub(crate) fn configure_completion(expectation: &mut WindowsSandboxCompletionExpectation) {
    expectation.artifacts[0].path = "scenario-result.json".into();
    expectation.artifacts[0].role = aiw_evidence::ArtifactRole::ScenarioResults;
    expectation.artifacts[0].maximum_bytes = MAX_INSTALLED_CAPTURE_RESULT_BYTES;
    expectation.artifacts[1].maximum_bytes = MAX_INSTALLED_CAPTURE_EVIDENCE_BYTES;
}

fn read_observation(
    output: &Path,
    request: &ExeInstallCaptureGuestRequest,
) -> Result<ExeInstallCaptureObservation, RunnerError> {
    let observed: ExeInstallCaptureObservation = read_bounded_json(
        &output.join("scenario-result.json"),
        MAX_INSTALLED_CAPTURE_RESULT_BYTES,
    )?;
    observed
        .validate_for(request)
        .map_err(RunnerError::Receipt)?;
    Ok(observed)
}

#[cfg(windows)]
pub(crate) fn hold_output(
    output: &Path,
    request: &ExeInstallCaptureGuestRequest,
) -> Result<Vec<aiw_windows_platform::HeldApplicationFile>, RunnerError> {
    let mut files = installed_payload::hold_capture_result(output)?;
    if read_observation(output, request)?.passed() {
        installed_payload::hold_capture_archive(output, &mut files)?;
    }
    Ok(files)
}

/// One exact closed roster selected by the held typed observation. Only a
/// passing result includes the fixed measured archive; failures carry two
/// JSON/evidence artifacts even if a partial archive was attempted.
pub(crate) fn verify_completion(
    output: &Path,
    expectation: &WindowsSandboxCompletionExpectation,
    request: &ExeInstallCaptureGuestRequest,
) -> Result<WindowsSandboxCompletionVerification, RunnerError> {
    let mut expectation = expectation.clone();
    if read_observation(output, request)?.passed() {
        expectation.artifacts.push(CompletionArtifactExpectation {
            path: INSTALLED_CAPTURE_ARCHIVE_LEAF.into(),
            role: aiw_evidence::ArtifactRole::ScenarioResults,
            sensitivity: aiw_evidence::DataSensitivity::Internal,
            media_type: "application/zip".into(),
            maximum_bytes: MAX_INSTALLED_CAPTURE_ARCHIVE_BYTES,
        });
    }
    aiw_provider_wsb::verify_exe_install_capture_completion(output, &expectation, &request.capture)
        .map_err(|e| RunnerError::Receipt(e.to_string()))
}

pub(crate) fn verify_output(
    output: &Path,
    request: &ExeInstallCaptureGuestRequest,
    verified: &WindowsSandboxCompletionVerification,
) -> Result<Box<ExeInstallCaptureObservation>, RunnerError> {
    let observed = read_observation(output, request)?;
    let evidence = read_bounded_bytes(
        &output.join("evidence.jsonl"),
        MAX_INSTALLED_CAPTURE_EVIDENCE_BYTES,
    )?;
    verify_exe_install_capture_evidence(
        &evidence,
        &verified.evidence_root_hash,
        request,
        &observed,
    )
    .map_err(RunnerError::Receipt)?;
    if verified.successful != observed.passed() {
        return Err(RunnerError::Receipt(
            "EXE capture completion differs from typed observations".into(),
        ));
    }
    if let Some(payload) = &observed.captured_payload {
        installed_payload::verify_output(output, payload)?;
    }
    Ok(Box::new(observed))
}

#[cfg(windows)]
pub fn report_windows_sandbox_exe_install_capture(
    root: &Path,
    run_id: &str,
    project: &Project,
    expected_agent: &str,
) -> Result<WsbExeInstallCaptureReport, RunnerError> {
    with_bound_report(root, run_id, project, expected_agent, |report, _, _| {
        Ok(report)
    })
}

#[cfg(windows)]
fn with_bound_report<T>(
    root: &Path,
    run_id: &str,
    project: &Project,
    expected_agent: &str,
    use_report: impl FnOnce(
        WsbExeInstallCaptureReport,
        &aiw_windows_platform::HeldRunWorkspace,
        &[aiw_windows_platform::HeldApplicationFile],
    ) -> Result<T, RunnerError>,
) -> Result<T, RunnerError> {
    let retained =
        retained_interactive::RetainedInteractiveRun::open(root, run_id, project, expected_agent)?;
    let receipt = &retained.artifacts.receipt;
    let capture = receipt
        .exe_install_capture
        .as_ref()
        .ok_or(RunnerError::ApprovalBinding)?;
    capture
        .validate_project(project)
        .map_err(|e| RunnerError::Preparation(e.to_string()))?;
    let content = capture
        .open_intake(&retained.held)
        .map_err(|_| RunnerError::Drift)?;
    let request = ExeInstallCaptureGuestRequest::new(
        run_id,
        &deterministic_sandbox_id(run_id),
        &render_config(&retained.artifacts.wsb_plan)
            .map_err(|_| RunnerError::Drift)?
            .sha256,
        expected_agent,
        &receipt.project_revision_sha256,
        capture.compiled.clone(),
    )
    .map_err(RunnerError::Receipt)?;
    let (cleanup, terminal) = retained.terminal(
        &request.sandbox_id,
        &request.config_sha256,
        &request.request_sha256,
        "exe-install-capture-request.json",
    )?;
    let mut report = WsbExeInstallCaptureReport {
        schema_version: if request.capture.scope.is_current_user() { "aiw.dev/wsb-exe-install-capture-report/v2" } else { "aiw.dev/wsb-exe-install-capture-report/v1" }.into(),
        run_id: run_id.into(),
        project_revision_sha256: request.project_revision_sha256.clone(),
        installer_sha256: request.capture.installer_sha256.clone(),
        requested_scope: request.capture.scope,
        requested_root_relative_path: request.capture.root_relative_path.clone(),
        requested_arguments: request.capture.arguments.clone(),
        requested_timeout_seconds: request.capture.timeout_seconds,
        download_metadata_archived: matches!(
            &capture.intake_receipt,
            preparation::application_assessment::AssessmentIntakeReceipt::Exe(receipt)
                if receipt.download_metadata_archive.is_some()
        ),
        evidence_status: if retained.has_transaction() { "incompletePublication" } else { "notRun" }.into(),
        recorded_cleanup_verified: cleanup,
        recorded_outcome: terminal.map(|result| result.outcome),
        receipt_sha256: None, evidence_root_hash: None, observation: None,
        limitations: vec![
            if request.capture.scope.is_current_user() {
                "Receipt-bound installer observation, not signed collector or MSI registration evidence. Only the selected fresh subtree in the measured ordinary user's LocalAppData Programs directory is in capture scope; services, registry, drivers and outside-root dependencies are unmeasured.".into()
            } else {
                "Receipt-bound installer observation, not signed collector or MSI registration evidence. Only the selected fresh Program Files subtree was captured; services, registry, drivers and outside-root dependencies are unmeasured.".into()
            },
            "AIW does not separately launch captured executables; installer child behavior beyond owned-job completion is unmeasured. Reassess exported files as a portable candidate; this is not an installer conversion or isolation verdict.".into(),
            "Sandbox cleanup is historical and does not inspect the current provider.".into(),
            "Allowlisted download metadata, when present, is archived under protected host custody; only the separately staged exact ordinary EXE bytes are mapped into the guest.".into(),
        ],
    };
    let mut custody = Vec::new();
    if let Some(result) = terminal.filter(|r| r.cleanup_complete && r.evidence_root.is_some()) {
        let output = retained.held.output_path();
        custody = hold_output(&output, &request)?;
        let mut expectation = completion_expectation(
            run_id,
            &request.sandbox_id,
            &request.config_sha256,
            expected_agent,
            &request.request_sha256,
        );
        configure_completion(&mut expectation);
        let checked = verify_completion(&output, &expectation, &request)?;
        let observed = verify_output(&output, &request, &checked)?;
        if result.evidence_root.as_deref() != Some(checked.evidence_root_hash.as_str())
            || result.outcome
                != if observed.passed() {
                    RunOutcome::InsufficientEvidence
                } else {
                    RunOutcome::Failed
                }
        {
            return Err(RunnerError::Drift);
        }
        report.evidence_status = "receiptBound".into();
        report.receipt_sha256 = Some(checked.receipt_sha256);
        report.evidence_root_hash = Some(checked.evidence_root_hash);
        report.observation = Some(*observed);
    }
    let revalidate = || -> Result<(), RunnerError> {
        for file in &custody {
            file.revalidate().map_err(|_| RunnerError::Drift)?;
        }
        content.revalidate().map_err(|_| RunnerError::Drift)?;
        retained.revalidate()
    };
    revalidate()?;
    let value = use_report(report, &retained.held, &custody)?;
    revalidate()?;
    Ok(value)
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub fn export_verified_exe_captured_payload(
    root: &Path,
    run_id: &str,
    project: &Project,
    expected_agent: &str,
    expected_receipt_sha256: &str,
    expected_evidence_root_hash: &str,
    selected_entrypoint: &str,
    destination_parent: &Path,
    destination_leaf: &str,
) -> Result<installed_payload::WsbInstalledPayloadSource, RunnerError> {
    with_bound_report(
        root,
        run_id,
        project,
        expected_agent,
        |report, held, custody| {
            if report.recorded_cleanup_verified != Some(true)
                || report.receipt_sha256.as_deref() != Some(expected_receipt_sha256)
                || report.evidence_root_hash.as_deref() != Some(expected_evidence_root_hash)
            {
                return Err(RunnerError::ApprovalBinding);
            }
            let observation = report
                .observation
                .as_ref()
                .filter(|value| value.passed())
                .ok_or(RunnerError::ApprovalBinding)?;
            let selected = observation
                .candidates
                .iter()
                .find(|value| value.relative_path == selected_entrypoint)
                .ok_or(RunnerError::ApprovalBinding)?;
            let payload = observation
                .captured_payload
                .as_ref()
                .ok_or(RunnerError::ApprovalBinding)?;
            let archive = custody.last().ok_or(RunnerError::Drift)?;
            let reader = installed_payload::held_capture_archive_reader(
                archive,
                &held.output_path(),
                &held.evidence().output.volume_serial_number,
                payload,
            )?;
            let source = installed_payload::materialize_capture(
                reader,
                payload,
                held.root_path(),
                destination_parent,
                destination_leaf,
            )?;
            let manifest = source.manifest();
            source.revalidate().map_err(installed_payload::rejected)?;
            Ok(installed_payload::WsbInstalledPayloadSource {
                source_path: source.authority().root_identity.final_path.clone(),
                manifest_sha256: manifest.manifest_sha256.clone(),
                entrypoint_relative_path: selected.relative_path.clone(),
                source_run_id: report.run_id,
                source_receipt_sha256: expected_receipt_sha256.into(),
                source_evidence_root_hash: expected_evidence_root_hash.into(),
                entry_count: manifest.entries.len(),
                total_size_bytes: manifest.total_size_bytes,
            })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_machine_report_omits_scope_but_current_user_is_explicit() {
        let mut report = WsbExeInstallCaptureReport {
            schema_version: "aiw.dev/wsb-exe-install-capture-report/v1".into(),
            run_id: "capture".into(),
            project_revision_sha256: "a".repeat(64),
            installer_sha256: "b".repeat(64),
            requested_scope: ExeInstallCaptureScope::MachineProgramFiles,
            requested_root_relative_path: "Vendor".into(),
            requested_arguments: vec![],
            requested_timeout_seconds: 30,
            download_metadata_archived: false,
            evidence_status: "notRun".into(),
            recorded_cleanup_verified: None,
            recorded_outcome: None,
            receipt_sha256: None,
            evidence_root_hash: None,
            observation: None,
            limitations: vec![],
        };
        let machine = serde_json::to_value(&report).unwrap();
        assert!(machine.get("requestedScope").is_none());
        assert_eq!(
            machine,
            serde_json::json!({
                "schemaVersion":"aiw.dev/wsb-exe-install-capture-report/v1",
                "runId":"capture",
                "projectRevisionSha256":"a".repeat(64),
                "installerSha256":"b".repeat(64),
                "requestedRootRelativePath":"Vendor",
                "requestedArguments":[],
                "requestedTimeoutSeconds":30,
                "downloadMetadataArchived":false,
                "evidenceStatus":"notRun",
                "recordedCleanupVerified":null,
                "recordedOutcome":null,
                "receiptSha256":null,
                "evidenceRootHash":null,
                "observation":null,
                "limitations":[]
            })
        );
        report.schema_version = "aiw.dev/wsb-exe-install-capture-report/v2".into();
        report.requested_scope = ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms;
        let user = serde_json::to_value(&report).unwrap();
        assert_eq!(user["requestedScope"], "currentUserLocalAppDataPrograms");
        assert!(user["observation"].is_null());
        assert!(user["recordedCleanupVerified"].is_null());
    }
}
