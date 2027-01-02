//! Receipt-correlated EXE installer operation. It neither certifies
//! application compatibility nor grants the captured files launch authority.
use super::*;
use aiw_provider_wsb::{
    INSTALLED_CAPTURE_ARCHIVE_LEAF, MAX_INSTALLED_CAPTURE_ARCHIVE_BYTES,
    MAX_INSTALLED_CAPTURE_EVIDENCE_BYTES, MAX_INSTALLED_CAPTURE_RESULT_BYTES,
    WindowsSandboxCompletionVerification,
    exe_install_capture::{
        ExeInstallCaptureGuestRequest, ExeInstallCaptureObservation, ExeInstallCaptureScope,
        InstalledExeOperatorContract, verify_exe_install_capture_evidence,
    },
};

fn machine_scope(scope: &ExeInstallCaptureScope) -> bool {
    *scope == ExeInstallCaptureScope::MachineProgramFiles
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_installer_architecture: Option<aiw_schema::ApplicationArchitecture>,
    pub requested_root_relative_path: String,
    pub requested_arguments: Vec<String>,
    pub requested_timeout_seconds: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_operator: Option<InstalledExeOperatorContract>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_installation_state_scope: Option<aiw_schema::OperatorStateScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installation_state_changes: Option<aiw_provider_wsb::OperatorStateChanges>,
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
    if read_observation(output, request)?.has_captured_archive() {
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
    if read_observation(output, request)?.has_captured_archive() {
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
        if request.capture.scope.allows_mixed_pe() {
            #[cfg(windows)]
            installed_payload::verify_output_with_candidates(
                output,
                payload,
                &observed.candidates,
            )?;
            #[cfg(not(windows))]
            return Err(RunnerError::Receipt(
                "Mixed-PE capture requires native PE roster verification.".into(),
            ));
        } else {
            installed_payload::verify_output(output, payload)?;
        }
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
    with_bound_report(
        root,
        run_id,
        project,
        expected_agent,
        |report, _, _, _, _| Ok(report),
    )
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
        &WsbExeInstallCapture,
        &Path,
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
        schema_version: if request.capture.scope.is_location_discovery() {
            "aiw.dev/wsb-exe-install-capture-report/v6"
        } else if request.capture.is_current_user_mixed_installed_operator() {
            "aiw.dev/wsb-exe-install-capture-report/v8"
        } else if request.capture.is_machine_mixed_installed_operator() {
            "aiw.dev/wsb-exe-install-capture-report/v7"
        } else if request.capture.scope.allows_mixed_pe() {
            "aiw.dev/wsb-exe-install-capture-report/v5"
        } else if request.capture.is_current_user_installed_operator() {
            "aiw.dev/wsb-exe-install-capture-report/v4"
        } else if request.capture.is_installed_operator() {
            "aiw.dev/wsb-exe-install-capture-report/v3"
        } else if request.capture.scope.is_current_user() {
            "aiw.dev/wsb-exe-install-capture-report/v2"
        } else {
            "aiw.dev/wsb-exe-install-capture-report/v1"
        }
        .into(),
        run_id: run_id.into(),
        project_revision_sha256: request.project_revision_sha256.clone(),
        installer_sha256: request.capture.installer_sha256.clone(),
        requested_scope: request.capture.scope,
        requested_installer_architecture: request.capture.installer_architecture,
        requested_root_relative_path: request.capture.root_relative_path.clone(),
        requested_arguments: request.capture.arguments.clone(),
        requested_timeout_seconds: request.capture.timeout_seconds,
        requested_operator: request.capture.operator.clone(),
        requested_installation_state_scope: request.capture.installation_state_scope.clone(),
        installation_state_changes: None,
        download_metadata_archived: matches!(
            &capture.intake_receipt,
            preparation::application_assessment::AssessmentIntakeReceipt::Exe(receipt)
                if receipt.download_metadata_archive.is_some()
        ),
        evidence_status: if retained.has_transaction() {
            "incompletePublication"
        } else {
            "notRun"
        }
        .into(),
        recorded_cleanup_verified: cleanup,
        recorded_outcome: terminal.map(|result| result.outcome),
        receipt_sha256: None,
        evidence_root_hash: None,
        observation: None,
        limitations: vec![
            if request.capture.scope.is_location_discovery() {
                "Requested machine installer location discovery under both fixed Program Files anchors. Bounded before/after directory metadata and independently measured new-subtree executable candidates only; partial search coverage is explicit. No payload archive, app launch, or compatibility verdict.".into()
            } else if request.capture.is_current_user_mixed_installed_operator() {
                "Requested fresh ordinary current-user installation with the prior verified x86/x64 installer, then ordinary interactive use of the exact independently remeasured selected x86/x64 executable in the reviewed LocalAppData Programs subtree, under the same actual account and logon. An x86 installer requires actual I386-on-AMD64 root evidence; an x86 installed app requires it at root and window. One final account cleanup, no new captured ZIP, compatibility or isolation claim.".into()
            } else if request.capture.is_current_user_installed_operator() {
                "Requested fresh ordinary current-user installation and subsequent use of the exact previously measured selected image in the reviewed LocalAppData Programs subtree, under the same actual fresh account and logon. Only accepted observations establish which stages occurred; one final account cleanup follows both phases. No captured ZIP is used or published by this workflow.".into()
            } else if request.capture.is_machine_mixed_installed_operator() {
                "Requested fresh machine installation in the exact approved Program Files (x86) subtree using the prior verified x86/x64 installer bytes, then ordinary interactive use of the exact freshly remeasured selected x86/x64 installed executable. Its architecture is independent of the installer; x86 root and window observations require actual I386-on-AMD64. No archive or compatibility/isolation claim.".into()
            } else if request.capture.is_installed_operator() {
                "Requested fresh machine installation and subsequent ordinary-user test of the exact previously measured selected image in the reviewed Program Files subtree. Only accepted observations establish which stages occurred. No captured ZIP is used or published by this workflow.".into()
            } else if request.capture.installation_state_scope.is_some() {
                "Receipt-bound ordinary-user installer observation for one reviewed initially absent subtree under the measured user LocalAppData Programs directory. Installer and captured executable architectures are measured separately; services, drivers and outside-root dependencies are unmeasured.".into()
            } else if request.capture.scope.is_current_user_mixed_pe() {
                "Receipt-bound ordinary-user installer observation for one reviewed initially absent subtree under the measured user LocalAppData Programs directory. Installer and captured executable architectures are measured separately; services, registry, drivers and outside-root dependencies are unmeasured.".into()
            } else if request.capture.scope.is_machine_x86() {
                "Receipt-bound installer observation for the exact selected fresh Program Files (x86) subtree. Installer and captured executable architectures are measured separately; services, registry, drivers and outside-root dependencies are unmeasured.".into()
            } else if request.capture.scope.is_current_user() {
                "Receipt-bound installer observation, not signed collector or MSI registration evidence. Only the selected fresh subtree in the measured ordinary user's LocalAppData Programs directory is in capture scope; services, registry, drivers and outside-root dependencies are unmeasured.".into()
            } else {
                "Receipt-bound installer observation, not signed collector or MSI registration evidence. Only the selected fresh Program Files subtree was captured; services, registry, drivers and outside-root dependencies are unmeasured.".into()
            },
            if request.capture.scope.is_location_discovery() {
                "Only explicit independently confirmed new locations can seed a separate known-root capture review, when supported by existing capture architecture. The installer is not rerun automatically; registry/services/drivers, changes to existing files, and locations outside the fixed roots are unmeasured.".into()
            } else if request.capture.is_installed_operator() {
                "Installer and application root lifecycles and owned-job completion are measured separately; outside-job processes, services, drivers, registry dependencies, operator task completion, and general compatibility or isolation are not established. The original capture remains independently exportable.".into()
            } else {
                "AIW does not separately launch captured executables; installer child behavior beyond owned-job completion is unmeasured. Reassess exported files as a portable candidate; this is not an installer conversion or isolation verdict.".into()
            },
            "Sandbox cleanup is historical and does not inspect the current provider.".into(),
            if request.capture.is_installed_operator() {
                "This fresh review uses only the exact retained ordinary installer stream. Original download metadata, if archived, remains bound to the earlier capture receipt; it was not transferred or remeasured.".into()
            } else {
                "Allowlisted download metadata, when present, is archived under protected host custody; only the separately staged exact ordinary EXE bytes are mapped into the guest.".into()
            },
        ],
    };
    if report.requested_installation_state_scope.is_some() {
        report.limitations.push("Optional metadata outside the captured app subtree: only the explicitly reviewed ordinary-user roots are observed before installation and after the held installer naturally exits successfully with a settled owned job. No file contents or raw registry values are retained. Partial phases remain incomplete; no write attribution, dependency inventory or compatibility claim.".into());
    }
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
        if report.requested_installation_state_scope.is_some()
            && observed.installation_state.is_none()
        {
            report.limitations.push("Requested installation diagnostics were not recorded in the bounded result. No unchanged-state claim.".into());
        }
        report.installation_state_changes = observed
            .installation_state
            .as_ref()
            .map(aiw_provider_wsb::OperatorStateObservation::changes)
            .transpose()
            .map_err(RunnerError::Receipt)?
            .flatten();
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
    let value = use_report(
        report,
        &retained.held,
        &custody,
        capture,
        retained.agent_file.final_path(),
    )?;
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
        |report, held, custody, _, _| {
            if report.requested_scope.is_location_discovery()
                || report.requested_operator.is_some()
                || report.recorded_cleanup_verified != Some(true)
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
            if report.requested_scope.allows_mixed_pe()
                && source
                    .execution_architecture(&selected.relative_path)
                    .map_err(installed_payload::rejected)?
                    != selected.architecture
            {
                return Err(installed_payload::rejected(
                    "exported selected executable architecture differs",
                ));
            }
            let manifest = source.manifest();
            source.revalidate().map_err(installed_payload::rejected)?;
            Ok(installed_payload::WsbInstalledPayloadSource {
                source_path: source.authority().root_identity.final_path.clone(),
                manifest_sha256: manifest.manifest_sha256.clone(),
                entrypoint_relative_path: selected.relative_path.clone(),
                entrypoint_architecture: report
                    .requested_scope
                    .allows_mixed_pe()
                    .then_some(selected.architecture),
                source_run_id: report.run_id,
                source_receipt_sha256: expected_receipt_sha256.into(),
                source_evidence_root_hash: expected_evidence_root_hash.into(),
                entry_count: manifest.entries.len(),
                total_size_bytes: manifest.total_size_bytes,
            })
        },
    )
}

/// Create the reviewed project description from the exact prior installer
/// project; no installed entry point is declared as an installer entry point.
#[cfg(any(windows, test))]
pub fn installed_exe_operator_project(
    project: &Project,
    task: &str,
) -> Result<Project, RunnerError> {
    installed_exe_operator_project_with_scope(
        project,
        task,
        ExeInstallCaptureScope::MachineProgramFiles,
    )
}
pub fn installed_exe_operator_project_with_scope(
    project: &Project,
    task: &str,
    scope: ExeInstallCaptureScope,
) -> Result<Project, RunnerError> {
    if !scope.supports_installed_operator() {
        return Err(RunnerError::Preparation(
            "This capture scope does not support installed-context testing.".into(),
        ));
    }
    if task.trim().is_empty()
        || task.trim() != task
        || task.len() > 512
        || task.chars().any(char::is_control)
    {
        return Err(RunnerError::Preparation(
            "Choose one bounded operator task.".into(),
        ));
    }
    let mut result = project.clone();
    let [scenario] = result.scenarios.as_mut_slice() else {
        return Err(RunnerError::ApprovalBinding);
    };
    if !matches!(
        scenario.steps.as_slice(),
        [aiw_schema::ScenarioStep::Install]
    ) {
        return Err(RunnerError::ApprovalBinding);
    }
    scenario.description = if scope.is_current_user() {
        format!(
            "Repeat reviewed current-user installation, then use the verified installed executable under the same fresh ordinary account: {task}"
        )
    } else {
        format!(
            "Repeat reviewed machine installation, then use the verified installed executable as an ordinary user: {task}"
        )
    };
    scenario
        .steps
        .push(aiw_schema::ScenarioStep::OperatorCheckpoint {
            prompt: task.into(),
        });
    Ok(result)
}

#[cfg(windows)]
pub struct WsbInstalledExeOperatorPrepareInput<'a> {
    pub workspace: &'a Path,
    pub run_id: &'a str,
    pub project: &'a Project,
    pub expected_agent: &'a str,
    pub current_agent: Option<(&'a Path, &'a str)>,
    pub receipt_sha256: &'a str,
    pub evidence_root_hash: &'a str,
    pub selected_entrypoint: &'a str,
    pub task: &'a str,
    pub arguments: &'a [String],
    pub window_wait_seconds: u32,
    pub operator_session_seconds: u32,
    pub workspace_parent: &'a Path,
    pub new_run_id: &'a str,
    pub new_project: &'a Project,
    pub created_at: &'a str,
}

/// Prepare from the verified retained installation capture, holding its exact
/// original and separately staged installer, closed output, project and
/// enrolled guest agent during the fresh preparation. Never launch the ZIP
/// or treat caller-provided prior pins as evidence.
#[cfg(windows)]
pub fn prepare_verified_installed_exe_operator(
    input: WsbInstalledExeOperatorPrepareInput<'_>,
) -> Result<(PreparedWsbArtifacts, bool), RunnerError> {
    with_bound_report(
        input.workspace,
        input.run_id,
        input.project,
        input.expected_agent,
        |report, _, _, capture, agent| {
            if !capture.compiled.scope.supports_installed_operator()
                || capture.compiled.is_installed_operator()
                || report.recorded_cleanup_verified != Some(true)
                || report.receipt_sha256.as_deref() != Some(input.receipt_sha256)
                || report.evidence_root_hash.as_deref() != Some(input.evidence_root_hash)
                || report.evidence_status != "receiptBound"
                || input.new_run_id == input.run_id
                || &installed_exe_operator_project_with_scope(
                    input.project,
                    input.task,
                    capture.compiled.scope,
                )? != input.new_project
            {
                return Err(RunnerError::ApprovalBinding);
            }
            let observed = report
                .observation
                .as_ref()
                .filter(|o| o.has_captured_archive())
                .ok_or(RunnerError::ApprovalBinding)?;
            let selected = observed
                .candidates
                .iter()
                .find(|c| c.relative_path == input.selected_entrypoint)
                .ok_or(RunnerError::ApprovalBinding)?
                .clone();
            let contract = InstalledExeOperatorContract {
                source_run_id: report.run_id.clone(),
                source_receipt_sha256: input.receipt_sha256.into(),
                source_evidence_root_hash: input.evidence_root_hash.into(),
                source_guest_agent_sha256: input.expected_agent.into(),
                selected,
                task: input.task.into(),
                arguments: input.arguments.to_vec(),
                window_wait_seconds: input.window_wait_seconds,
                operator_session_seconds: input.operator_session_seconds,
            };
            // The original agent remains held and bound to verifying the
            // old capture. A separately selected/enrolled current agent is
            // measured by the existing fresh preparation path and receives
            // its own explicit approval; this is not a comparison.
            let (fresh_agent, fresh_agent_pin) =
                input.current_agent.unwrap_or((agent, input.expected_agent));
            let prepared = preparation::exe_install_capture::prepare_windows_sandbox_exe_install_capture_operation(
                input.workspace_parent, input.new_run_id, input.new_project,
                fresh_agent, fresh_agent_pin, input.created_at,
                preparation::WsbExeInstallCapturePreparationInput {
                    source: Path::new(&capture.staged.file.final_path),
                    scenario_id: &capture.scenario_id,
                    root_relative_path: &capture.compiled.root_relative_path,
                    timeout_seconds: capture.compiled.timeout_seconds,
                    scope: capture.compiled.scope,
                    installation_state_scope: None,
                },
                Some(contract),
            ).map_err(|e| RunnerError::Preparation(e.to_string()))?;
            Ok((prepared, report.download_metadata_archived))
        },
    )
}
/// A separate known-root capture preparation from the exact verified discovery
/// report, not a new run until the existing approval/Start flow is used.
#[cfg(windows)]
pub struct WsbDiscoveredExeLocationPrepareInput<'a> {
    pub workspace: &'a Path,
    pub run_id: &'a str,
    pub project: &'a Project,
    pub expected_agent: &'a str,
    pub current_agent: Option<(&'a Path, &'a str)>,
    pub receipt_sha256: &'a str,
    pub evidence_root_hash: &'a str,
    pub anchor: aiw_provider_wsb::exe_install_capture::InstalledLocationAnchor,
    pub root_relative_path: &'a str,
    pub workspace_parent: &'a Path,
    pub new_run_id: &'a str,
    pub created_at: &'a str,
}

#[cfg(windows)]
pub fn prepare_verified_exe_discovered_location_capture(
    input: WsbDiscoveredExeLocationPrepareInput<'_>,
) -> Result<(PreparedWsbArtifacts, bool), RunnerError> {
    with_bound_report(
        input.workspace,
        input.run_id,
        input.project,
        input.expected_agent,
        |report, _, _, capture, agent| {
            if !capture.compiled.scope.is_location_discovery()
                || report.recorded_cleanup_verified != Some(true)
                || report.receipt_sha256.as_deref() != Some(input.receipt_sha256)
                || report.evidence_root_hash.as_deref() != Some(input.evidence_root_hash)
                || report.evidence_status != "receiptBound"
                || input.new_run_id == input.run_id
            {
                return Err(RunnerError::ApprovalBinding);
            }
            let discovery = report
                .observation
                .as_ref()
                .filter(|o| o.passed())
                .and_then(|o| o.location_discovery.as_ref())
                .ok_or(RunnerError::ApprovalBinding)?;
            let scope = discovery
                .capture_scope_for_location(
                    input.anchor,
                    input.root_relative_path,
                    capture.compiled.installer_execution_architecture(),
                )
                .map_err(RunnerError::Preparation)?;
            let (fresh_agent, fresh_agent_pin) =
                input.current_agent.unwrap_or((agent, input.expected_agent));
            let prepared = preparation::exe_install_capture::prepare_windows_sandbox_exe_install_capture_operation(
                input.workspace_parent, input.new_run_id, input.project,
                fresh_agent, fresh_agent_pin, input.created_at,
                preparation::WsbExeInstallCapturePreparationInput {
                    source: Path::new(&capture.staged.file.final_path),
                    scenario_id: &capture.scenario_id,
                    root_relative_path: input.root_relative_path,
                    timeout_seconds: capture.compiled.timeout_seconds,
                    scope,
                    installation_state_scope: None,
                },
                None,
            ).map_err(|e| RunnerError::Preparation(e.to_string()))?;
            Ok((prepared, report.download_metadata_archived))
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
            requested_installer_architecture: None,
            requested_root_relative_path: "Vendor".into(),
            requested_arguments: vec![],
            requested_timeout_seconds: 30,
            requested_operator: None,
            requested_installation_state_scope: None,
            installation_state_changes: None,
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
        assert!(user.get("requestedInstallerArchitecture").is_none());
        report.schema_version = "aiw.dev/wsb-exe-install-capture-report/v5".into();
        report.requested_scope = ExeInstallCaptureScope::MachineProgramFilesX86;
        report.requested_installer_architecture = Some(aiw_schema::ApplicationArchitecture::X86);
        let x86 = serde_json::to_value(&report).unwrap();
        assert_eq!(x86["requestedScope"], "machineProgramFilesX86");
        assert_eq!(x86["requestedInstallerArchitecture"], "x86");
        report.requested_scope = ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe;
        let user_mixed = serde_json::to_value(&report).unwrap();
        assert_eq!(
            user_mixed["requestedScope"],
            "currentUserLocalAppDataProgramsMixedPe"
        );
        assert_eq!(user_mixed["requestedInstallerArchitecture"], "x86");
        assert_eq!(user_mixed["schemaVersion"], x86["schemaVersion"]);
    }
}
