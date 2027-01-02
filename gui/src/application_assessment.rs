//! Desktop boundary for preparing and running a reviewed generic assessment.
use crate::results::{LocalChain, LocalLocationKind, contains_path, hold_existing_location};
use crate::{Phase, ResultOutcome, ResultView};
use aiw_admin_workflow::{
    ApprovalGate, ApprovalReview,
    application_assessment::{
        self, ApplicationAssessmentRun, PreparationPhase, PreparedApplicationAssessment,
    },
    approve_review, wait_for_start,
};
use aiw_orchestrator::{AiwError, RunLayout, RunOutcome};
use anyhow::{Result, anyhow, bail};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[allow(clippy::too_many_arguments)]
pub fn prepare(
    project: &Path,
    settings: &Path,
    source: &Path,
    inputs: &BTreeMap<String, PathBuf>,
    guest_agent: &Path,
    guest_agent_sha256: &str,
    evidence_parent: &Path,
    operator: &str,
    observe: &mut dyn FnMut(PreparationPhase),
) -> Result<PreparedApplicationAssessment> {
    use LocalLocationKind::{Directory, File, FileOrDirectory};

    let project = hold_location("assessment project file", project, File)?;
    let settings = hold_location("assessment settings file", settings, File)?;
    let source = hold_location("assessment application source", source, FileOrDirectory)?;
    let held_inputs = inputs
        .iter()
        .map(|(id, path)| {
            hold_location(&format!("file for assessment input {id}"), path, File)
                .map(|location| (id, location))
        })
        .collect::<Result<Vec<_>>>()?;
    let inputs = held_inputs
        .iter()
        .map(|(id, location)| (id.to_string(), location.resolved_path().to_path_buf()))
        .collect();
    let evidence_parent = hold_location("assessment evidence folder", evidence_parent, Directory)?;
    if contains_path(source.resolved_path(), evidence_parent.resolved_path()) {
        anyhow::bail!("Choose an evidence folder outside the application source.");
    }
    let guest_agent = hold_location("enrolled guest agent file", guest_agent, File)?;
    application_assessment::prepare_from_files_observing(
        project.resolved_path(),
        settings.resolved_path(),
        source.resolved_path(),
        &inputs,
        guest_agent.resolved_path(),
        guest_agent_sha256,
        evidence_parent.resolved_path(),
        operator,
        observe,
    )
    .map_err(|error| {
        // The desktop public-error adapter keeps only the outer detail for
        // untyped errors. Include the document reader's cause in that detail.
        if error.is::<AiwError>() {
            error
        } else {
            anyhow!("{error:#}")
        }
    })
}

fn hold_guided_source(
    source: &Path,
    kind: aiw_admin_workflow::guided_assessment::PortableKind,
) -> Result<LocalChain> {
    use aiw_admin_workflow::guided_assessment::PortableKind;
    hold_location(
        "application source",
        source,
        match kind {
            PortableKind::Folder => LocalLocationKind::Directory,
            PortableKind::Exe => LocalLocationKind::File,
        },
    )
}

pub fn inspect_executables(
    source: &Path,
    kind: aiw_admin_workflow::guided_assessment::PortableKind,
) -> Result<aiw_admin_workflow::guided_assessment::ExecutableChoices> {
    let source = hold_guided_source(source, kind)?;
    aiw_admin_workflow::guided_assessment::inspect_executables(source.resolved_path(), kind)
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedCheck {
    pub project: PathBuf,
    pub settings: PathBuf,
}

/// Author a check only inside an operator-selected folder outside the input tree.
pub fn save_basic_check(
    source: &Path,
    kind: aiw_admin_workflow::guided_assessment::PortableKind,
    pin: &str,
    entry: &str,
    mode: aiw_admin_workflow::guided_assessment::AssessmentMode,
    destination: &Path,
) -> Result<SavedCheck> {
    let source = hold_guided_source(source, kind)?;
    let parent = hold_location(
        "assessment evidence folder",
        destination,
        LocalLocationKind::Directory,
    )?;
    if contains_path(source.resolved_path(), parent.resolved_path()) {
        bail!("Choose an evidence folder outside the application source.");
    }
    use std::io::Write;
    let (project, settings) = aiw_admin_workflow::guided_assessment::author_basic_check(
        source.resolved_path(),
        kind,
        pin,
        entry,
        mode,
    )?;
    let root = aiw_windows_platform::CreatedWorkspaceDirectory::create_protected(
        parent.resolved_path(),
        &format!("portable-check-{}", uuid::Uuid::new_v4()),
    )?;
    for (name, bytes) in [
        ("project.json", serde_json::to_vec_pretty(&project)?),
        ("settings.json", serde_json::to_vec_pretty(&settings)?),
    ] {
        let mut file = root.create_file_new(name)?;
        file.as_file_mut().write_all(&bytes)?;
        file.as_file_mut().sync_all()?;
    }
    root.revalidate()?;
    Ok(SavedCheck {
        project: root.final_path().join("project.json"),
        settings: root.final_path().join("settings.json"),
    })
}

/// The same desktop path custody and Review → approval → Start gates are
/// used for the visible ordinary-user operator check, without a CLI recipe.
#[allow(clippy::too_many_arguments)]
pub fn run_guided_portable_operator(
    source: &Path,
    kind: aiw_admin_workflow::guided_assessment::PortableKind,
    pin: &str,
    entry: &str,
    seconds: u32,
    task: &str,
    mode: aiw_admin_workflow::guided_assessment::AssessmentMode,
    guest_agent: &Path,
    guest_agent_sha256: &str,
    evidence_parent: &Path,
    operator: &str,
    artifact: Option<aiw_admin_workflow::operator_artifact::OperatorArtifactSelection>,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    run_guided_portable_operator_with_state(
        source,
        kind,
        pin,
        entry,
        seconds,
        task,
        mode,
        guest_agent,
        guest_agent_sha256,
        evidence_parent,
        operator,
        artifact,
        None,
        gate,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_guided_portable_operator_with_state(
    source: &Path,
    kind: aiw_admin_workflow::guided_assessment::PortableKind,
    pin: &str,
    entry: &str,
    seconds: u32,
    task: &str,
    mode: aiw_admin_workflow::guided_assessment::AssessmentMode,
    guest_agent: &Path,
    guest_agent_sha256: &str,
    evidence_parent: &Path,
    operator: &str,
    artifact: Option<aiw_admin_workflow::operator_artifact::OperatorArtifactSelection>,
    state_scope: Option<aiw_admin_workflow::guided_assessment::OperatorStateScope>,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::{Directory, File};
    let source = hold_guided_source(source, kind)?;
    let agent = hold_location("enrolled guest agent file", guest_agent, File)?;
    let evidence = hold_location(
        "operator assessment evidence folder",
        evidence_parent,
        Directory,
    )?;
    if contains_path(source.resolved_path(), evidence.resolved_path()) {
        bail!("Choose an evidence folder outside the application source.");
    }
    gate.progress("Checking the measured application and preparing the requested visible session.");
    let contract = artifact
        .as_ref()
        .map(aiw_admin_workflow::operator_artifact::measure_operator_selection)
        .transpose()?;
    let project = aiw_admin_workflow::guided_assessment::author_operator_session_with_state(
        source.resolved_path(),
        kind,
        pin,
        entry,
        seconds,
        task,
        mode,
        contract,
        state_scope,
    )?;
    let prepared = aiw_admin_workflow::guided_assessment::prepare_operator_session(
        project,
        source.resolved_path(),
        agent.resolved_path(),
        guest_agent_sha256,
        evidence.resolved_path(),
        operator,
        artifact
            .as_ref()
            .and_then(|selection| selection.input.as_deref()),
    )?;
    run_prepared_portable_operator(prepared, gate)
}

fn run_prepared_portable_operator(
    prepared: aiw_admin_workflow::guided_assessment::PreparedPortableOperatorSession,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::{Directory, File};
    let seconds = prepared.seconds;
    let review = &prepared.review;
    let root = hold_location("operator session workspace", &review.workspace, Directory)?;
    let project = hold_location("retained operator project", &prepared.project_path, File)?;
    if application_assessment::read_assessment_project(project.resolved_path())? != prepared.project
    {
        bail!("Retained operator project changed before approval.");
    }
    let dispatch = dispatch_with_gate(gate, review, || {
        let file_check = prepared
            .operator_artifact
            .as_ref()
            .map(|contract| {
                format!(
                    " Save {} under {} before closing.",
                    contract.output.leaf,
                    aiw_admin_workflow::operator_artifact::PORTABLE_OPERATOR_ARTIFACT_GUEST_ROOT
                )
            })
            .unwrap_or_default();
        gate.progress(&format!("Starting the approved Sandbox. When the selected application window appears, use it and close it normally within {seconds} seconds.{file_check}"));
        match aiw_runner::start_approved_windows_sandbox(
            root.resolved_path(),
            project.resolved_path(),
            &prepared.project,
            &prepared.agent_sha256,
            1200,
        )? {
            aiw_runner::WsbApprovedExecution::PortableOperatorSession(_) => Ok(()),
            _ => bail!("Start returned a different workflow kind."),
        }
    })?;
    match dispatch {
        AssessmentDispatch::ApprovalDeclined | AssessmentDispatch::StartDeclined => Ok((
            Phase::Cancelled,
            operator_result_view(
                &review.run_id,
                &review.workspace,
                &review.evidence_root,
                ResultOutcome::NotRun,
                "Approval or Start declined. No application ran.".into(),
                String::new(),
            ),
        )),
        AssessmentDispatch::Attempted(start) => {
            gate.progress("Reopening the retained operator session report.");
            let report = aiw_runner::report_windows_sandbox_portable_operator_session(
                root.resolved_path(),
                &review.run_id,
                &prepared.project,
                &prepared.agent_sha256,
            );
            match report {
                Ok(report) => {
                    let (phase, mut result) =
                        render_operator_result(&review.workspace, &review.evidence_root, report)?;
                    result.live_generic_assessment = true;
                    Ok((phase, result))
                }
                Err(error) => Ok((
                    Phase::Failed,
                    operator_result_view(
                        &review.run_id,
                        &review.workspace,
                        &review.evidence_root,
                        ResultOutcome::Incomplete,
                        format!(
                            "Operator session evidence could not be verified: {error:#}. Preserve the retained workspace."
                        ),
                        start.err().map(|e| format!("{e:#}")).unwrap_or_default(),
                    ),
                )),
            }
        }
    }
}

fn operator_result_view(
    run_id: &str,
    workspace: &Path,
    evidence: &Path,
    outcome: ResultOutcome,
    summary: String,
    report_markdown: String,
) -> ResultView {
    ResultView {
        portable_operator_mode: None,
        live_generic_assessment: false,
        msi_discovery: None,
        msi_capture: None,
        msi_installed_operator: None,
        exe_install_capture: None,
        exe_installed_operator: None,
        assessment_report_run: None,
        outcome,
        run_id: run_id.into(),
        workspace: workspace.to_string_lossy().into_owned(),
        evidence_root: evidence.to_string_lossy().into_owned(),
        summary,
        can_export_document: false,
        report_markdown,
    }
}
fn render_operator_result(
    workspace: &Path,
    evidence: &Path,
    report: aiw_runner::WsbPortableOperatorSessionReport,
) -> Result<(Phase, ResultView)> {
    let verified = report.recorded_cleanup_verified == Some(true)
        && report.observation.as_ref().is_some_and(|o| o.passed());
    let phase = if report.recorded_outcome == Some(RunOutcome::Cancelled) {
        Phase::Cancelled
    } else {
        Phase::Completed
    };
    let restricted = report.requested_mode
        == aiw_admin_workflow::guided_assessment::AssessmentMode::ClassicAppContainer;
    let mode_label = if restricted {
        "Classic AppContainer"
    } else {
        "ordinary user"
    };
    let (outcome, summary) = if report.evidence_status == "notRun" {
        (
            ResultOutcome::NotRun,
            "No operator session execution was recorded. The requested task was not measured.",
        )
    } else if verified {
        (
            ResultOutcome::Verified,
            if restricted {
                if report.requested_artifact.is_some() {
                    "Visible application window, Low AppContainer root token, natural exit and profile cleanup observed. This is not a broad isolation verdict."
                } else {
                    "Visible application window, Low AppContainer root token, natural exit and profile cleanup observed. Your requested task was not independently measured. This is not a broad isolation verdict."
                }
            } else if report.requested_artifact.is_some() {
                "Visible application window, ordinary-user token, natural exit and cleanup observed. This is not an isolation verdict."
            } else {
                "Visible application window, ordinary-user token, natural exit and cleanup observed. Your requested task was not independently measured. This is not an isolation verdict."
            },
        )
    } else {
        (
            ResultOutcome::Incomplete,
            if report.requested_artifact.is_some() {
                "The operator session did not satisfy all reviewed checks. Inspect the retained window, exit, cleanup and file-check observations and diagnostic."
            } else {
                "The operator session did not produce fully verified window, exit and cleanup observations. Review the retained diagnostics. The requested task was not independently measured."
            },
        )
    };
    let summary = if let Some(requested) = &report.requested_artifact {
        let state = if report
            .observation
            .as_ref()
            .and_then(|o| o.operator_artifact.as_ref())
            == Some(requested)
        {
            "Saved file matched the reviewed size and SHA-256."
        } else {
            "The reviewed saved file was not verified."
        };
        format!(
            "{summary} {state} Expected file: {} ({} bytes, SHA-256 {}). Other task details are not independently measured.",
            requested.output.leaf, requested.output.size_bytes, requested.output.sha256
        )
    } else {
        summary.into()
    };
    let summary = if report.requested_state_scope.is_some() {
        if report.state_changes.is_some() {
            format!(
                "{summary} Reviewed metadata snapshots are retained; consult Observed settings changes. Incomplete roots or views remain unknown."
            )
        } else {
            format!(
                "{summary} The reviewed settings comparison was not fully measured; no unchanged-state claim."
            )
        }
    } else {
        summary
    };
    let summary = format!(
        "{summary} Requested: {mode_label}, {} (up to {} seconds). Task: {}. The reviewed plan uses a read-only staged copy.",
        report.requested_executable, report.requested_use_seconds, report.requested_task
    );
    let summary = if report.requested_architecture
        == aiw_admin_workflow::guided_assessment::ApplicationArchitecture::X86
    {
        let measured = report
            .observation
            .as_ref()
            .and_then(|o| o.process.as_ref())
            .and_then(|process| process.wow64_architecture.as_ref())
            .is_some_and(|wow64| wow64.process_machine == 0x014c && wow64.native_machine == 0x8664);
        let fact = if measured {
            "Actual root observed as x86 running on the x64 guest (WOW64)."
        } else {
            "Actual x86-on-x64 WOW64 root evidence was not verified."
        };
        format!(
            "{summary} Reviewed architecture: x86. {fact} Retained Results can prepare an unsigned MSIX packaging source. Verify a separately signed copy and use Test Package to measure its packaged runtime; neither is proven by this assessment. x86 unattended/basic assessment remains unsupported; EXE installer capture has separate reviewed mixed-architecture machine and current-user scopes."
        )
    } else {
        summary
    };
    let reusable = report.recorded_outcome.is_some()
        && report.recorded_cleanup_verified == Some(true)
        && report.evidence_status != "notRun";
    let mut result = operator_result_view(
        &report.run_id,
        workspace,
        evidence,
        outcome,
        summary,
        serde_json::to_string_pretty(&report)?,
    );
    result.portable_operator_mode = reusable.then(|| {
        if restricted {
            "classicAppContainer".into()
        } else {
            "ordinary".into()
        }
    });
    Ok((phase, result))
}

/// Retained operator locator: keep the workspace/project custody leases alive
/// across read-only report and repeat preparation operations.
pub(crate) struct OpenOperatorRun {
    pub root: LocalChain,
    _project_location: LocalChain,
    pub project: aiw_admin_workflow::guided_assessment::Project,
    pub agent: String,
}

pub(crate) fn open_operator_run(workspace: &Path, run_id: &str) -> Result<Option<OpenOperatorRun>> {
    use LocalLocationKind::{Directory, File};
    let root = hold_location("retained application workspace", workspace, Directory)?;
    let layout = RunLayout::new(root.resolved_path(), run_id)?;
    let plan = layout.read_plan()?;
    let agent = match plan.actions.get(2) {
        Some(aiw_orchestrator::PlannedAction::ExecuteWindowsSandboxPortableOperatorSession {
            guest_agent_sha256,
            ..
        }) => guest_agent_sha256.clone(),
        _ => return Ok(None),
    };
    let evidence = root
        .resolved_path()
        .parent()
        .ok_or_else(|| anyhow!("Retained operator workspace parent missing"))?;
    let project_location = hold_location(
        "retained operator project",
        &evidence.join("project.json"),
        File,
    )?;
    let project =
        application_assessment::read_assessment_project(project_location.resolved_path())?;
    Ok(Some(OpenOperatorRun {
        root,
        _project_location: project_location,
        project,
        agent,
    }))
}

pub fn load_portable_operator_result(
    workspace: &Path,
    run_id: &str,
) -> Result<Option<(Phase, ResultView)>> {
    let Some(run) = open_operator_run(workspace, run_id)? else {
        return Ok(None);
    };
    let root = run.root.resolved_path();
    let evidence = root
        .parent()
        .ok_or_else(|| anyhow!("Retained operator workspace parent missing"))?;
    let report = aiw_runner::report_windows_sandbox_portable_operator_session(
        root,
        run_id,
        &run.project,
        &run.agent,
    )?;
    render_operator_result(root, evidence, report).map(Some)
}

pub fn run_repeat_portable_operator(
    workspace: &Path,
    run_id: &str,
    operator: &str,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    gate.progress("Rechecking the prior exact source and enrolled guest agent. Preparing a fresh review in the other mode.");
    let prepared = {
        let run = open_operator_run(workspace, run_id)?
            .ok_or_else(|| anyhow!("Choose a retained portable operator session."))?;
        let root = run.root.resolved_path();
        let parent = root
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| anyhow!("Retained operator evidence parent missing"))?;
        let parent = hold_location(
            "fresh operator evidence parent",
            parent,
            LocalLocationKind::Directory,
        )?;
        aiw_runner::with_verified_portable_operator_repeat(
            root,
            run_id,
            &run.project,
            &run.agent,
            |repeat| {
                aiw_admin_workflow::guided_assessment::prepare_operator_session_for_scenario(
                    repeat.project,
                    &repeat.scenario_id,
                    &repeat.source,
                    &repeat.guest_agent,
                    &repeat.guest_agent_sha256,
                    parent.resolved_path(),
                    operator,
                    repeat.artifact_input.as_deref(),
                )
            },
        )??
    };
    run_prepared_portable_operator(prepared, gate)
}

/// Package-first authoring is data-only. The exact selected source and existing
/// output parent are held and the shared exporter remeasures the content and PE.
pub fn export_direct_packaging_source(
    source: &Path,
    kind: aiw_admin_workflow::guided_assessment::PortableKind,
    manifest_sha256: &str,
    entry: &str,
    mode: aiw_admin_workflow::guided_assessment::AssessmentMode,
    output_parent: &Path,
    package_id: &str,
) -> Result<(PathBuf, String)> {
    let source = hold_guided_source(source, kind)?;
    let output_parent = hold_location(
        "packaging source destination",
        output_parent,
        LocalLocationKind::Directory,
    )?;
    if contains_path(source.resolved_path(), output_parent.resolved_path()) {
        bail!("Choose a packaging source destination outside the application source.");
    }
    aiw_admin_workflow::guided_assessment::export_direct_packaging_source(
        source.resolved_path(),
        kind,
        manifest_sha256,
        entry,
        mode,
        output_parent.resolved_path(),
        package_id,
    )
}

/// Prepare only a new data-only package source from a verified retained
/// operator result. Never revisit the original app path, execute a check,
/// include task files or carry forward a prior approval.
pub fn export_operator_packaging_source(
    workspace: &Path,
    run_id: &str,
    output_parent: &Path,
    package_id: &str,
) -> Result<(PathBuf, String)> {
    let run = open_operator_run(workspace, run_id)?
        .ok_or_else(|| anyhow!("Choose a retained portable operator session."))?;
    let root = run.root.resolved_path();
    let output_parent = hold_location(
        "packaging source destination",
        output_parent,
        LocalLocationKind::Directory,
    )?;
    let retained_parent = root
        .parent()
        .ok_or_else(|| anyhow!("Retained operator workspace parent missing"))?;
    if contains_path(retained_parent, output_parent.resolved_path()) {
        bail!("Choose a new destination outside the retained operator evidence folder.");
    }
    aiw_runner::with_verified_portable_operator_package_source(
        root,
        run_id,
        &run.project,
        &run.agent,
        |retained| {
            aiw_admin_workflow::guided_assessment::export_operator_packaging_source(
                retained,
                output_parent.resolved_path(),
                package_id,
            )
        },
    )?
}

/// Export selected portable inputs, not an assessment result or approval.
pub fn export_portable_replay(
    project: &Path,
    settings: &Path,
    source: &Path,
    inputs: &BTreeMap<String, PathBuf>,
    output_parent: &Path,
    package_id: &str,
    expected_semantic_sha256: &str,
) -> Result<(PathBuf, String)> {
    use LocalLocationKind::{Directory, File};
    use aiw_admin_workflow::application_package::export_package_with_pin;

    let project = hold_location("assessment project file", project, File)?;
    let settings = hold_location("assessment settings file", settings, File)?;
    let source = hold_location("portable application folder", source, Directory)?;
    let parent = hold_location("package destination", output_parent, Directory)?;
    if contains_path(source.resolved_path(), parent.resolved_path()) {
        bail!("Choose a destination outside the application folder.");
    }
    let held_inputs = inputs
        .iter()
        .map(|(id, path)| hold_location("assessment input file", path, File).map(|file| (id, file)))
        .collect::<Result<Vec<_>>>()?;
    let inputs = held_inputs
        .iter()
        .map(|(id, file)| (id.to_string(), file.resolved_path().to_path_buf()))
        .collect();
    let (project, settings) = application_assessment::read_assessment_configuration(
        project.resolved_path(),
        settings.resolved_path(),
    )?;
    export_package_with_pin(
        &project,
        &settings,
        source.resolved_path(),
        &inputs,
        parent.resolved_path(),
        package_id,
        Some(expected_semantic_sha256),
    )
}

pub fn prepare_portable_replay(
    package: &Path,
    expected_manifest_sha256: &str,
    guest_agent: &Path,
    guest_agent_sha256: &str,
    evidence_parent: &Path,
    operator: &str,
) -> Result<PreparedApplicationAssessment> {
    use LocalLocationKind::{Directory, File};

    let package = hold_location("reviewed replay package", package, Directory)?;
    let evidence_parent = hold_location("assessment evidence folder", evidence_parent, Directory)?;
    if contains_path(package.resolved_path(), evidence_parent.resolved_path()) {
        bail!("Choose an evidence folder outside the replay package.");
    }
    let guest_agent = hold_location("enrolled guest agent file", guest_agent, File)?;
    let prepared = application_assessment::prepare_package_for_review_with_manifest_sha256(
        package.resolved_path(),
        Some(expected_manifest_sha256),
        guest_agent.resolved_path(),
        guest_agent_sha256,
        evidence_parent.resolved_path(),
        operator,
    )
    .map_err(|error| anyhow!("{error:#}"))?;
    if !prepared.has_retained_replay_preparation() {
        bail!(
            "The replay preparation receipt was not retained. Do not start this run. Inspect workspace {} (run {}).",
            prepared.run.workspace.display(),
            prepared.run.run_id,
        );
    }
    Ok(prepared)
}

/// Recheck the package, prepare install-only, and reuse the desktop's two explicit gates.
pub fn run_msi_replay(
    package: &Path,
    manifest_sha256: &str,
    guest_agent: &Path,
    guest_agent_sha256: &str,
    evidence_parent: &Path,
    operator: &str,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::{Directory, File};
    if operator.trim().is_empty() {
        bail!("Enter the operator identity.");
    }
    let package = hold_location("reviewed MSI replay package", package, Directory)?;
    let evidence_parent = hold_location("assessment evidence folder", evidence_parent, Directory)?;
    if contains_path(package.resolved_path(), evidence_parent.resolved_path()) {
        bail!("Choose an evidence folder outside the replay package.");
    }
    let agent = hold_location("enrolled guest agent file", guest_agent, File)?;
    let verified = aiw_admin_workflow::msi_replay_package::verify_package(
        package.resolved_path(),
        manifest_sha256,
    )?;
    let project = hold_location(
        "reviewed MSI replay installation project",
        &package.resolved_path().join("install.jsn"),
        File,
    )?;
    gate.progress("Preparing a fresh install-only MSI replay.");
    let prepared = verified.prepare(
        agent.resolved_path(),
        guest_agent_sha256,
        evidence_parent.resolved_path(),
        None,
    )?;
    run_prepared_msi(
        prepared,
        project.resolved_path(),
        guest_agent_sha256,
        operator,
        MsiInstallInput::Replay(manifest_sha256),
        gate,
    )
}

pub fn run_new_msi(
    source: &Path,
    scope: aiw_admin_workflow::msi_replay_package::InstallScope,
    agent: &Path,
    pin: &str,
    parent: &Path,
    operator: &str,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::{Directory, File};
    if operator.trim().is_empty() {
        bail!("Enter the operator identity.");
    }
    let parent = hold_location("evidence folder", parent, Directory)?;
    let agent = hold_location("enrolled guest agent file", agent, File)?;
    gate.progress("Measuring the MSI and staging an install-only assessment.");
    let (prepared, path, hash) = {
        let source = hold_location("selected MSI", source, File)?;
        aiw_admin_workflow::msi_replay_package::prepare_new_install(
            source.resolved_path(),
            scope,
            agent.resolved_path(),
            pin,
            parent.resolved_path(),
        )?
    };
    let project = hold_location("generated install project", &path, File)?;
    run_prepared_msi(
        prepared,
        project.resolved_path(),
        pin,
        operator,
        MsiInstallInput::New { hash: &hash, scope },
        gate,
    )
}

/// Inspect the local selected MSI through the same protected path rules as preparation.
pub fn inspect_msi_intake(
    source: &Path,
) -> Result<aiw_admin_workflow::msi_replay_package::MsiIntakeInspection> {
    let source = hold_location("selected MSI", source, LocalLocationKind::File)?;
    aiw_admin_workflow::msi_replay_package::inspect_msi_intake(source.resolved_path())
}

/// Guided desktop MSI preparation shares the existing install and capture execution paths.
/// Inspection identity is verified from the same held MSI used by the staging service.
pub fn run_guided_msi(
    source: &Path,
    selection: &aiw_admin_workflow::msi_replay_package::GuidedMsiSelection,
    agent: &Path,
    pin: &str,
    parent: &Path,
    operator: &str,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::{Directory, File};
    if operator.trim().is_empty() {
        bail!("Enter the operator identity.");
    }
    let pin = pin.to_ascii_lowercase();
    let parent = hold_location("evidence folder", parent, Directory)?;
    let agent = hold_location("enrolled guest agent file", agent, File)?;
    gate.progress("Rechecking the selected MSI declaration and preparing the chosen purpose. Nothing has started.");
    let (prepared, path, hash, scope) = {
        let source = hold_location("selected MSI", source, File)?;
        aiw_admin_workflow::msi_replay_package::prepare_guided_install(
            source.resolved_path(),
            selection,
            agent.resolved_path(),
            &pin,
            parent.resolved_path(),
        )?
    };
    if selection.capture_root_relative_path.is_some() {
        crate::msi_capture::run_prepared_capture(prepared, &path, &pin, operator, gate)
    } else {
        let project = hold_location("generated install project", &path, File)?;
        run_prepared_msi(
            prepared,
            project.resolved_path(),
            &pin,
            operator,
            MsiInstallInput::New { hash: &hash, scope },
            gate,
        )
    }
}

enum MsiInstallInput<'a> {
    Replay(&'a str),
    New {
        hash: &'a str,
        scope: aiw_admin_workflow::msi_replay_package::InstallScope,
    },
}

fn run_prepared_msi(
    prepared: aiw_runner::PreparedWsbArtifacts,
    project_path: &Path,
    guest_agent_sha256: &str,
    operator: &str,
    source: MsiInstallInput<'_>,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    let workspace = PathBuf::from(&prepared.receipt.workspace.root.final_path);
    let run_id = prepared.receipt.run_id;
    let evidence_root = workspace.clone();
    let (mut recipe, project_hint, failure_code, failure_stage) = match source {
        MsiInstallInput::Replay(pin) => (
            serde_json::json!({"packageManifestSha256":pin}),
            "the reviewed bundle's install.jsn",
            "AIW_DESKTOP_MSI_REPLAY_FAILED",
            "desktopMsiReplay",
        ),
        MsiInstallInput::New { hash, scope } => (
            serde_json::json!({"installerSha256":hash,"requestedInstallScope":scope}),
            "install.jsn in the run's sibling -inputs folder",
            "AIW_DESKTOP_MSI_PREPARATION_FAILED",
            "desktopMsiAssessment",
        ),
    };
    recipe["scope"] = "install-only MSI discovery; no application launch".into();
    recipe["guestAgentSha256"] = guest_agent_sha256.into();
    recipe["mappings"] = serde_json::to_value(&prepared.wsb_plan.mappings)?;
    // The prepared compiler output supplies the actual scope and guest time limit,
    // including a custom install deadline in a reviewed replay bundle.
    if let Some(msi) = &prepared.receipt.msi {
        use aiw_admin_workflow::msi_replay_package::InstallScope;
        let scope = if msi.scenario.is_current_user_msi() {
            Some(InstallScope::CurrentUser)
        } else if msi.scenario.is_generic_install_only() {
            Some(InstallScope::Machine)
        } else {
            None
        };
        if let Some(scope) = scope {
            recipe["schemaVersion"] = "aiw.dev/msi-install-review/v0alpha1".into();
            recipe["installScope"] = serde_json::to_value(scope)?;
            recipe["installTimeoutSeconds"] = msi.scenario.install_timeout_seconds.into();
        }
    }
    let review = ApprovalReview {
        run_id,
        workspace,
        evidence_root,
        recipe,
        proposed_approval: aiw_orchestrator::ApprovalRecord::for_plan(
            &prepared.run_plan,
            operator.trim(),
            prepared.receipt.created_at,
        )?,
        plan: prepared.run_plan,
    };
    let operation = (|| {
        let mut discovery = None;
        let dispatch = dispatch_with_gate(gate, &review, || {
            gate.progress("Starting the approved install-only MSI assessment.");
            let parsed = serde_json::from_slice(&std::fs::read(project_path)?)?;
            let result = aiw_runner::start_approved_windows_sandbox(
                &review.workspace,
                project_path,
                &parsed,
                guest_agent_sha256,
                1200,
            )?;
            let aiw_runner::WsbApprovedExecution::ImportedMsi(result) = result else {
                bail!("Start returned a different workflow kind");
            };
            if result.scenario.install_exit_code != 0 || !result.cleanup_complete {
                bail!("Successful MSI installation or verified cleanup is missing");
            }
            // Use the same retained verifier as Results. It also requires a
            // successful scenario, no application launch, and authenticated evidence.
            discovery = Some(
                crate::retained_assessments::load_msi_install_discovery(
                    &review.workspace,
                    &review.run_id,
                    project_path,
                    guest_agent_sha256,
                )
                .map_err(anyhow::Error::msg)?,
            );
            Ok(())
        })?;
        let (phase, outcome, summary) = match dispatch {
            AssessmentDispatch::ApprovalDeclined => (
                Phase::Cancelled,
                ResultOutcome::NotRun,
                "Approval was not recorded. No installer ran.",
            ),
            AssessmentDispatch::StartDeclined => (
                Phase::Cancelled,
                ResultOutcome::NotRun,
                "Start was not requested. No installer ran.",
            ),
            AssessmentDispatch::Attempted(result) => {
                result?;
                (
                    Phase::Completed,
                    ResultOutcome::Verified,
                    "Install-only discovery and cleanup verified. No application was launched.",
                )
            }
        };
        let report_markdown = if let Some(verified) = &discovery {
            let report = &verified.report;
            let scan = if report.discovery.current_user.is_some() {
                "Launch candidate scanning is not performed for per-user installs."
            } else if report.discovery.candidate_scan_complete {
                "The bounded candidate scan completed."
            } else {
                "The bounded candidate scan was incomplete."
            };
            format!(
                "# MSI installation\n\n{summary}\n\n{scan} {} eligible launch candidates.\n\nSelect View install results to reopen verified discovery. To reopen later, use this workspace and run ID, the install project ({project_hint}), and the same enrolled guest-agent pin.",
                report.discovery.candidates.len()
            )
        } else {
            summary.to_owned()
        };
        Ok((
            phase,
            ResultView {
                portable_operator_mode: None,
                outcome,
                live_generic_assessment: false,
                msi_capture: None,
                msi_installed_operator: None,
                exe_install_capture: None,
                exe_installed_operator: None,
                msi_discovery: discovery.map(|verified| crate::MsiDiscoveryLocator {
                    project: project_path.to_owned(),
                    guest_agent_sha256: guest_agent_sha256.to_owned(),
                    receipt_sha256: verified.receipt_sha256,
                    evidence_root_hash: verified.evidence_root_hash,
                }),
                assessment_report_run: None,
                run_id: review.run_id.clone(),
                workspace: review.workspace.display().to_string(),
                evidence_root: review.evidence_root.display().to_string(),
                summary: summary.into(),
                can_export_document: false,
                report_markdown,
            },
        ))
    })();
    operation.map_err(|error: anyhow::Error| {
        anyhow!(AiwError {
            code: failure_code.into(),
            summary: "The staged MSI installation needs attention".into(),
            stage: failure_stage.into(),
            run_id: Some(review.run_id.into()),
            retryable: false,
            remediation: "Inspect this retained run before retrying.".into(),
            detail: format!(
                "{error:#}\nWorkspace {}\nEvidence {}",
                review.workspace.display(),
                review.evidence_root.display()
            )
            .into(),
        })
    })
}

pub fn run_with_gate(
    prepared: PreparedApplicationAssessment,
    gate: &dyn ApprovalGate,
    mut observe_wait: impl FnMut(&ApplicationAssessmentRun, bool),
) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::{Directory, File};

    let run = &prepared.run;
    let outcome = (|| {
        // Bind the exact prepared Windows workspace and retain the local
        // ancestry, immutable project bytes, and locator through both gates.
        let workspace = prepared.hold_workspace()?;
        let _project = hold_location("retained project file", &run.project_path, File)?;
        let _locator = hold_location(
            "assessment locator",
            &run.evidence_root.join("application-assessment.json"),
            File,
        )?;
        let layout = RunLayout::new(workspace.root_path(), &run.run_id)?;
        let _journal = hold_location("assessment run folder", &layout.run_dir(), Directory)?;
        // Start reads the preparation bundle and the imported journal plan.
        // Freeze both copies and the import receipt before comparing the plan.
        let _bundle = ["preparation.json", "plan.json", "wsb-plan.json"]
            .into_iter()
            .map(|leaf| workspace.reopen_root_file_readonly(leaf))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let _plan = hold_location("imported assessment plan", &layout.plan_path(), File)?;
        let _import = hold_location(
            "assessment planning import receipt",
            &layout.wsb_planning_import_path(),
            File,
        )?;
        workspace.revalidate()?;
        run.project()?;
        if application_assessment::open_retained(&run.workspace, &run.run_id)? != *run {
            bail!("retained assessment locator changed after preparation");
        }
        if layout.read_plan()? != prepared.review.plan {
            bail!("imported assessment plan changed after preparation");
        }

        let dispatch = dispatch_with_gate(gate, &prepared.review, || {
            gate.progress("Starting the approved assessment in Windows Sandbox.");
            workspace.revalidate()?;
            match application_assessment::start_with_session_observer(run, &mut |waiting| {
                observe_wait(run, waiting);
            })? {
                aiw_runner::WsbApprovedExecution::ApplicationAssessment(_) => Ok(()),
                _ => bail!("Start returned a different workflow kind"),
            }
        })?;
        gate.progress("Verifying the retained assessment report.");
        assessment_result(run, dispatch)
    })();
    outcome.map_err(|error| {
        anyhow!(AiwError {
            code: "AIW_DESKTOP_ASSESSMENT_REVIEW_FAILED".into(),
            summary: "The staged assessment needs attention".into(),
            stage: "desktopAssessmentReview".into(),
            run_id: Some(run.run_id.clone().into()),
            retryable: false,
            remediation:
                "Preserve the retained evidence and inspect this exact run before retrying.".into(),
            detail: format!(
                "{error:#}\nWorkspace {}\nEvidence {}",
                run.workspace.display(),
                run.evidence_root.display()
            )
            .into(),
        })
    })
}

#[derive(Debug)]
pub(crate) enum AssessmentDispatch {
    ApprovalDeclined,
    StartDeclined,
    Attempted(Result<()>),
}

pub(crate) fn dispatch_with_gate(
    gate: &dyn ApprovalGate,
    review: &ApprovalReview,
    start: impl FnOnce() -> Result<()>,
) -> Result<AssessmentDispatch> {
    if !approve_review(gate, review)? {
        return Ok(AssessmentDispatch::ApprovalDeclined);
    }
    if !wait_for_start(gate, review)? {
        return Ok(AssessmentDispatch::StartDeclined);
    }
    Ok(AssessmentDispatch::Attempted(start()))
}

fn assessment_result(
    run: &ApplicationAssessmentRun,
    dispatch: AssessmentDispatch,
) -> Result<(Phase, ResultView)> {
    let report = application_assessment::report(run);
    let verified = report
        .as_ref()
        .is_ok_and(|report| report.has_verified_workflow());
    let cleanup_verified = report
        .as_ref()
        .is_ok_and(|report| report.recorded_cleanup_verified == Some(true));
    let recorded_cancelled = report
        .as_ref()
        .is_ok_and(|report| report.recorded_outcome == Some(RunOutcome::Cancelled));
    let evidence_status = report
        .as_ref()
        .ok()
        .map(|report| report.evidence_status.as_str());
    let (phase, outcome, mut summary) = match dispatch {
        AssessmentDispatch::ApprovalDeclined => (
            Phase::Cancelled,
            cancelled_assessment_outcome(verified, evidence_status),
            "Approval cancelled in this desktop workflow. Review the retained assessment state below.".into(),
        ),
        AssessmentDispatch::StartDeclined => (
            Phase::Cancelled,
            cancelled_assessment_outcome(verified, evidence_status),
            "Start cancelled in this desktop workflow. Review the retained assessment state below.".into(),
        ),
        AssessmentDispatch::Attempted(_) if recorded_cancelled && cleanup_verified => (
            Phase::Cancelled,
            ResultOutcome::Incomplete,
            "The retained report records cancellation and verifies cleanup for the exact Windows Sandbox session.".into(),
        ),
        AssessmentDispatch::Attempted(Err(error)) => (
            Phase::Failed,
            ResultOutcome::Incomplete,
            format!("Start stopped. Preserve the retained evidence and inspect this exact run before retrying.\n\n{error:#}"),
        ),
        AssessmentDispatch::Attempted(Ok(())) if verified => (
            Phase::Completed,
            ResultOutcome::Verified,
            "The declared workflow and recorded cleanup were verified. Review the coverage gaps in the report.".into(),
        ),
        AssessmentDispatch::Attempted(Ok(())) if cleanup_verified => (
            Phase::Completed,
            ResultOutcome::Incomplete,
            "Recorded cleanup was verified. Review the workflow state and coverage gaps in the report.".into(),
        ),
        AssessmentDispatch::Attempted(Ok(())) => (
            Phase::Failed,
            ResultOutcome::Incomplete,
            "Preserve the retained evidence and inspect this exact run's cleanup state before retrying.".into(),
        ),
    };
    let (report_markdown, assessment_report_run) = match report {
        Ok(report) => (serde_json::to_string_pretty(&report)?, Some(run.clone())),
        Err(error) => {
            summary.push_str(&format!("\n\nReport verification stopped. {error:#}"));
            (String::new(), None)
        }
    };
    Ok((
        phase,
        ResultView {
            portable_operator_mode: None,
            outcome,
            live_generic_assessment: true,
            msi_discovery: None,
            msi_capture: None,
            msi_installed_operator: None,
            exe_install_capture: None,
            exe_installed_operator: None,
            assessment_report_run,
            run_id: run.run_id.clone(),
            workspace: run.workspace.to_string_lossy().into_owned(),
            evidence_root: run.evidence_root.to_string_lossy().into_owned(),
            summary,
            can_export_document: false,
            report_markdown,
        },
    ))
}

fn cancelled_assessment_outcome(verified: bool, evidence_status: Option<&str>) -> ResultOutcome {
    match (verified, evidence_status) {
        (true, _) => ResultOutcome::Verified,
        (false, Some("notRun")) => ResultOutcome::NotRun,
        (false, _) => ResultOutcome::Incomplete,
    }
}

fn hold_location(label: &str, path: &Path, kind: LocalLocationKind) -> Result<LocalChain> {
    hold_existing_location(path, kind)
        .map_err(|error| anyhow!("Could not hold the {label}. {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Controller, Review};
    use aiw_orchestrator::{
        APPLICATION_CHANNEL_START_INTENT_FILE, ApprovalRecord, PlannedAction, RecoveryStatus,
        RunLifecycleKind, RunPlan,
    };
    use serde_json::{Value, json};
    use std::{
        cell::Cell,
        fs,
        time::{Duration, Instant},
    };

    struct OwnedFixture(PathBuf);

    impl Drop for OwnedFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // Header-only, never executed: bounded PE32 and PE32+ facts.
    fn inert_pe_header(machine: u16, magic: u16, size: u16) -> Vec<u8> {
        let mut b = vec![0u8; 200];
        b[0..2].copy_from_slice(b"MZ");
        b[60..64].copy_from_slice(&64u32.to_le_bytes());
        b[64..68].copy_from_slice(b"PE\0\0");
        b[68..70].copy_from_slice(&machine.to_le_bytes());
        b[84..86].copy_from_slice(&size.to_le_bytes());
        b[86..88].copy_from_slice(&2u16.to_le_bytes());
        b[88..90].copy_from_slice(&magic.to_le_bytes());
        b
    }

    #[test]
    fn direct_packaging_desktop_wrapper_reopens_exact_measured_source_without_run() {
        use aiw_admin_workflow::{
            application_package::review_package_with_manifest_sha256,
            guided_assessment::{AssessmentMode, PortableKind},
        };
        let root = std::env::temp_dir().join(format!(
            "aiw-desktop-package-first-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&root).unwrap();
        let fixture = OwnedFixture(root);
        let source = fixture.0.join("source");
        let output = fixture.0.join("output");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&output).unwrap();
        let x86 = inert_pe_header(0x014c, 0x10b, 96);
        let x64 = inert_pe_header(0x8664, 0x20b, 112);
        fs::write(source.join("legacy.exe"), &x86).unwrap();
        fs::write(source.join("companion.txt"), b"data only").unwrap();
        let modern = fixture.0.join("modern.exe");
        fs::write(&modern, &x64).unwrap();
        let choices = inspect_executables(&source, PortableKind::Folder).unwrap();
        assert!(
            export_direct_packaging_source(
                &source,
                PortableKind::Folder,
                &choices.manifest_sha256,
                "legacy.exe",
                AssessmentMode::Ordinary,
                &source,
                "nested"
            )
            .is_err()
        );
        assert!(
            export_direct_packaging_source(
                &source,
                PortableKind::Folder,
                &"0".repeat(64),
                "legacy.exe",
                AssessmentMode::Ordinary,
                &output,
                "drift"
            )
            .is_err()
        );
        assert!(!output.join("drift").exists());
        for (kind, path, entry, architecture, bytes, mode, leaf) in [
            (
                PortableKind::Folder,
                source.as_path(),
                "legacy.exe",
                "x86",
                &x86,
                AssessmentMode::ClassicAppContainer,
                "x86-source",
            ),
            (
                PortableKind::Exe,
                modern.as_path(),
                "payload.exe",
                "x64",
                &x64,
                AssessmentMode::Ordinary,
                "x64-source",
            ),
        ] {
            let selected = inspect_executables(path, kind).unwrap();
            let (package, pin) = export_direct_packaging_source(
                path,
                kind,
                &selected.manifest_sha256,
                entry,
                mode,
                &output,
                leaf,
            )
            .unwrap();
            let review = review_package_with_manifest_sha256(&package, Some(&pin)).unwrap();
            let review = serde_json::to_value(review).unwrap();
            assert_eq!(review["packageManifestSha256"], pin);
            assert_eq!(review["packagingOnly"], true);
            assert_eq!(review["architecture"], architecture);
            assert_eq!(review["mode"], serde_json::to_value(mode).unwrap());
            assert_eq!(review["steps"][1]["relativePath"], entry);
            assert_eq!(
                fs::read(package.join("payload").join(entry)).unwrap(),
                *bytes
            );
            assert!(
                export_direct_packaging_source(
                    path,
                    kind,
                    &selected.manifest_sha256,
                    entry,
                    mode,
                    &output,
                    leaf
                )
                .is_err()
            );
        }
        assert_eq!(fs::read_dir(&output).unwrap().count(), 2);
    }

    #[test]
    fn guided_operator_architecture_is_measured_from_held_pe_and_x86_basic_is_refused() {
        use aiw_admin_workflow::guided_assessment::{
            ApplicationArchitecture, AssessmentMode, PortableKind, author_operator_session_for_mode,
        };
        let root =
            std::env::temp_dir().join(format!("aiw-guided-architecture-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let fixture = OwnedFixture(root);
        let source = fixture.0.join("source");
        let output = fixture.0.join("output");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&output).unwrap();
        let old = source.join("legacy.exe");
        fs::write(&old, inert_pe_header(0x014c, 0x10b, 96)).unwrap();
        fs::write(
            source.join("modern.exe"),
            inert_pe_header(0x8664, 0x20b, 112),
        )
        .unwrap();
        fs::write(source.join("unrecognized.exe"), b"not a PE").unwrap();
        let choices = inspect_executables(&source, PortableKind::Folder).unwrap();
        assert_eq!(
            choices.architectures.get("legacy.exe"),
            Some(&ApplicationArchitecture::X86)
        );
        assert_eq!(
            choices.architectures.get("modern.exe"),
            Some(&ApplicationArchitecture::X64)
        );
        assert!(!choices.architectures.contains_key("unrecognized.exe"));
        for (kind, path, entry) in [
            (PortableKind::Folder, source.as_path(), "legacy.exe"),
            (PortableKind::Exe, old.as_path(), "payload.exe"),
        ] {
            let inspected = inspect_executables(path, kind).unwrap();
            assert_eq!(
                inspected.architectures.get(entry),
                Some(&ApplicationArchitecture::X86)
            );
            for mode in [
                AssessmentMode::Ordinary,
                AssessmentMode::ClassicAppContainer,
            ] {
                let authored = author_operator_session_for_mode(
                    path,
                    kind,
                    &inspected.manifest_sha256,
                    entry,
                    120,
                    "Use the application",
                    mode,
                    None,
                )
                .unwrap();
                assert_eq!(
                    serde_json::to_value(&authored).unwrap()["application"]["architecture"],
                    "x86"
                );
                let error =
                    save_basic_check(path, kind, &inspected.manifest_sha256, entry, mode, &output)
                        .err()
                        .expect("x86 basic unsupported");
                assert!(error.to_string().contains("x86"));
            }
        }
        assert!(
            author_operator_session_for_mode(
                &source,
                PortableKind::Folder,
                &choices.manifest_sha256,
                "unrecognized.exe",
                120,
                "Use",
                AssessmentMode::Ordinary,
                None
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(&output).unwrap().count(), 0);
    }
    #[test]
    fn guided_documents_reopen_via_existing_preview_and_refuse_stale_selection() {
        use aiw_admin_workflow::guided_assessment::{AssessmentMode, PortableKind};
        let scratch =
            std::env::temp_dir().join(format!("aiw-guided-check-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&scratch).unwrap();
        let tmp = OwnedFixture(scratch);
        let source = tmp.0.join("source");
        let output = tmp.0.join("output");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&output).unwrap();
        let exe = source.join("tool.exe");
        fs::write(&exe, b"test input not a program").unwrap();
        fs::write(source.join("note.txt"), b"not eligible").unwrap();
        fs::write(source.join("also.exe"), b"other executable").unwrap();
        let listing = inspect_executables(&source, PortableKind::Folder).unwrap();
        assert_eq!(listing.executables, ["also.exe", "tool.exe"]);
        assert!(
            save_basic_check(
                &source,
                PortableKind::Folder,
                &listing.manifest_sha256,
                "note.txt",
                AssessmentMode::Ordinary,
                &output
            )
            .is_err()
        );
        fs::write(source.join("note.txt"), b"changed").unwrap();
        assert!(
            save_basic_check(
                &source,
                PortableKind::Folder,
                &listing.manifest_sha256,
                "tool.exe",
                AssessmentMode::Ordinary,
                &output
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(&output).unwrap().count(), 0);
        for (kind, app, entry) in [
            (PortableKind::Folder, source.as_path(), "tool.exe"),
            (PortableKind::Exe, exe.as_path(), "payload.exe"),
        ] {
            let observed = inspect_executables(app, kind).unwrap();
            for mode in [
                AssessmentMode::Ordinary,
                AssessmentMode::ClassicAppContainer,
            ] {
                let files =
                    save_basic_check(app, kind, &observed.manifest_sha256, entry, mode, &output)
                        .unwrap();
                let preview = application_assessment::preview_from_files(
                    &files.project,
                    &files.settings,
                    app,
                )
                .unwrap();
                assert!(preview.blockers.is_empty(), "{:?}", preview.blockers);
                assert_eq!(
                    (preview.application_executions, preview.provider_calls),
                    (0, 0)
                );
                let plan = preview.compiled.unwrap();
                assert_eq!(plan.mode, mode);
                assert_eq!(plan.settings.assertions[0].expected_size_bytes, Some(0));
                assert!({
                    let launch = serde_json::to_value(&plan.steps[1]).unwrap();
                    launch["path"] == entry && launch["arguments"] == serde_json::json!([])
                });
            }
        }
        assert_eq!(fs::read_dir(&output).unwrap().count(), 4);
    }

    #[test]
    fn guided_intake_inspects_without_writing_and_refuses_nested_destination() {
        use aiw_admin_workflow::guided_assessment::{AssessmentMode, PortableKind};
        let root =
            std::env::temp_dir().join(format!("aiw-desktop-guided-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let fixture = OwnedFixture(root);
        let app = fixture.0.join("app");
        fs::create_dir(&app).unwrap();
        fs::write(app.join("demo.exe"), b"inert input").unwrap();
        let nested = app.join("evidence");
        fs::create_dir(&nested).unwrap();
        let choices = inspect_executables(&app, PortableKind::Folder).unwrap();
        assert_eq!(choices.executables, ["demo.exe"]);
        assert!(
            save_basic_check(
                &app,
                PortableKind::Folder,
                &choices.manifest_sha256,
                "demo.exe",
                AssessmentMode::Ordinary,
                &nested
            )
            .err()
            .unwrap()
            .to_string()
            .contains("outside")
        );
        assert_eq!(fs::read_dir(&nested).unwrap().count(), 0);
        let files = save_basic_check(
            &app,
            PortableKind::Folder,
            &choices.manifest_sha256,
            "demo.exe",
            AssessmentMode::Ordinary,
            &fixture.0,
        )
        .unwrap();
        let preview =
            application_assessment::preview_from_files(&files.project, &files.settings, &app)
                .unwrap();
        assert!(preview.blockers.is_empty(), "{:?}", preview.blockers);
        assert_eq!(preview.provider_calls, 0);
    }

    #[test]
    fn preparation_guards_local_paths_and_refuses_evidence_inside_the_source() {
        let root =
            std::env::temp_dir().join(format!("aiw-desktop-assessment-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let fixture = OwnedFixture(root);
        let project = fixture.0.join("project.json");
        let settings = fixture.0.join("settings.json");
        let source = fixture.0.join("portable.exe");
        let nested = source.join("evidence");
        let remote = Path::new(r"\\not-contacted.example\share\assessment");
        fs::write(&project, b"inert control").unwrap();
        fs::write(&settings, b"inert control").unwrap();
        fs::create_dir(&source).unwrap();
        fs::create_dir(&nested).unwrap();

        let refusal = |project, settings, source, inputs, evidence| {
            prepare(
                project,
                settings,
                source,
                inputs,
                &fixture.0.join("unopened-agent.exe"),
                "invalid-test-pin",
                evidence,
                "local",
                &mut |_| panic!("refused desktop input reached native preparation"),
            )
            .err()
            .expect("unsafe preparation was accepted")
            .to_string()
        };
        let empty = BTreeMap::new();
        let remote_inputs = BTreeMap::from([("data".into(), remote.to_path_buf())]);
        for (path, settings_path, source_path, inputs, label) in [
            (
                remote,
                settings.as_path(),
                source.as_path(),
                &empty,
                "assessment project file",
            ),
            (
                project.as_path(),
                remote,
                source.as_path(),
                &empty,
                "assessment settings file",
            ),
            (
                project.as_path(),
                settings.as_path(),
                remote,
                &empty,
                "assessment application source",
            ),
            (
                project.as_path(),
                settings.as_path(),
                source.as_path(),
                &remote_inputs,
                "file for assessment input data",
            ),
        ] {
            assert!(
                refusal(path, settings_path, source_path, inputs, &fixture.0)
                    .starts_with(&format!("Could not hold the {label}."))
            );
        }
        assert_eq!(
            refusal(&project, &settings, &source, &empty, &nested),
            "Choose an evidence folder outside the application source."
        );
        assert_eq!(fs::read_dir(&nested).unwrap().count(), 0);
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct NativePreparationFixture {
        project: PathBuf,
        settings: PathBuf,
        source: PathBuf,
        inputs: BTreeMap<String, PathBuf>,
        guest_agent: PathBuf,
        guest_agent_sha256: String,
        evidence_parent: PathBuf,
        operator: String,
    }

    fn load_native_fixture() -> NativePreparationFixture {
        let fixture = PathBuf::from(
            std::env::var_os("AIW_DESKTOP_ASSESSMENT_TEST_FIXTURE").expect("set fixture JSON path"),
        );
        let held = hold_location("native test fixture", &fixture, LocalLocationKind::File).unwrap();
        serde_json::from_slice(&fs::read(held.resolved_path()).unwrap()).unwrap()
    }

    fn prepare_native_fixture(fixture: &NativePreparationFixture) -> PreparedApplicationAssessment {
        assert_eq!(fs::read_dir(&fixture.evidence_parent).unwrap().count(), 0);
        let mut phases = Vec::new();
        let prepared = prepare(
            &fixture.project,
            &fixture.settings,
            &fixture.source,
            &fixture.inputs,
            &fixture.guest_agent,
            &fixture.guest_agent_sha256,
            &fixture.evidence_parent,
            &fixture.operator,
            &mut |phase| phases.push(phase),
        )
        .unwrap();
        assert_eq!(
            phases,
            [
                PreparationPhase::CheckingInputs,
                PreparationPhase::StagingAssessment,
                PreparationPhase::VerifyingWorkspace,
            ]
        );
        prepared
    }

    #[test]
    #[ignore = "requires enrolled fixture and an existing empty evidence directory in a disposable Windows VM"]
    fn stages_preparation_in_sandbox_owner_context() {
        let fixture = load_native_fixture();
        let prepared = prepare_native_fixture(&fixture);
        let run = prepared.run;
        let layout = run.validate().unwrap();
        let snapshot = layout.retained_snapshot().unwrap();
        assert_eq!(fs::read_dir(&fixture.evidence_parent).unwrap().count(), 1);
        assert_eq!(run.agent_sha256, fixture.guest_agent_sha256);
        assert_eq!(snapshot.plan.hash().unwrap(), run.plan_sha256);
        assert_eq!(prepared.review.plan, snapshot.plan);
        let proposed = prepared.review.proposed_approval;
        assert_eq!(
            proposed,
            ApprovalRecord::for_plan(&snapshot.plan, fixture.operator, &proposed.approved_at)
                .unwrap()
        );
        assert!(matches!(
            snapshot.status,
            RecoveryStatus::PendingApproval { plan_hash, .. } if plan_hash == run.plan_sha256
        ));
        assert!(snapshot.approval.is_none());
        assert!(!layout.approval_path().exists());
        assert_not_started(&layout);
        println!("{}", json!({"run": run, "status": "pendingApproval"}));
    }

    fn assert_not_started(layout: &RunLayout) {
        assert!(!layout.result_path().exists());
        assert!(
            !layout
                .run_dir()
                .join(APPLICATION_CHANNEL_START_INTENT_FILE)
                .exists()
        );
    }

    struct TestGate {
        approve: bool,
        start: bool,
        offered_start: Cell<bool>,
    }

    impl ApprovalGate for TestGate {
        fn review(&self, review: &ApprovalReview) -> Result<Option<String>> {
            let layout = RunLayout::new(&review.workspace, &review.run_id)?;
            assert!(matches!(
                layout.status()?,
                RecoveryStatus::PendingApproval { plan_hash, .. }
                    if plan_hash == review.proposed_approval.plan_hash
            ));
            assert_not_started(&layout);
            Ok(self
                .approve
                .then(|| format!("approve {}", review.proposed_approval.plan_hash)))
        }

        fn wait_for_start(&self, review: &ApprovalReview) -> Result<bool> {
            let layout = RunLayout::new(&review.workspace, &review.run_id)?;
            assert!(matches!(
                layout.status()?,
                RecoveryStatus::Ready { approval, .. } if approval == review.proposed_approval
            ));
            assert_not_started(&layout);
            assert!(!self.offered_start.replace(true));
            Ok(self.start)
        }
    }

    #[test]
    fn operator_report_context_does_not_turn_a_requested_task_into_a_verified_result() {
        for (status, outcome) in [
            ("notRun", ResultOutcome::NotRun),
            ("incompletePublication", ResultOutcome::Incomplete),
        ] {
            let report = aiw_runner::WsbPortableOperatorSessionReport {
                schema_version: "aiw.dev/wsb-portable-operator-session-report/v1".into(),
                run_id: "synthetic".into(),
                project_revision_sha256: "a".repeat(64),
                source_manifest_sha256: "b".repeat(64),
                semantic_sha256: "c".repeat(64),
                requested_executable: "tool.exe".into(),
                requested_task: "Open and save a harmless file".into(),
                requested_use_seconds: 60,
                requested_window_wait_seconds: 30,
                requested_mode: aiw_admin_workflow::guided_assessment::AssessmentMode::Ordinary,
                requested_artifact: None,
                requested_architecture:
                    aiw_admin_workflow::guided_assessment::ApplicationArchitecture::X64,
                requested_state_scope: None,
                state_changes: None,
                evidence_status: status.into(),
                recorded_cleanup_verified: None,
                recorded_outcome: None,
                receipt_sha256: None,
                evidence_root_hash: None,
                observation: None,
                gaps: vec![],
            };
            let (_, result) =
                render_operator_result(Path::new("workspace"), Path::new("evidence"), report)
                    .unwrap();
            assert_eq!(result.outcome, outcome);
            assert!(
                result
                    .summary
                    .contains("Requested: ordinary user, tool.exe (up to 60 seconds)")
            );
            assert!(
                result
                    .summary
                    .contains("Task: Open and save a harmless file")
            );
            assert!(result.summary.contains("was not"));
            assert!(result.summary.contains("reviewed plan uses"));
            assert!(!result.can_export_document);
        }
    }
    #[test]
    fn requested_file_check_without_a_verified_observation_never_claims_a_match() {
        let report = aiw_runner::WsbPortableOperatorSessionReport {
            schema_version: "aiw.dev/wsb-portable-operator-session-report/v4".into(),
            run_id: "synthetic".into(),
            project_revision_sha256: "a".repeat(64),
            source_manifest_sha256: "b".repeat(64),
            semantic_sha256: "c".repeat(64),
            requested_executable: "tool.exe".into(),
            requested_task: "Save the sample".into(),
            requested_use_seconds: 60,
            requested_window_wait_seconds: 30,
            requested_mode:
                aiw_admin_workflow::guided_assessment::AssessmentMode::ClassicAppContainer,
            requested_artifact: Some(
                serde_json::from_value(serde_json::json!({
                    "output":{"leaf":"saved.txt","sha256":"a".repeat(64),"sizeBytes":9}
                }))
                .unwrap(),
            ),
            requested_architecture:
                aiw_admin_workflow::guided_assessment::ApplicationArchitecture::X64,
            requested_state_scope: None,
            state_changes: None,
            evidence_status: "incompletePublication".into(),
            recorded_cleanup_verified: Some(true),
            recorded_outcome: None,
            receipt_sha256: None,
            evidence_root_hash: None,
            observation: None,
            gaps: vec![],
        };
        let (_, result) =
            render_operator_result(Path::new("workspace"), Path::new("evidence"), report).unwrap();
        assert_eq!(result.outcome, ResultOutcome::Incomplete);
        assert!(result.summary.contains("saved file was not verified"));
        assert!(result.summary.contains("Expected file: saved.txt"));
        assert!(!result.summary.contains("matched the reviewed"));
        assert!(!result.can_export_document);
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct NativeOperatorFixture {
        source: PathBuf,
        kind: aiw_admin_workflow::guided_assessment::PortableKind,
        entry: String,
        guest_agent: PathBuf,
        guest_agent_sha256: String,
        evidence_parent: PathBuf,
        operator: String,
        #[serde(default)]
        artifact: Option<aiw_admin_workflow::operator_artifact::OperatorArtifactSelection>,
        #[serde(default)]
        task: Option<String>,
        #[serde(default)]
        expected_sampled_workers: Option<NativeSampledWorkersExpectation>,
        #[serde(default)]
        state_scope: Option<aiw_admin_workflow::guided_assessment::OperatorStateScope>,
        #[serde(default)]
        expected_state_control: bool,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct NativeSampledWorkersExpectation {
        image_name: String,
        count: usize,
    }

    // Test-only expectation for the separately prepared inert multiprocess GUI
    // control. Product reports never impose the root token on sampled members.
    fn assert_sampled_workers(
        report: &Value,
        expected: &NativeSampledWorkersExpectation,
        restricted: bool,
    ) -> usize {
        let observation = &report["observation"];
        let root = &observation["process"];
        let sample = &observation["sampledJobMembers"];
        assert_eq!(
            sample["schemaVersion"],
            "aiw.dev/sampled-job-members/v0alpha1"
        );
        assert!(sample["completedSamples"].as_u64().unwrap() > 1);
        let workers = sample["members"].as_array().unwrap();
        assert_eq!(
            workers.len(),
            expected.count,
            "actual sampled members: {sample}"
        );
        let mut lifetimes = std::collections::BTreeSet::new();
        let mut named = 0usize;
        let mut unknown = 0usize;
        for member in workers {
            // The held lifetime and token can remain observable even when a
            // later image-name query is unavailable. Retain that honest gap;
            // never infer that an unknown name was the expected executable.
            match member.get("imageName") {
                Some(Value::String(name)) => {
                    assert!(name.eq_ignore_ascii_case(&expected.image_name));
                    named += 1;
                }
                Some(Value::Null) => unknown += 1,
                _ => panic!("sampled member image observation missing or malformed"),
            }
            assert_ne!(member["processId"], root["processId"]);
            let pid = member["processId"].as_u64().unwrap();
            let birth = member["creationTime100ns"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap();
            assert!(birth > 0 && lifetimes.insert((pid, birth)));
            assert!(member["sampleCount"].as_u64().unwrap() > 1);
            assert_eq!(member["processSessionId"], root["processSessionId"]);
            assert_eq!(member["tokenSessionId"], root["tokenSessionId"]);
            let token = &member["token"];
            assert_eq!(token["userSid"], root["token"]["userSid"]);
            assert_eq!(token["isAppContainer"], restricted);
            assert_eq!(token["isElevated"], false);
            assert_eq!(
                token["capabilityCount"].as_u64().unwrap(),
                root["token"]["capabilities"].as_array().unwrap().len() as u64
            );
            assert_eq!(
                token["integrity"]["level"],
                if restricted { "low" } else { "medium" }
            );
            if restricted {
                assert_eq!(token["appContainerSid"], observation["profileSid"]);
            } else {
                assert!(token["appContainerSid"].is_null());
            }
        }
        assert!(named > 0, "no reported images matched the fixture");
        unknown
    }

    #[test]
    fn sampled_worker_expectation_accepts_only_explicit_partial_image_observation() {
        let profile = "S-1-15-2-1-2-3-4-5-6-7";
        let user = "S-1-5-21-1-2-3-1000";
        let member = |pid, birth, image: Value| {
            json!({
                "processId": pid,"creationTime100ns":birth,"imageName":image,"sampleCount":12,
                "processSessionId":1,"tokenSessionId":1,"token":{"userSid":user,"isAppContainer":true,
                "isElevated":false,"capabilityCount":0,"integrity":{"level":"low"},"appContainerSid":profile}
            })
        };
        let report = json!({"observation":{"profileSid":profile,"process":{"processId":42,
            "processSessionId":1,"tokenSessionId":1,"token":{"userSid":user,"capabilities":[]}},
            "sampledJobMembers":{"schemaVersion":"aiw.dev/sampled-job-members/v0alpha1",
            "completedSamples":24,"members":[member(51,"100",json!("worker.exe")),member(52,"200",Value::Null)]}}});
        let expected = NativeSampledWorkersExpectation {
            image_name: "worker.exe".into(),
            count: 2,
        };
        assert_eq!(assert_sampled_workers(&report, &expected, true), 1);
        // No missing field, contradictory reported name, all-unknown roster,
        // duplicate lifetime, or unknown token may masquerade as the control.
        for defect in 0..5 {
            let mut altered = report.clone();
            let members = altered["observation"]["sampledJobMembers"]["members"]
                .as_array_mut()
                .unwrap();
            match defect {
                0 => {
                    members[1].as_object_mut().unwrap().remove("imageName");
                }
                1 => members[1]["imageName"] = json!("unexpected.exe"),
                2 => members[0]["imageName"] = Value::Null,
                3 => members[1] = members[0].clone(),
                _ => members[1]["token"] = Value::Null,
            }
            assert!(
                std::panic::catch_unwind(|| assert_sampled_workers(&altered, &expected, true))
                    .is_err()
            );
        }
    }

    fn assert_sampled_pair(
        ordinary: &ResultView,
        restricted: &ResultView,
        comparison: &Value,
        expected: &NativeSampledWorkersExpectation,
    ) -> (usize, usize) {
        let ordinary: Value = serde_json::from_str(&ordinary.report_markdown).unwrap();
        let restricted: Value = serde_json::from_str(&restricted.report_markdown).unwrap();
        let unknown = (
            assert_sampled_workers(&ordinary, expected, false),
            assert_sampled_workers(&restricted, expected, true),
        );
        assert_eq!(
            comparison["baseline"]["sampledJobMembers"],
            ordinary["observation"]["sampledJobMembers"]
        );
        assert_eq!(
            comparison["candidate"]["sampledJobMembers"],
            restricted["observation"]["sampledJobMembers"]
        );
        unknown
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct NativeRetainedSampledPairFixture {
        ordinary_workspace: PathBuf,
        ordinary_run_id: String,
        restricted_workspace: PathBuf,
        restricted_run_id: String,
        expected_sampled_workers: NativeSampledWorkersExpectation,
    }

    #[test]
    #[ignore = "requires two exact retained portable operator control results; reopens and compares read-only, never starts a provider"]
    fn native_retained_sampled_job_pair_control() {
        let path = PathBuf::from(
            std::env::var_os("AIW_DESKTOP_RETAINED_SAMPLED_PAIR_FIXTURE")
                .expect("set retained pair fixture JSON path"),
        );
        let fixture: NativeRetainedSampledPairFixture =
            serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let (ordinary_phase, ordinary) =
            load_portable_operator_result(&fixture.ordinary_workspace, &fixture.ordinary_run_id)
                .unwrap()
                .unwrap();
        let (restricted_phase, restricted) = load_portable_operator_result(
            &fixture.restricted_workspace,
            &fixture.restricted_run_id,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ordinary_phase, Phase::Completed);
        assert_eq!(restricted_phase, Phase::Completed);
        assert_eq!(ordinary.outcome, ResultOutcome::Verified);
        assert_eq!(restricted.outcome, ResultOutcome::Verified);
        let comparison = crate::retained_assessments::compare(
            &fixture.ordinary_workspace,
            &fixture.ordinary_run_id,
            &fixture.restricted_workspace,
            &fixture.restricted_run_id,
        )
        .unwrap();
        assert_eq!(comparison["comparisonKind"], "portableOperator");
        assert_eq!(comparison["comparable"], true);
        assert_eq!(comparison["baseline"]["workflowStatus"], "passed");
        assert_eq!(comparison["candidate"]["workflowStatus"], "passed");
        let (ordinary_unknown, restricted_unknown) = assert_sampled_pair(
            &ordinary,
            &restricted,
            &comparison,
            &fixture.expected_sampled_workers,
        );
        println!(
            "Retained ordinary/Classic root and sampled member observations reverified; comparable=true; unknown image names ordinary={ordinary_unknown}, Classic={restricted_unknown}. No provider started."
        );
    }

    #[test]
    #[ignore = "requires an enrolled portable GUI control that opens and naturally closes in an existing disposable Windows Sandbox"]
    fn native_portable_operator_control() {
        let path = PathBuf::from(
            std::env::var_os("AIW_DESKTOP_PORTABLE_OPERATOR_FIXTURE")
                .expect("set fixture JSON path"),
        );
        let fixture: NativeOperatorFixture =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let choices = inspect_executables(&fixture.source, fixture.kind).unwrap();
        assert!(choices.executables.contains(&fixture.entry));
        let gate = TestGate {
            approve: true,
            start: true,
            offered_start: Cell::new(false),
        };
        let (phase, result) = run_guided_portable_operator(
            &fixture.source,
            fixture.kind,
            &choices.manifest_sha256,
            &fixture.entry,
            60,
            "Observe the harmless control window and its normal exit.",
            aiw_admin_workflow::guided_assessment::AssessmentMode::Ordinary,
            &fixture.guest_agent,
            &fixture.guest_agent_sha256,
            &fixture.evidence_parent,
            &fixture.operator,
            None,
            &gate,
        )
        .unwrap();
        println!("{}", result.report_markdown);
        assert_eq!(phase, Phase::Completed);
        assert_eq!(
            result.outcome,
            ResultOutcome::Verified,
            "{}",
            result.summary
        );
        assert!(gate.offered_start.get());
        let report: Value = serde_json::from_str(&result.report_markdown).unwrap();
        assert_eq!(report["evidenceStatus"], "receiptBound");
        assert_eq!(report["requestedExecutable"], fixture.entry);
        assert_eq!(
            report["requestedTask"],
            "Observe the harmless control window and its normal exit."
        );
        assert_eq!(report["requestedUseSeconds"], 60);
        assert_eq!(report["requestedWindowWaitSeconds"], 30);
        assert_eq!(report["recordedCleanupVerified"], true);
        assert_eq!(report["observation"]["windowObserved"], true);
        assert_eq!(report["observation"]["exitCode"], 0);
        assert_eq!(report["observation"]["jobEmpty"], true);
        assert_eq!(
            report["observation"]["process"]["imageSha256"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
        let (reopened_phase, reopened) =
            load_portable_operator_result(Path::new(&result.workspace), &result.run_id)
                .unwrap()
                .unwrap();
        assert_eq!(reopened_phase, phase);
        assert_eq!(reopened.report_markdown, result.report_markdown);
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct NativeMsiCaptureFixture {
        installer: PathBuf,
        installer_sha256: String,
        entry_point: String,
        #[serde(default)]
        entry_point_sha256: Option<String>,
        capture_root_relative_path: String,
        expected_companions: Vec<String>,
        #[serde(default)]
        expected_companion_sha256: BTreeMap<String, String>,
        guest_agent: PathBuf,
        guest_agent_sha256: String,
        evidence_parent: PathBuf,
        operator: String,
        #[serde(default)]
        build_msix: bool,
        // Optional prior verified discovery with the exact same enrolled guest.
        #[serde(default)]
        retained_discovery: Option<NativeRetainedMsiRun>,
        // Optional completed capture: verify and export only, never Start.
        #[serde(default)]
        retained_capture: Option<NativeRetainedMsiRun>,
        #[serde(default)]
        installed_operator: Option<NativeInstalledExeOperator>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct NativeRetainedMsiRun {
        workspace: PathBuf,
        run_id: String,
        project: PathBuf,
        #[serde(default)]
        guest_agent_sha256: Option<String>,
        #[serde(default)]
        receipt_sha256: Option<String>,
        #[serde(default)]
        evidence_root_hash: Option<String>,
    }
    /// Real development worker control: verified discovery (fresh or retained)
    /// and a distinct explicitly reviewed fresh capture; no application launch. Ordinary replay
    /// export. Optional MakeAppx candidate build is unsigned/uninstalled.
    #[test]
    #[ignore = "requires an enrolled measured static guest agent, known harmless x64 MSI and disposable Windows Sandbox; optional SDK for unsigned build"]
    fn native_msi_capture_to_portable_candidate() {
        use aiw_admin_workflow::msi_replay_package::InstallScope;
        let fixture_path = PathBuf::from(
            std::env::var_os("AIW_DESKTOP_MSI_CAPTURE_FIXTURE").expect("set fixture JSON path"),
        );
        let fixture: NativeMsiCaptureFixture =
            serde_json::from_slice(&fs::read(&fixture_path).unwrap()).unwrap();
        assert_eq!(fs::read_dir(&fixture.evidence_parent).unwrap().count(), 0);
        let installer =
            aiw_windows_platform::HeldApplicationFile::open_bounded_with_download_metadata(
                &fixture.installer,
                aiw_admin_workflow::msi_replay_package::MAX_GENERIC_MSI_BYTES,
            )
            .unwrap();
        assert_eq!(installer.observation().sha256, fixture.installer_sha256);
        drop(installer);
        if let Some(retained) = &fixture.retained_capture {
            assert!(
                fixture.retained_discovery.is_none(),
                "choose only one retained run"
            );
            native_capture_to_portable_candidate(
                &fixture,
                &retained.workspace,
                &retained.run_id,
                &retained.project,
                None,
                None,
            );
            return;
        }
        // A host-only verifier correction can reuse a genuine prior successful
        // discovery with the same measured agent. Reopening is read-only and
        // the capture still gets its own fresh Review/approval/Start.
        let (discovery_workspace, discovery_run_id, discovery_project) =
            if let Some(retained) = &fixture.retained_discovery {
                (
                    retained.workspace.clone(),
                    retained.run_id.clone(),
                    retained.project.clone(),
                )
            } else {
                let discovery_gate = TestGate {
                    approve: true,
                    start: true,
                    offered_start: Cell::new(false),
                };
                let (phase, discovery) = run_new_msi(
                    &fixture.installer,
                    InstallScope::Machine,
                    &fixture.guest_agent,
                    &fixture.guest_agent_sha256,
                    &fixture.evidence_parent,
                    &fixture.operator,
                    &discovery_gate,
                )
                .unwrap();
                assert_eq!(phase, Phase::Completed, "{}", discovery.report_markdown);
                assert_eq!(discovery.outcome, ResultOutcome::Verified);
                assert!(discovery_gate.offered_start.get());
                let source = discovery
                    .msi_discovery
                    .expect("verified machine MSI discovery locator");
                assert_eq!(source.guest_agent_sha256, fixture.guest_agent_sha256);
                (
                    PathBuf::from(discovery.workspace),
                    discovery.run_id,
                    source.project,
                )
            };
        let source_report = crate::retained_assessments::load_msi_install_discovery(
            &discovery_workspace,
            &discovery_run_id,
            &discovery_project,
            &fixture.guest_agent_sha256,
        )
        .unwrap();
        assert!(source_report.report.recorded_cleanup_verified);
        assert_eq!(
            source_report.report.installer_sha256,
            fixture.installer_sha256
        );
        assert!(
            source_report
                .report
                .discovery
                .candidates
                .iter()
                .any(|candidate| candidate.relative_path == fixture.entry_point)
        );
        let capture_inputs=serde_json::from_value::<crate::msi_capture::MsiCaptureInputs>(json!({
            "workspace":discovery_workspace,"runId":discovery_run_id,"project":discovery_project,
            "guestAgentSha256":fixture.guest_agent_sha256,"receiptSha256":source_report.receipt_sha256,
            "evidenceRootHash":source_report.evidence_root_hash,"entryPoint":fixture.entry_point,
            "captureRootRelativePath":fixture.capture_root_relative_path,"operator":fixture.operator,
        })).unwrap();
        let capture_gate = TestGate {
            approve: true,
            start: true,
            offered_start: Cell::new(false),
        };
        let (phase, captured) = crate::msi_capture::run(capture_inputs, &capture_gate).unwrap();
        assert!(capture_gate.offered_start.get());
        assert_eq!(phase, Phase::Completed, "{}", captured.report_markdown);
        assert_eq!(
            captured.outcome,
            ResultOutcome::Verified,
            "{}",
            captured.report_markdown
        );
        let locator = captured
            .msi_capture
            .as_ref()
            .expect("verified capture locator");
        native_capture_to_portable_candidate(
            &fixture,
            Path::new(&captured.workspace),
            &captured.run_id,
            &locator.project,
            Some(locator),
            None,
        );
    }

    /// Direct first-party ordinary-user MSI installed-file capture, with no
    /// prior machine discovery. Reopen/export via the same public Results path.
    #[test]
    #[ignore = "requires a separately approved disposable Sandbox run and enrolled static guest agent; optional SDK for unsigned build"]
    fn native_current_user_msi_capture_to_portable_candidate() {
        let fixture_path = PathBuf::from(
            std::env::var_os("AIW_DESKTOP_CURRENT_USER_MSI_CAPTURE_FIXTURE")
                .expect("set fixture JSON path"),
        );
        let fixture: NativeMsiCaptureFixture =
            serde_json::from_slice(&fs::read(&fixture_path).unwrap()).unwrap();
        assert_eq!(fs::read_dir(&fixture.evidence_parent).unwrap().count(), 0);
        assert!(fixture.retained_discovery.is_none());
        assert!(
            fixture.entry_point_sha256.is_some(),
            "supply independently measured control executable hash"
        );
        assert!(
            !fixture.expected_companions.is_empty()
                && fixture
                    .expected_companions
                    .iter()
                    .all(|name| fixture.expected_companion_sha256.contains_key(name)),
            "supply the independently measured companion hashes"
        );
        // Read-only retained reruns deliberately do not start the provider.
        if let Some(retained) = &fixture.retained_capture {
            if fixture.installed_operator.is_some() {
                native_current_user_msi_installed_context(
                    &fixture,
                    &retained.workspace,
                    &retained.run_id,
                    &retained.project,
                    retained
                        .guest_agent_sha256
                        .as_deref()
                        .unwrap_or(&fixture.guest_agent_sha256),
                    false,
                );
                return;
            }
            native_capture_to_portable_candidate(
                &fixture,
                &retained.workspace,
                &retained.run_id,
                &retained.project,
                None,
                None,
            );
            return;
        }
        let installer =
            aiw_windows_platform::HeldApplicationFile::open_bounded_with_download_metadata(
                &fixture.installer,
                aiw_admin_workflow::msi_replay_package::MAX_GENERIC_MSI_BYTES,
            )
            .unwrap();
        assert_eq!(installer.observation().sha256, fixture.installer_sha256);
        drop(installer);
        let gate = TestGate {
            approve: true,
            start: true,
            offered_start: Cell::new(false),
        };
        let (phase, captured) = crate::msi_capture::run_new_current_user(
            &fixture.installer,
            &fixture.capture_root_relative_path,
            &fixture.guest_agent,
            &fixture.guest_agent_sha256,
            &fixture.evidence_parent,
            &fixture.operator,
            &gate,
        )
        .unwrap();
        assert!(gate.offered_start.get());
        assert_eq!(phase, Phase::Completed, "{}", captured.report_markdown);
        assert_eq!(
            captured.outcome,
            ResultOutcome::Verified,
            "{}",
            captured.report_markdown
        );
        let locator = captured
            .msi_capture
            .as_ref()
            .expect("verified direct current-user capture locator");
        if fixture.installed_operator.is_some() {
            native_current_user_msi_installed_context(
                &fixture,
                Path::new(&captured.workspace),
                &captured.run_id,
                &locator.project,
                &locator.guest_agent_sha256,
                false,
            );
            return;
        }
        native_capture_to_portable_candidate(
            &fixture,
            Path::new(&captured.workspace),
            &captured.run_id,
            &locator.project,
            Some(locator),
            None,
        );
    }

    /// Direct machine x86 package capture: no prior component-based discovery,
    /// no installed-app launch, and no unsupported x86 basic/replay claim.
    #[test]
    #[ignore = "requires an enrolled static guest agent, exact benign x86 MSI and approved disposable Sandbox"]
    fn native_machine_x86_msi_capture_to_portable_candidate() {
        native_intel_msi_capture("AIW_DESKTOP_MACHINE_X86_MSI_CAPTURE_FIXTURE", false);
    }

    #[test]
    #[ignore = "requires an enrolled static guest agent, exact benign per-user x86 MSI and approved disposable Sandbox"]
    fn native_current_user_x86_msi_capture_to_portable_candidate() {
        native_intel_msi_capture("AIW_DESKTOP_CURRENT_USER_X86_MSI_CAPTURE_FIXTURE", true);
    }

    fn native_intel_msi_capture(env: &str, current_user: bool) {
        let fixture_path = PathBuf::from(std::env::var_os(env).expect("set fixture JSON path"));
        let fixture: NativeMsiCaptureFixture =
            serde_json::from_slice(&fs::read(&fixture_path).unwrap()).unwrap();
        assert_eq!(fs::read_dir(&fixture.evidence_parent).unwrap().count(), 0);
        assert!(
            fixture.retained_discovery.is_none()
                && fixture.installed_operator.is_none()
                && !fixture.build_msix
        );
        assert!(fixture.entry_point_sha256.is_some());
        assert!(
            !fixture.expected_companions.is_empty()
                && fixture
                    .expected_companions
                    .iter()
                    .all(|name| fixture.expected_companion_sha256.contains_key(name))
        );
        let installer =
            aiw_windows_platform::HeldApplicationFile::open_bounded_with_download_metadata(
                &fixture.installer,
                aiw_admin_workflow::msi_replay_package::MAX_GENERIC_MSI_BYTES,
            )
            .unwrap();
        assert_eq!(installer.observation().sha256, fixture.installer_sha256);
        assert_eq!(
            aiw_windows_platform::read_msi_template(&installer).unwrap(),
            "Intel;1033"
        );
        drop(installer);
        let expected_kind = if current_user {
            "completedCurrentUserX86Capture"
        } else {
            "completedMachineX86Capture"
        };
        if let Some(retained) = &fixture.retained_capture {
            native_capture_to_portable_candidate(
                &fixture,
                &retained.workspace,
                &retained.run_id,
                &retained.project,
                None,
                Some(expected_kind),
            );
            return;
        }
        let gate = TestGate {
            approve: true,
            start: true,
            offered_start: Cell::new(false),
        };
        let run = if current_user {
            crate::msi_capture::run_new_current_user_x86
        } else {
            crate::msi_capture::run_new_machine_x86
        };
        let (phase, captured) = run(
            &fixture.installer,
            &fixture.capture_root_relative_path,
            &fixture.guest_agent,
            &fixture.guest_agent_sha256,
            &fixture.evidence_parent,
            &fixture.operator,
            &gate,
        )
        .unwrap();
        assert!(gate.offered_start.get());
        assert_eq!(phase, Phase::Completed, "{}", captured.report_markdown);
        assert_eq!(
            captured.outcome,
            ResultOutcome::Verified,
            "{}",
            captured.report_markdown
        );
        assert!(captured.msi_discovery.is_none() && captured.msi_installed_operator.is_none());
        let locator = captured
            .msi_capture
            .as_ref()
            .expect("verified Intel MSI capture locator");
        native_capture_to_portable_candidate(
            &fixture,
            Path::new(&captured.workspace),
            &captured.run_id,
            &locator.project,
            Some(locator),
            Some(expected_kind),
        );
    }
    /// A separate approved installed test from a retained Intel capture.
    /// Never re-captures or exports.
    #[test]
    #[ignore = "requires exact retained ordinary Intel MSI capture, enrolled static agent and approved disposable Sandbox"]
    fn native_retained_current_user_intel_msi_installed_context() {
        let fixture: NativeMsiCaptureFixture = serde_json::from_slice(
            &fs::read(PathBuf::from(
                std::env::var_os("AIW_DESKTOP_RETAINED_CURRENT_USER_INTEL_MSI_INSTALLED_FIXTURE")
                    .expect("set fixture JSON path"),
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(fs::read_dir(&fixture.evidence_parent).unwrap().count(), 0);
        assert!(
            fixture.retained_discovery.is_none()
                && !fixture.build_msix
                && fixture.installed_operator.is_some()
        );
        assert!(fixture.entry_point_sha256.is_some());
        let retained = fixture
            .retained_capture
            .as_ref()
            .expect("existing verified Intel capture required");
        let prior_pin = retained
            .guest_agent_sha256
            .as_deref()
            .expect("prior guest-agent pin required");
        assert!(retained.receipt_sha256.is_some() && retained.evidence_root_hash.is_some());
        let installer =
            aiw_windows_platform::HeldApplicationFile::open_bounded_with_download_metadata(
                &fixture.installer,
                aiw_admin_workflow::msi_replay_package::MAX_GENERIC_MSI_BYTES,
            )
            .unwrap();
        assert_eq!(installer.observation().sha256, fixture.installer_sha256);
        assert_eq!(
            aiw_windows_platform::read_msi_template(&installer).unwrap(),
            "Intel;1033"
        );
        drop(installer);
        native_current_user_msi_installed_context(
            &fixture,
            &retained.workspace,
            &retained.run_id,
            &retained.project,
            prior_pin,
            true,
        );
    }

    fn native_current_user_msi_installed_context(
        fixture: &NativeMsiCaptureFixture,
        workspace: &Path,
        run_id: &str,
        project: &Path,
        prior_pin: &str,
        intel: bool,
    ) {
        let check = fixture.installed_operator.as_ref().unwrap();
        let prior = crate::msi_capture::load(workspace, run_id, project, prior_pin).unwrap();
        assert_eq!(prior["recordedCleanupVerified"], true);
        let candidates = if intel {
            assert_eq!(prior["reportKind"], "completedCurrentUserX86Capture");
            let retained = fixture.retained_capture.as_ref().unwrap();
            assert_eq!(
                prior["receiptSha256"],
                retained.receipt_sha256.as_deref().unwrap()
            );
            assert_eq!(
                prior["evidenceRootHash"],
                retained.evidence_root_hash.as_deref().unwrap()
            );
            assert_eq!(
                prior["capturedPayload"]["rootRelativePath"],
                fixture.capture_root_relative_path
            );
            let capture = &prior["currentUserX86Capture"]["capture"];
            assert_eq!(capture["packageTemplate"], "Intel;1033");
            assert_eq!(capture["clientArchitecture"], "x64");
            &capture["candidates"]
        } else {
            assert_eq!(prior["reportKind"], "completedCurrentUserCapture");
            &prior["currentUserCapture"]["candidates"]
        };
        let selected = candidates
            .as_array()
            .unwrap()
            .iter()
            .find(|candidate| candidate["relativePath"] == fixture.entry_point)
            .unwrap();
        assert_eq!(
            selected["sha256"],
            fixture.entry_point_sha256.as_ref().unwrap().as_str()
        );
        if intel {
            assert_eq!(selected["architecture"], "x86");
        }
        let prior_receipt = &prior["receiptSha256"];
        let prior_evidence = &prior["evidenceRootHash"];
        let mut raw = json!({"workspace":workspace,"runId":run_id,"project":project,"guestAgentSha256":prior_pin,"receiptSha256":prior_receipt,"evidenceRootHash":prior_evidence,"entryPoint":fixture.entry_point,"task":check.task,"arguments":check.arguments,"windowWaitSeconds":check.window_wait_seconds,"operatorSessionSeconds":check.operator_session_seconds,"operator":fixture.operator});
        if prior_pin != fixture.guest_agent_sha256 {
            raw["currentGuestAgent"] = json!(fixture.guest_agent);
            raw["currentGuestAgentSha256"] = json!(fixture.guest_agent_sha256);
        }
        let gate = TestGate {
            approve: true,
            start: true,
            offered_start: Cell::new(false),
        };
        let input =
            serde_json::from_value::<crate::exe_install_capture::InstalledExeOperatorInputs>(raw)
                .unwrap();
        let (phase, result) = crate::msi_capture::run_installed_operator(input, &gate).unwrap();
        assert!(gate.offered_start.get());
        assert_eq!(phase, Phase::Completed, "{}", result.report_markdown);
        assert_eq!(
            result.outcome,
            ResultOutcome::Verified,
            "{}",
            result.report_markdown
        );
        assert!(result.msi_capture.is_none());
        assert!(result.exe_installed_operator.is_none());
        let locator = result.msi_installed_operator.as_ref().unwrap();
        assert_eq!(locator.guest_agent_sha256, fixture.guest_agent_sha256);
        let reopened = crate::msi_capture::load_installed_operator(
            Path::new(&result.workspace),
            &result.run_id,
            &locator.project,
            &locator.guest_agent_sha256,
        )
        .unwrap();
        assert_eq!(reopened["reportKind"], "completedInstalledOperator");
        assert_eq!(reopened["recordedCleanupVerified"], true);
        let contract = &reopened["currentUserInstalledOperatorContract"]["operator"];
        assert_eq!(contract["sourceRunId"], run_id);
        assert_eq!(&contract["sourceReceiptSha256"], prior_receipt);
        assert_eq!(&contract["sourceEvidenceRootHash"], prior_evidence);
        assert_eq!(contract["sourceGuestAgentSha256"], prior_pin);
        assert_eq!(&contract["selected"], selected);
        let scenario = &reopened["scenario"];
        let obs = &scenario["currentUserInstalledOperator"];
        let app = &obs["operator"];
        let user = &scenario["installDiscovery"]["currentUser"];
        assert_eq!(scenario["installerSha256"], fixture.installer_sha256);
        assert_eq!(scenario["installExitCode"], 0);
        assert_eq!(user["before"]["status"], "notRegistered");
        assert_eq!(user["after"]["status"], "installed");
        assert_eq!(obs["rootAbsentBefore"], true);
        assert_eq!(obs["candidateScanComplete"], true);
        assert_eq!(obs["jobEmpty"], true);
        assert_eq!(
            user["installerToken"]["userSid"],
            app["process"]["token"]["userSid"]
        );
        assert_eq!(
            user["context"]["userSid"],
            user["installerToken"]["userSid"]
        );
        assert_eq!(user["installerToken"]["isElevated"], false);
        assert_eq!(app["process"]["token"]["isElevated"], false);
        assert_eq!(user["installerToken"]["integrity"]["rid"], 8192);
        assert_eq!(app["process"]["token"]["integrity"]["rid"], 8192);
        assert_eq!(obs["processSessionId"], app["process"]["processSessionId"]);
        assert_eq!(obs["tokenSessionId"], app["process"]["tokenSessionId"]);
        let luid = obs["installerAuthenticationId"].as_str().unwrap();
        assert_eq!(luid.len(), 16);
        assert_ne!(luid, "0000000000000000");
        assert_eq!(app["authenticationId"], luid);
        assert_eq!(app["windowObserved"], true);
        assert_eq!(app["exitCode"], 0);
        assert_eq!(app["jobEmpty"], true);
        assert_eq!(obs["accountCleanup"]["environmentDestroyed"], true);
        assert_eq!(obs["accountCleanup"]["profileUnloaded"], true);
        assert_eq!(obs["accountCleanup"]["accountDeleted"], true);
        assert!(app["accountCleanup"]["accountDeleted"].is_null());
        assert!(scenario["capturedPayload"].is_null());
        if intel {
            assert_eq!(
                scenario["schemaVersion"],
                "aiw.dev/windows-sandbox-imported-msi-scenario-result/v0alpha13"
            );
            let intel_contract = &reopened["currentUserInstalledOperatorContract"]["intelCapture"];
            assert_eq!(intel_contract["packageTemplate"], "Intel;1033");
            assert_eq!(intel_contract["installerArchitecture"], "x86");
            assert_eq!(
                intel_contract["rootRelativePath"],
                fixture.capture_root_relative_path
            );
            assert_eq!(obs["intelClient"]["packageTemplate"], "Intel;1033");
            assert_eq!(obs["intelClient"]["clientArchitecture"], "x64");
            assert_eq!(
                obs["installerImagePath"]
                    .as_str()
                    .unwrap()
                    .to_ascii_lowercase(),
                r"c:\windows\system32\msiexec.exe"
            );
            assert_eq!(app["selected"]["architecture"], "x86");
            assert_eq!(app["process"]["imageSha256"], selected["sha256"]);
            assert_eq!(app["process"]["imageSizeBytes"], selected["sizeBytes"]);
            let wow = json!({"processMachine":0x014c,"nativeMachine":0x8664});
            assert_eq!(app["process"]["wow64Architecture"], wow);
            assert_eq!(app["windowWow64Architecture"], wow);
            assert_ne!(
                user["installerToken"]["processId"],
                app["process"]["processId"]
            );
            assert_eq!(
                scenario["installDiscovery"]["beforeInstall"]["status"],
                "notRegistered"
            );
            assert_eq!(
                scenario["installDiscovery"]["afterInstall"]["status"],
                "notRegistered"
            );
        }
        let prior_again = crate::msi_capture::load(workspace, run_id, project, prior_pin).unwrap();
        assert_eq!(prior, prior_again);
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct NativeExeInstallCaptureFixture {
        #[serde(default)]
        scope: aiw_admin_workflow::exe_install_capture::ExeInstallCaptureScope,
        installer: PathBuf,
        installer_sha256: String,
        arguments: Vec<String>,
        root_relative_path: String,
        timeout_seconds: u32,
        entry_point: String,
        entry_point_sha256: String,
        expected_companions: BTreeMap<String, String>,
        guest_agent: PathBuf,
        guest_agent_sha256: String,
        evidence_parent: PathBuf,
        operator: String,
        #[serde(default)]
        build_msix: bool,
        #[serde(default)]
        installation_state_scope: Option<aiw_admin_workflow::guided_assessment::OperatorStateScope>,
        #[serde(default)]
        expected_installation_file: Option<Value>,
        #[serde(default)]
        expected_installation_registry: Option<Value>,
        #[serde(default)]
        retained_capture: Option<NativeRetainedExeCapture>,
        #[serde(default)]
        installed_operator: Option<NativeInstalledExeOperator>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct NativeRetainedExeCapture {
        workspace: PathBuf,
        run_id: String,
        project: PathBuf,
        #[serde(default)]
        guest_agent_sha256: Option<String>,
        receipt_sha256: String,
        evidence_root_hash: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct NativeInstalledExeOperator {
        task: String,
        arguments: Vec<String>,
        window_wait_seconds: u32,
        operator_session_seconds: u32,
    }

    /// One real discovery, then an exact retained-location capture Review with
    /// approval declined. No second provider, archive, export or app execution.
    #[test]
    #[ignore = "requires enrolled guest agent and exact first-party install control in a disposable Sandbox"]
    fn native_exe_installer_location_discovery_to_fresh_capture_review() {
        let fixture: NativeExeInstallCaptureFixture = serde_json::from_slice(
            &fs::read(PathBuf::from(
                std::env::var_os("AIW_DESKTOP_EXE_LOCATION_DISCOVERY_FIXTURE")
                    .expect("fixture JSON path"),
            ))
            .unwrap(),
        )
        .unwrap();
        assert!(
            fixture.retained_capture.is_none()
                && fixture.installed_operator.is_none()
                && !fixture.build_msix
        );
        assert_eq!(fs::read_dir(&fixture.evidence_parent).unwrap().count(), 0);
        let installer = aiw_runner::hold_exe_install_capture_source(&fixture.installer).unwrap();
        assert_eq!(installer.observation().sha256, fixture.installer_sha256);
        assert_eq!(
            installer.execution_architecture().unwrap(),
            aiw_admin_workflow::guided_assessment::ApplicationArchitecture::X86
        );
        drop(installer);
        let inputs=serde_json::from_value::<crate::exe_install_capture::ExeInstallCaptureInputs>(json!({
            "source":fixture.installer,"arguments":fixture.arguments,"rootRelativePath":"","timeoutSeconds":fixture.timeout_seconds,"scope":"machineProgramFilesDiscovery",
            "guestAgent":fixture.guest_agent,"guestAgentSha256":fixture.guest_agent_sha256,"evidenceParent":fixture.evidence_parent,"operator":fixture.operator
        })).unwrap();
        let gate = TestGate {
            approve: true,
            start: true,
            offered_start: Cell::new(false),
        };
        let (phase, discovered) = crate::exe_install_capture::run(inputs, &gate).unwrap();
        assert!(gate.offered_start.get());
        assert_eq!(phase, Phase::Completed, "{}", discovered.report_markdown);
        let locator = discovered
            .exe_install_capture
            .as_ref()
            .expect("receipt-bound discovery locator");
        let workspace = Path::new(&discovered.workspace);
        let report = crate::exe_install_capture::load(
            workspace,
            &discovered.run_id,
            &locator.project,
            &locator.guest_agent_sha256,
        )
        .unwrap();
        assert_eq!(report["requestedScope"], "machineProgramFilesDiscovery");
        assert_eq!(report["requestedRootRelativePath"], "");
        assert_eq!(report["installerSha256"], fixture.installer_sha256);
        assert_eq!(report["requestedArguments"], json!(fixture.arguments));
        assert_eq!(report["requestedTimeoutSeconds"], fixture.timeout_seconds);
        assert_eq!(report["recordedCleanupVerified"], true);
        assert_eq!(report["evidenceStatus"], "receiptBound");
        assert_eq!(report["receiptSha256"], locator.receipt_sha256);
        assert_eq!(report["evidenceRootHash"], locator.evidence_root_hash);
        let observed = &report["observation"];
        assert!(observed["capturedPayload"].is_null());
        assert!(observed["operator"].is_null());
        assert_eq!(observed["exitCode"], 0);
        assert_eq!(observed["jobEmpty"], true);
        assert_eq!(
            observed["process"]["wow64Architecture"]["processMachine"],
            332
        );
        assert_eq!(
            observed["process"]["wow64Architecture"]["nativeMachine"],
            34404
        );
        let roots = observed["locationDiscovery"]["roots"].as_array().unwrap();
        assert_eq!(roots.len(), 2);
        let root = roots
            .iter()
            .find(|r| r["anchor"] == "programFilesX86")
            .unwrap();
        let location = root["locations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["rootRelativePath"] == fixture.root_relative_path)
            .expect("fixture's actual discovered location");
        assert_eq!(location["absenceConfirmed"], true);
        assert_eq!(location["candidateScanComplete"], true);
        let candidate = location["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["relativePath"] == fixture.entry_point)
            .unwrap();
        assert_eq!(candidate["sha256"], fixture.entry_point_sha256);
        assert_eq!(candidate["architecture"], "x86");
        let followup=serde_json::from_value::<crate::exe_install_capture::DiscoveredExeCaptureInputs>(json!({
            "workspace":workspace,"runId":discovered.run_id,"project":locator.project,"guestAgentSha256":locator.guest_agent_sha256,"receiptSha256":locator.receipt_sha256,"evidenceRootHash":locator.evidence_root_hash,
            "anchor":"programFilesX86","rootRelativePath":fixture.root_relative_path,"operator":fixture.operator
        })).unwrap();
        struct ReviewOnly<'a> {
            fixture: &'a NativeExeInstallCaptureFixture,
            locator: &'a crate::RetainedInstallerLocator,
            run_id: &'a str,
            seen: Cell<bool>,
        }
        impl ApprovalGate for ReviewOnly<'_> {
            fn review(&self, review: &ApprovalReview) -> Result<Option<String>> {
                assert!(!self.seen.replace(true));
                assert_ne!(review.run_id, self.run_id);
                assert_not_started(&RunLayout::new(&review.workspace, &review.run_id)?);
                assert_eq!(
                    review.recipe["schemaVersion"],
                    "aiw.dev/exe-install-capture-review/v0alpha1"
                );
                assert_eq!(review.recipe["capture"]["scope"], "machineProgramFilesX86");
                assert_eq!(
                    review.recipe["capture"]["rootRelativePath"],
                    self.fixture.root_relative_path
                );
                assert_eq!(
                    review.recipe["capture"]["installerSha256"],
                    self.fixture.installer_sha256
                );
                assert_eq!(
                    review.recipe["capture"]["arguments"],
                    json!(self.fixture.arguments)
                );
                assert_eq!(
                    review.recipe["capture"]["timeoutSeconds"],
                    self.fixture.timeout_seconds
                );
                assert_eq!(
                    review.recipe["guestAgentSha256"],
                    self.locator.guest_agent_sha256
                );
                assert_eq!(review.recipe["sourceDiscovery"]["runId"], self.run_id);
                assert_eq!(
                    review.recipe["sourceDiscovery"]["receiptSha256"],
                    self.locator.receipt_sha256
                );
                assert_eq!(
                    review.recipe["sourceDiscovery"]["evidenceRootHash"],
                    self.locator.evidence_root_hash
                );
                Ok(None)
            }
            fn wait_for_start(&self, _: &ApprovalReview) -> Result<bool> {
                bail!("Discovery follow-up must not offer Start in this control")
            }
        }
        let review = ReviewOnly {
            fixture: &fixture,
            locator,
            run_id: &discovered.run_id,
            seen: Cell::new(false),
        };
        let (phase, result) =
            crate::exe_install_capture::run_discovered_capture(followup, &review).unwrap();
        assert!(review.seen.get());
        assert_eq!(phase, Phase::Cancelled);
        assert_eq!(result.outcome, ResultOutcome::NotRun);
        assert!(result.exe_install_capture.is_none());
        assert_eq!(
            crate::exe_install_capture::load(
                workspace,
                &discovered.run_id,
                &locator.project,
                &locator.guest_agent_sha256
            )
            .unwrap(),
            report
        );
        println!(
            "Discovery report: {}",
            serde_json::to_string_pretty(&report).unwrap()
        );
    }
    /// Real disposable worker control: one explicit installer capture, then
    /// receipt-bound export and ordinary portable replay authoring without
    /// carrying approval or running the captured application.
    #[test]
    #[ignore = "requires enrolled measured guest agent, known harmless EXE installer and disposable x64 Windows Sandbox; optional SDK for legacy unsigned build"]
    fn native_exe_install_capture_to_portable_candidate() {
        use aiw_admin_workflow::guided_assessment::{
            ApplicationArchitecture, AssessmentMode, PortableKind, author_operator_session_for_mode,
        };
        let fixture_path = PathBuf::from(
            std::env::var_os("AIW_DESKTOP_EXE_INSTALL_CAPTURE_FIXTURE")
                .expect("set fixture JSON path"),
        );
        let fixture: NativeExeInstallCaptureFixture =
            serde_json::from_slice(&fs::read(fixture_path).unwrap()).unwrap();
        assert_eq!(fs::read_dir(&fixture.evidence_parent).unwrap().count(), 0);
        let installer = aiw_runner::hold_exe_install_capture_source(&fixture.installer).unwrap();
        assert_eq!(installer.observation().sha256, fixture.installer_sha256);
        let installer_architecture = installer.execution_architecture().unwrap();
        drop(installer);
        let (capture_workspace, capture_run, locator) = if let Some(retained) =
            &fixture.retained_capture
        {
            (
                retained.workspace.clone(),
                retained.run_id.clone(),
                crate::RetainedInstallerLocator {
                    project: retained.project.clone(),
                    guest_agent_sha256: retained
                        .guest_agent_sha256
                        .clone()
                        .unwrap_or_else(|| fixture.guest_agent_sha256.clone()),
                    receipt_sha256: retained.receipt_sha256.clone(),
                    evidence_root_hash: retained.evidence_root_hash.clone(),
                },
            )
        } else {
            let inputs=serde_json::from_value::<crate::exe_install_capture::ExeInstallCaptureInputs>(json!({
            "source":fixture.installer,"arguments":fixture.arguments,"rootRelativePath":fixture.root_relative_path,
            "timeoutSeconds":fixture.timeout_seconds,"scope":fixture.scope,"guestAgent":fixture.guest_agent,"guestAgentSha256":fixture.guest_agent_sha256,
            "evidenceParent":fixture.evidence_parent,"operator":fixture.operator,"installationStateScope":fixture.installation_state_scope
        })).unwrap();
            let gate = TestGate {
                approve: true,
                start: true,
                offered_start: Cell::new(false),
            };
            let (phase, captured) = crate::exe_install_capture::run(inputs, &gate).unwrap();
            assert!(gate.offered_start.get());
            assert_eq!(phase, Phase::Completed, "{}", captured.report_markdown);
            assert_eq!(
                captured.outcome,
                ResultOutcome::Verified,
                "{}",
                captured.report_markdown
            );
            let locator = captured
                .exe_install_capture
                .expect("verified EXE capture locator");
            (PathBuf::from(captured.workspace), captured.run_id, locator)
        };
        let report = crate::exe_install_capture::load(
            &capture_workspace,
            &capture_run,
            &locator.project,
            &locator.guest_agent_sha256,
        )
        .unwrap();
        assert_eq!(report["recordedCleanupVerified"], true);
        assert_eq!(report["evidenceStatus"], "receiptBound");
        assert_eq!(report["installerSha256"], fixture.installer_sha256);
        assert_eq!(report["requestedArguments"], json!(fixture.arguments));
        assert_eq!(
            report["requestedRootRelativePath"],
            fixture.root_relative_path
        );
        assert_eq!(report["receiptSha256"], locator.receipt_sha256);
        assert_eq!(report["evidenceRootHash"], locator.evidence_root_hash);
        let observed = &report["observation"];
        if let Some(scope) = &fixture.installation_state_scope {
            assert_eq!(report["requestedInstallationStateScope"], json!(scope));
            let state = &observed["installationState"];
            assert_eq!(state["scope"], json!(scope));
            let changes = &report["installationStateChanges"];
            if let Some(expected) = &fixture.expected_installation_file {
                assert_eq!(state["before"]["filesystem"]["rootPresent"], false);
                assert_eq!(state["after"]["filesystem"]["rootPresent"], true);
                let diff = changes["filesystem"]["diffs"].as_array().unwrap();
                assert_eq!(diff.len(), 1);
                assert_eq!(diff[0]["kind"], "added");
                assert_eq!(diff[0]["after"], *expected);
                assert_eq!(changes["filesystem"]["incompleteRoots"], json!([]));
            }
            if let Some(expected) = &fixture.expected_installation_registry {
                let registry = &changes["registry"];
                assert_eq!(registry["incompleteScopes"], json!([]));
                let before = &state["before"]["registry"];
                let after = &state["after"]["registry"];
                assert_eq!(before["keys"], json!([]));
                assert_eq!(before["values"], json!([]));
                let keys = registry["keyChanges"].as_array().unwrap();
                let values = registry["valueChanges"].as_array().unwrap();
                assert!(!values.is_empty());
                assert_eq!(keys.len(), values.len());
                for view in ["registry64", "registry32"] {
                    let root = json!({"root":"userApplication", "view":view});
                    assert!(before["absentRoots"].as_array().unwrap().contains(&root));
                    let view_values: Vec<_> = values
                        .iter()
                        .filter(|value| value["after"]["view"] == view)
                        .collect();
                    let view_keys: Vec<_> = keys
                        .iter()
                        .filter(|key| key["entry"]["view"] == view)
                        .collect();
                    if after["absentRoots"].as_array().unwrap().contains(&root) {
                        assert!(view_values.is_empty() && view_keys.is_empty());
                    } else {
                        assert_eq!(view_values.len(), 1);
                        assert_eq!(view_keys.len(), 1);
                        assert_eq!(view_keys[0]["kind"], "added");
                        assert_eq!(
                            view_keys[0]["entry"],
                            json!({"root":"userApplication", "view":view, "path":""})
                        );
                        assert_eq!(view_values[0]["kind"], "added");
                        let mut measured = view_values[0]["after"].clone();
                        assert_eq!(measured["root"], "userApplication");
                        measured.as_object_mut().unwrap().remove("root");
                        measured.as_object_mut().unwrap().remove("view");
                        assert_eq!(measured, *expected);
                    }
                }
            }
        } else {
            assert!(report.get("requestedInstallationStateScope").is_none());
            assert!(observed.get("installationState").is_none());
        }
        if fixture.scope.is_current_user() {
            assert_eq!(report["requestedScope"], json!(fixture.scope));
            assert_eq!(observed["scope"], json!(fixture.scope));
            assert_eq!(observed["process"]["token"]["isElevated"], false);
            assert_eq!(observed["process"]["token"]["isAppContainer"], false);
            assert_eq!(observed["process"]["token"]["integrity"]["rid"], 8192);
            assert_eq!(observed["standardContext"]["administratorsEnabled"], false);
            assert_eq!(
                observed["standardContext"]["userSid"],
                observed["process"]["token"]["userSid"]
            );
            assert!(
                observed["standardContext"]["localAppData"]
                    .as_str()
                    .unwrap()
                    .ends_with(r"AppData\Local")
            );
            for key in ["environmentDestroyed", "profileUnloaded", "accountDeleted"] {
                assert_eq!(observed["accountCleanup"][key], true);
            }
            assert_eq!(observed["accountCleanup"]["errors"], json!([]));
        } else if fixture.scope.is_machine_x86() {
            assert_eq!(report["requestedScope"], json!(fixture.scope));
            assert_eq!(observed["scope"], json!(fixture.scope));
            assert_eq!(observed["process"]["token"]["isElevated"], true);
        } else {
            assert!(report["requestedScope"].is_null());
            assert_eq!(observed["process"]["token"]["isElevated"], true);
        }
        if fixture.scope.allows_mixed_pe() {
            assert_eq!(
                report["requestedInstallerArchitecture"],
                json!(installer_architecture)
            );
            if installer_architecture == ApplicationArchitecture::X86 {
                assert_eq!(
                    observed["process"]["wow64Architecture"],
                    json!({"processMachine":332,"nativeMachine":34404})
                );
            } else {
                assert!(observed["process"]["wow64Architecture"].is_null());
            }
        }
        assert_eq!(observed["rootAbsentBefore"], true);
        assert_eq!(observed["exitCode"], 0);
        assert_eq!(observed["jobEmpty"], true);
        assert_eq!(observed["candidateScanComplete"], true);
        let candidate = observed["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["relativePath"] == fixture.entry_point)
            .expect("measured chosen executable");
        assert_eq!(candidate["sha256"], fixture.entry_point_sha256);
        let candidate_architecture: ApplicationArchitecture =
            serde_json::from_value(candidate["architecture"].clone()).unwrap();
        if !fixture.scope.allows_mixed_pe() {
            assert_eq!(candidate_architecture, ApplicationArchitecture::X64);
        }
        let archive_manifest = &observed["capturedPayload"]["manifest"];
        let pin = archive_manifest["manifestSha256"].as_str().unwrap();
        let entries = archive_manifest["entries"].as_array().unwrap();
        if fixture.installation_state_scope.is_some() {
            // Qualification control has an exact known app payload; outside
            // diagnostic files must not enter its separately captured archive.
            assert_eq!(entries.len(), fixture.expected_companions.len() + 1);
            assert!(entries.iter().all(|entry| {
                entry["relativePath"] == fixture.entry_point
                    || fixture
                        .expected_companions
                        .contains_key(entry["relativePath"].as_str().unwrap())
            }));
        }
        for (relative_path, sha256) in &fixture.expected_companions {
            assert_ne!(relative_path, &fixture.entry_point);
            assert!(
                entries
                    .iter()
                    .any(|item| item["relativePath"] == *relative_path
                        && item["kind"] == "file"
                        && item["sha256"] == *sha256)
            );
        }
        if fixture.installation_state_scope.is_some() {
            assert!(fixture.installed_operator.is_none() && !fixture.build_msix);
            let reopened = crate::exe_install_capture::load(
                &capture_workspace,
                &capture_run,
                &locator.project,
                &locator.guest_agent_sha256,
            )
            .unwrap();
            assert_eq!(reopened, report);
            println!(
                "EXE installation effects capture result: {}",
                serde_json::to_string_pretty(&report).unwrap()
            );
            return;
        }
        if let Some(check) = &fixture.installed_operator {
            let mut raw = json!({
                "workspace":capture_workspace,"runId":capture_run,"project":locator.project,
                "guestAgentSha256":locator.guest_agent_sha256,"receiptSha256":locator.receipt_sha256,"evidenceRootHash":locator.evidence_root_hash,
                "entryPoint":fixture.entry_point,"task":check.task,"arguments":check.arguments,
                "windowWaitSeconds":check.window_wait_seconds,"operatorSessionSeconds":check.operator_session_seconds,"operator":fixture.operator
            });
            if locator.guest_agent_sha256 != fixture.guest_agent_sha256 {
                raw["currentGuestAgent"] = json!(fixture.guest_agent);
                raw["currentGuestAgentSha256"] = json!(fixture.guest_agent_sha256);
            }
            let inputs = serde_json::from_value::<
                crate::exe_install_capture::InstalledExeOperatorInputs,
            >(raw)
            .unwrap();
            let gate = TestGate {
                approve: true,
                start: true,
                offered_start: Cell::new(false),
            };
            println!(
                "Preparing installed-context test. Complete the reviewed task when the verified application window opens: {}",
                check.task
            );
            let (phase, tested) =
                crate::exe_install_capture::run_installed_operator(inputs, &gate).unwrap();
            assert!(gate.offered_start.get());
            assert_eq!(phase, Phase::Completed, "{}", tested.report_markdown);
            assert_eq!(
                tested.outcome,
                ResultOutcome::Verified,
                "{}",
                tested.report_markdown
            );
            assert_ne!(tested.run_id, capture_run);
            assert!(tested.exe_install_capture.is_none());
            let test_locator = tested
                .exe_installed_operator
                .expect("verified installed application test locator");
            let reopened = crate::exe_install_capture::load(
                Path::new(&tested.workspace),
                &tested.run_id,
                &test_locator.project,
                &test_locator.guest_agent_sha256,
            )
            .unwrap();
            assert_eq!(reopened["receiptSha256"], test_locator.receipt_sha256);
            assert_eq!(
                reopened["evidenceRootHash"],
                test_locator.evidence_root_hash
            );
            assert_eq!(reopened["installerSha256"], fixture.installer_sha256);
            assert_eq!(test_locator.guest_agent_sha256, fixture.guest_agent_sha256);
            assert_eq!(
                reopened["requestedOperator"]["sourceGuestAgentSha256"],
                locator.guest_agent_sha256
            );
            assert_eq!(reopened["requestedOperator"]["sourceRunId"], capture_run);
            assert_eq!(
                reopened["requestedOperator"]["sourceReceiptSha256"],
                locator.receipt_sha256
            );
            assert_eq!(
                reopened["requestedOperator"]["sourceEvidenceRootHash"],
                locator.evidence_root_hash
            );
            assert_eq!(reopened["requestedOperator"]["selected"], *candidate);
            assert_eq!(
                reopened["requestedOperator"]["arguments"],
                json!(check.arguments)
            );
            let result = &reopened["observation"];
            assert_eq!(
                result["process"]["token"]["isElevated"],
                !fixture.scope.is_current_user()
            );
            assert_eq!(result["exitCode"], 0);
            assert_eq!(result["jobEmpty"], true);
            assert!(result["capturedPayload"].is_null());
            assert_eq!(result["candidates"], json!([]));
            let app = &result["operator"];
            assert_eq!(app["selected"], *candidate);
            assert_eq!(app["process"]["imageSha256"], fixture.entry_point_sha256);
            assert_eq!(app["process"]["imageSizeBytes"], candidate["sizeBytes"]);
            assert_eq!(app["process"]["token"]["integrity"]["rid"], 8192);
            assert_eq!(app["process"]["token"]["isElevated"], false);
            assert_eq!(app["process"]["token"]["isAppContainer"], false);
            if fixture.scope.allows_mixed_pe() {
                assert_eq!(
                    reopened["schemaVersion"],
                    if fixture.scope.is_current_user_mixed_pe() {
                        "aiw.dev/wsb-exe-install-capture-report/v8"
                    } else {
                        "aiw.dev/wsb-exe-install-capture-report/v7"
                    }
                );
                assert_eq!(reopened["requestedScope"], json!(fixture.scope));
                assert_eq!(
                    reopened["requestedRootRelativePath"],
                    fixture.root_relative_path
                );
                assert_eq!(reopened["requestedArguments"], json!(fixture.arguments));
                assert_eq!(reopened["requestedTimeoutSeconds"], fixture.timeout_seconds);
                assert_eq!(
                    reopened["requestedInstallerArchitecture"],
                    json!(installer_architecture)
                );
                assert_eq!(result["scope"], json!(fixture.scope));
                assert_eq!(result["rootAbsentBefore"], true);
                let pair = json!({"processMachine":332,"nativeMachine":34404});
                assert_eq!(
                    result["process"]["wow64Architecture"],
                    if installer_architecture == ApplicationArchitecture::X86 {
                        pair.clone()
                    } else {
                        Value::Null
                    }
                );
                assert_eq!(
                    app["process"]["wow64Architecture"],
                    if candidate_architecture == ApplicationArchitecture::X86 {
                        pair.clone()
                    } else {
                        Value::Null
                    }
                );
                assert_eq!(
                    app["windowWow64Architecture"],
                    if candidate_architecture == ApplicationArchitecture::X86 {
                        pair
                    } else {
                        Value::Null
                    }
                );
                assert_eq!(
                    app["process"]["processSessionId"],
                    result["process"]["agentSessionId"]
                );
                assert_eq!(result["locationDiscovery"], Value::Null);
            }
            let cleanup = if fixture.scope.is_current_user() {
                assert_eq!(reopened["requestedScope"], json!(fixture.scope));
                assert_eq!(result["scope"], json!(fixture.scope));
                assert_eq!(result["process"]["token"]["isAppContainer"], false);
                assert_eq!(result["process"]["token"]["integrity"]["rid"], 8192);
                assert_eq!(result["standardContext"]["administratorsEnabled"], false);
                assert_eq!(
                    result["standardContext"]["userSid"],
                    result["process"]["token"]["userSid"]
                );
                assert_eq!(
                    result["standardContext"]["userSid"],
                    app["process"]["token"]["userSid"]
                );
                assert_eq!(
                    result["process"]["tokenSessionId"],
                    app["process"]["tokenSessionId"]
                );
                let authentication = result["installerAuthenticationId"]
                    .as_str()
                    .expect("measured installer logon identity");
                assert_eq!(authentication.len(), 16);
                assert!(
                    authentication
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                );
                assert_eq!(app["authenticationId"], authentication);
                assert!(app["standardContext"].is_null());
                assert!(app["accountCleanup"]["accountDeleted"].is_null());
                &result["accountCleanup"]
            } else {
                assert_eq!(app["standardContext"]["administratorsEnabled"], false);
                assert_eq!(
                    app["process"]["token"]["userSid"],
                    app["standardContext"]["userSid"]
                );
                assert_ne!(
                    app["process"]["token"]["userSid"],
                    result["process"]["token"]["userSid"]
                );
                &app["accountCleanup"]
            };
            assert_eq!(
                app["process"]["processSessionId"],
                app["process"]["tokenSessionId"]
            );
            assert_eq!(
                app["process"]["processSessionId"],
                result["process"]["processSessionId"]
            );
            assert_eq!(app["windowObserved"], true);
            assert_eq!(app["exitCode"], 0);
            assert_eq!(app["jobEmpty"], true);
            for key in ["environmentDestroyed", "profileUnloaded", "accountDeleted"] {
                assert_eq!(cleanup[key], true);
            }
            assert_eq!(cleanup["errors"], json!([]));
            assert_eq!(reopened["recordedCleanupVerified"], true);
            let prior = crate::exe_install_capture::load(
                &capture_workspace,
                &capture_run,
                &locator.project,
                &locator.guest_agent_sha256,
            )
            .unwrap();
            assert_eq!(
                prior, report,
                "previous capture report must remain unchanged and exportable"
            );
            println!(
                "EXE installed application test result: {}",
                serde_json::to_string_pretty(&reopened).unwrap()
            );
        }
        let export_inputs=serde_json::from_value::<crate::exe_install_capture::ExeInstallCaptureExportInputs>(json!({
            "workspace":capture_workspace,"runId":capture_run,"project":locator.project,
            "guestAgentSha256":locator.guest_agent_sha256,"receiptSha256":locator.receipt_sha256,
            "evidenceRootHash":locator.evidence_root_hash,"entryPoint":fixture.entry_point,"destinationParent":fixture.evidence_parent,
            "destinationLeaf":"captured-exe-application"
        })).unwrap();
        let exported = crate::exe_install_capture::export(export_inputs).unwrap();
        let source_path = PathBuf::from(exported["sourcePath"].as_str().unwrap());
        assert_eq!(exported["manifestSha256"], pin);
        assert_eq!(exported["entrypointRelativePath"], fixture.entry_point);
        if fixture.scope.allows_mixed_pe() {
            assert_eq!(
                exported["entrypointArchitecture"],
                json!(candidate_architecture)
            );
        }
        let observed = inspect_executables(&source_path, PortableKind::Folder).unwrap();
        assert_eq!(observed.manifest_sha256, pin);
        assert!(observed.executables.contains(&fixture.entry_point));
        assert_eq!(
            observed.architectures.get(&fixture.entry_point),
            Some(&candidate_architecture)
        );
        if candidate_architecture == ApplicationArchitecture::X86 {
            assert!(fixture.scope.allows_mixed_pe());
            let project = author_operator_session_for_mode(
                &source_path,
                PortableKind::Folder,
                pin,
                &fixture.entry_point,
                120,
                "Use the measured captured executable",
                AssessmentMode::Ordinary,
                None,
            )
            .unwrap();
            assert_eq!(
                serde_json::to_value(project).unwrap()["application"]["architecture"],
                "x86"
            );
            assert!(
                save_basic_check(
                    &source_path,
                    PortableKind::Folder,
                    pin,
                    &fixture.entry_point,
                    AssessmentMode::Ordinary,
                    &fixture.evidence_parent
                )
                .is_err(),
                "x86 capture must not authorize unattended replay"
            );
            assert!(
                !fixture.build_msix,
                "qualify unsigned packaging separately after interactive assessment"
            );
            println!(
                "EXE capture and remeasured x86 portable interactive preview: {}",
                serde_json::to_string_pretty(&report).unwrap()
            );
            return;
        }
        let check = save_basic_check(
            &source_path,
            PortableKind::Folder,
            pin,
            &fixture.entry_point,
            AssessmentMode::Ordinary,
            &fixture.evidence_parent,
        )
        .unwrap();
        let preview = application_assessment::preview_from_files(
            &check.project,
            &check.settings,
            &source_path,
        )
        .unwrap();
        assert_eq!(preview.provider_calls, 0);
        assert_eq!(preview.application_executions, 0);
        let compiled = preview
            .compiled
            .expect("ordinary portable assessment preview");
        let (package, manifest_sha256) = export_portable_replay(
            &check.project,
            &check.settings,
            &source_path,
            &BTreeMap::new(),
            &fixture.evidence_parent,
            "captured-exe-replay",
            &compiled.semantic_sha256,
        )
        .unwrap();
        println!(
            "EXE capture result: {}\nportable replay: {} manifest {}",
            serde_json::to_string_pretty(&report).unwrap(),
            package.display(),
            manifest_sha256
        );
        if fixture.build_msix {
            use aiw_admin_workflow::portable_msix::{CandidateRequest, PackageMode, build, review};
            let req = CandidateRequest {
                package,
                manifest_sha256,
                package_mode: PackageMode::AppContainer,
                executable: fixture.entry_point,
                name: "AIW.ExeCapture.NativeControl".into(),
                publisher: "CN=AIW Native Capture Lab".into(),
                version: "1.0.0.0".into(),
                output: fixture.evidence_parent.join("captured-exe-candidate.msix"),
            };
            let reviewed = review(req.clone()).unwrap();
            let approval = reviewed["planSha256"].as_str().unwrap().to_owned();
            assert_eq!(reviewed["status"], "review");
            assert_eq!(reviewed["plan"]["fullTrust"], false);
            let built = build(req, approval.clone()).unwrap();
            assert_eq!(built["status"], "pre-sign candidate");
            assert_eq!(built["planSha256"], approval);
            assert_eq!(built["signed"], false);
            println!(
                "unsigned captured EXE candidate: {}",
                serde_json::to_string_pretty(&built).unwrap()
            );
        }
    }
    fn native_capture_to_portable_candidate(
        fixture: &NativeMsiCaptureFixture,
        workspace: &Path,
        run_id: &str,
        project: &Path,
        expected: Option<&crate::MsiDiscoveryLocator>,
        expected_report_kind: Option<&str>,
    ) {
        use aiw_admin_workflow::guided_assessment::{AssessmentMode, PortableKind};
        let report =
            crate::msi_capture::load(workspace, run_id, project, &fixture.guest_agent_sha256)
                .unwrap();
        if let Some(kind) = expected_report_kind {
            assert_eq!(report["reportKind"], kind);
        }
        let current_user = report["reportKind"] == "completedCurrentUserCapture";
        let machine_x86 = report["reportKind"] == "completedMachineX86Capture";
        let user_x86 = report["reportKind"] == "completedCurrentUserX86Capture";
        let intel = machine_x86 || user_x86;
        if current_user {
            assert_eq!(
                report["discovery"]["currentUser"]["before"]["status"],
                "notRegistered"
            );
            assert_eq!(
                report["discovery"]["currentUser"]["after"]["status"],
                "installed"
            );
            assert_eq!(
                report["discovery"]["beforeInstall"]["status"],
                "notRegistered"
            );
            assert_eq!(
                report["discovery"]["afterInstall"]["status"],
                "notRegistered"
            );
            let user = &report["discovery"]["currentUser"];
            assert_eq!(
                user["context"]["userSid"],
                user["installerToken"]["userSid"]
            );
            assert_eq!(user["context"]["administratorsEnabled"], false);
            assert_eq!(user["installerToken"]["integrity"]["rid"], 8192);
            assert_eq!(user["installerToken"]["isElevated"], false);
            let capture = &report["currentUserCapture"];
            assert_eq!(capture["rootAbsentBefore"], true);
            assert_eq!(capture["jobEmpty"], true);
            assert!(capture["processSessionId"].as_u64().unwrap() > 0);
            assert_eq!(capture["processSessionId"], capture["tokenSessionId"]);
            assert_eq!(capture["processSessionId"], capture["agentSessionId"]);
            assert_eq!(capture["candidateScanComplete"], true);
            for key in ["environmentDestroyed", "profileUnloaded", "accountDeleted"] {
                assert_eq!(capture["accountCleanup"][key], true);
            }
            assert_eq!(capture["accountCleanup"]["errors"], json!([]));
            let candidate = capture["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["relativePath"] == fixture.entry_point)
                .expect("measured x64 candidate");
            assert_eq!(
                candidate["sha256"],
                fixture.entry_point_sha256.as_deref().unwrap()
            );
            assert_eq!(candidate["architecture"], "x64");
        } else if intel {
            let capture = if user_x86 {
                &report["currentUserX86Capture"]["capture"]
            } else {
                &report["machineX86Capture"]
            };
            assert_eq!(capture["packageTemplate"], "Intel;1033");
            assert_eq!(capture["clientArchitecture"], "x64");
            assert_eq!(
                capture["installerImagePath"]
                    .as_str()
                    .unwrap()
                    .to_ascii_lowercase(),
                r"c:\windows\system32\msiexec.exe"
            );
            assert_eq!(
                report["discovery"]["beforeInstall"]["status"],
                "notRegistered"
            );
            if user_x86 {
                assert_eq!(
                    report["discovery"]["afterInstall"]["status"],
                    "notRegistered"
                );
                let user = &report["discovery"]["currentUser"];
                assert_eq!(user["before"]["status"], "notRegistered");
                assert_eq!(user["after"]["status"], "installed");
                assert_eq!(user["context"]["administratorsEnabled"], false);
                assert_eq!(
                    user["context"]["userSid"],
                    capture["installerToken"]["userSid"]
                );
                assert_ne!(
                    capture["installerToken"]["userSid"],
                    capture["agentUserSid"]
                );
                assert_eq!(capture["installerToken"]["isElevated"], false);
                assert_eq!(capture["installerToken"]["integrity"]["rid"], 8192);
                let cleanup = &report["currentUserX86Capture"]["accountCleanup"];
                for key in ["environmentDestroyed", "profileUnloaded", "accountDeleted"] {
                    assert_eq!(cleanup[key], true);
                }
                assert_eq!(cleanup["errors"], json!([]));
            } else {
                assert_eq!(report["discovery"]["afterInstall"]["status"], "installed");
                assert!(report["discovery"]["currentUser"].is_null());
                assert_eq!(capture["installerToken"]["isElevated"], true);
                assert_eq!(
                    capture["installerToken"]["userSid"],
                    capture["agentUserSid"]
                );
            }
            assert!(capture["processSessionId"].as_u64().unwrap() > 0);
            assert_eq!(capture["processSessionId"], capture["tokenSessionId"]);
            assert_eq!(capture["processSessionId"], capture["agentSessionId"]);
            assert_eq!(capture["rootAbsentBefore"], true);
            assert_eq!(capture["jobEmpty"], true);
            assert_eq!(capture["candidateScanComplete"], true);
            let candidate = capture["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["relativePath"] == fixture.entry_point)
                .expect("measured x86 capture candidate");
            assert_eq!(
                candidate["sha256"],
                fixture.entry_point_sha256.as_deref().unwrap()
            );
            assert_eq!(candidate["architecture"], "x86");
        } else {
            assert_eq!(report["reportKind"], "completedCapture");
            assert!(
                fixture.entry_point_sha256.is_none(),
                "a direct current-user receipt is required"
            );
        }
        assert_eq!(report["installerSha256"], fixture.installer_sha256);
        if let Some(locator) = expected {
            assert_eq!(locator.guest_agent_sha256, fixture.guest_agent_sha256);
            assert_eq!(report["receiptSha256"], locator.receipt_sha256);
            assert_eq!(report["evidenceRootHash"], locator.evidence_root_hash);
        }
        assert_eq!(report["recordedCleanupVerified"], true);
        assert_eq!(
            report["capturedPayload"]["rootRelativePath"],
            fixture.capture_root_relative_path
        );
        let entry = if current_user || intel {
            fixture.entry_point.as_str()
        } else {
            report["entrypointRelativePath"].as_str().unwrap()
        };
        let archive_manifest = &report["capturedPayload"]["manifest"];
        let pin = archive_manifest["manifestSha256"].as_str().unwrap();
        let entries = archive_manifest["entries"].as_array().unwrap();
        assert!(!fixture.expected_companions.is_empty());
        for companion in &fixture.expected_companions {
            assert!(
                aiw_admin_workflow::guided_assessment::safe_assessment_relative_path(companion)
            );
            assert_ne!(companion, entry);
            assert!(
                entries
                    .iter()
                    .any(|item| item["relativePath"] == *companion && item["kind"] == "file"),
                "The reviewed subtree is missing expected companion {companion}"
            );
        }
        let export_inputs=serde_json::from_value::<crate::msi_capture::MsiCaptureExportInputs>(json!({
            "workspace":workspace,"runId":run_id,"project":project,
            "guestAgentSha256":fixture.guest_agent_sha256,"receiptSha256":report["receiptSha256"],
            "evidenceRootHash":report["evidenceRootHash"],"destinationParent":fixture.evidence_parent,
            "destinationLeaf":"captured-application","entryPoint":if current_user || intel { Some(entry) } else { None },"machineX86Capture":machine_x86,"currentUserX86Capture":user_x86
        })).unwrap();
        let exported = crate::msi_capture::export(export_inputs).unwrap();
        let source_path = PathBuf::from(exported["sourcePath"].as_str().unwrap());
        assert_eq!(exported["manifestSha256"], pin);
        assert_eq!(exported["entrypointRelativePath"], entry);
        let observed = inspect_executables(&source_path, PortableKind::Folder).unwrap();
        assert_eq!(observed.manifest_sha256, pin);
        assert!(observed.executables.contains(&entry.to_owned()));
        for companion in &fixture.expected_companions {
            let expected = entries
                .iter()
                .find(|item| item["relativePath"] == *companion)
                .unwrap();
            if let Some(hash) = fixture.expected_companion_sha256.get(companion) {
                assert_eq!(expected["sha256"], hash.as_str());
            }
            let size = expected["sizeBytes"].as_u64().unwrap();
            let file = aiw_windows_platform::HeldApplicationFile::open_bounded(
                &companion
                    .split('/')
                    .fold(source_path.clone(), |parent, leaf| parent.join(leaf)),
                size.max(1),
            )
            .unwrap();
            assert_eq!(file.observation().size_bytes, size);
            assert_eq!(
                file.observation().sha256,
                expected["sha256"].as_str().unwrap()
            );
            file.revalidate().unwrap();
        }
        if intel {
            assert_eq!(exported["entrypointArchitecture"], "x86");
            assert_eq!(
                observed.architectures.get(entry),
                Some(&aiw_admin_workflow::guided_assessment::ApplicationArchitecture::X86)
            );
            let project = aiw_admin_workflow::guided_assessment::author_operator_session_for_mode(
                &source_path,
                PortableKind::Folder,
                pin,
                entry,
                120,
                "Use the measured captured executable",
                AssessmentMode::Ordinary,
                None,
            )
            .unwrap();
            assert_eq!(
                serde_json::to_value(project).unwrap()["application"]["architecture"],
                "x86"
            );
            assert!(
                save_basic_check(
                    &source_path,
                    PortableKind::Folder,
                    pin,
                    entry,
                    AssessmentMode::Ordinary,
                    &fixture.evidence_parent
                )
                .is_err()
            );
            println!(
                "Machine x86 MSI capture result: {}",
                serde_json::to_string_pretty(&report).unwrap()
            );
            return;
        }
        let check = save_basic_check(
            &source_path,
            PortableKind::Folder,
            pin,
            entry,
            AssessmentMode::Ordinary,
            &fixture.evidence_parent,
        )
        .unwrap();
        let preview = application_assessment::preview_from_files(
            &check.project,
            &check.settings,
            &source_path,
        )
        .unwrap();
        assert_eq!(preview.provider_calls, 0);
        assert_eq!(preview.application_executions, 0);
        let compiled = preview
            .compiled
            .expect("ordinary portable assessment preview");
        let (package, manifest_sha256) = export_portable_replay(
            &check.project,
            &check.settings,
            &source_path,
            &BTreeMap::new(),
            &fixture.evidence_parent,
            "captured-replay",
            &compiled.semantic_sha256,
        )
        .unwrap();
        println!(
            "capture result: {}\nportable replay: {} manifest {}",
            serde_json::to_string_pretty(&report).unwrap(),
            package.display(),
            manifest_sha256
        );
        if fixture.build_msix {
            use aiw_admin_workflow::portable_msix::{CandidateRequest, PackageMode, build, review};
            let req = CandidateRequest {
                package,
                manifest_sha256,
                package_mode: PackageMode::FullTrust,
                executable: entry.to_owned(),
                name: "AIW.Capture.NativeControl".into(),
                publisher: "CN=AIW Native Capture Lab".into(),
                version: "1.0.0.0".into(),
                output: fixture.evidence_parent.join("captured-candidate.msix"),
            };
            let reviewed = review(req.clone()).unwrap();
            assert_eq!(reviewed["status"], "review");
            let approval = reviewed["planSha256"].as_str().unwrap().to_owned();
            let built = build(req, approval.clone()).unwrap();
            assert_eq!(built["status"], "pre-sign candidate");
            assert_eq!(built["planSha256"], approval);
            assert_eq!(built["signed"], false);
            assert_eq!(built["path"], reviewed["plan"]["output"]);
            let package_path = PathBuf::from(built["path"].as_str().unwrap());
            let bytes = aiw_windows_platform::HeldApplicationFile::open_bounded(
                &package_path,
                512 * 1024 * 1024,
            )
            .unwrap();
            assert_eq!(
                bytes.observation().sha256,
                built["sha256"].as_str().unwrap()
            );
            bytes.revalidate().unwrap();
            println!(
                "unsigned captured candidate: {}",
                serde_json::to_string_pretty(&built).unwrap()
            );
        }
    }
    #[test]
    #[ignore = "requires a settled retained operator result and pinned local MakeAppx tools; never executes the application"]
    fn native_retained_operator_to_unsigned_msix() {
        use aiw_admin_workflow::portable_msix::{CandidateRequest, PackageMode, build, review};
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Fixture {
            workspace: PathBuf,
            run_id: String,
            output_parent: PathBuf,
            #[serde(default)]
            internet_client: bool,
        }
        let fixture_path = PathBuf::from(
            std::env::var_os("AIW_DESKTOP_OPERATOR_PACKAGE_FIXTURE").expect("fixture path"),
        );
        let fixture: Fixture =
            serde_json::from_slice(&std::fs::read(fixture_path).unwrap()).unwrap();
        let (_, before) = load_portable_operator_result(&fixture.workspace, &fixture.run_id)
            .unwrap()
            .expect("retained operator result");
        let historical = {
            let run = open_operator_run(&fixture.workspace, &fixture.run_id)
                .unwrap()
                .unwrap();
            aiw_runner::report_windows_sandbox_portable_operator_session(
                run.root.resolved_path(),
                &fixture.run_id,
                &run.project,
                &run.agent,
            )
            .unwrap()
        };
        assert_eq!(historical.recorded_cleanup_verified, Some(true));
        assert!(
            export_operator_packaging_source(
                &fixture.workspace,
                "wrong-run",
                &fixture.output_parent,
                "wrong"
            )
            .is_err()
        );
        assert!(!fixture.output_parent.join("wrong").exists());
        assert!(
            export_operator_packaging_source(
                &fixture.workspace,
                &fixture.run_id,
                &fixture.workspace,
                "invalid-output"
            )
            .is_err()
        );
        assert!(!fixture.workspace.join("invalid-output").exists());
        let (package, manifest_sha256) = export_operator_packaging_source(
            &fixture.workspace,
            &fixture.run_id,
            &fixture.output_parent,
            "packaging-source",
        )
        .unwrap();
        let verified =
            aiw_admin_workflow::application_package::verify_package_with_manifest_sha256(
                &package,
                Some(&manifest_sha256),
            )
            .unwrap();
        assert_eq!(
            verified.package.compiled.portable_manifest_sha256,
            historical.source_manifest_sha256
        );
        assert_eq!(verified.package.compiled.mode, historical.requested_mode);
        assert!(verified.inputs.is_empty());
        let x86 = historical.requested_architecture
            == aiw_admin_workflow::guided_assessment::ApplicationArchitecture::X86;
        assert_eq!(verified.package.is_packaging_only(), x86);
        if x86 {
            assert!(verified.package.compiled.settings.assertions.is_empty());
            assert!(verified.package.compiled.validate().is_err());
        }
        assert_eq!(
            verified.package.project.metadata.labels["aiw.sourceRunId"],
            fixture.run_id
        );
        assert_eq!(
            verified.package.project.metadata.labels["aiw.sourceProjectRevisionSha256"],
            historical.project_revision_sha256
        );
        let steps = serde_json::to_value(&verified.package.compiled.steps).unwrap();
        assert!(
            steps
                .as_array()
                .unwrap()
                .iter()
                .any(|step| step["type"] == "launch"
                    && step["path"] == historical.requested_executable
                    && step["arguments"].as_array().is_some_and(Vec::is_empty))
        );
        let restricted = historical.requested_mode
            == aiw_admin_workflow::guided_assessment::AssessmentMode::ClassicAppContainer;
        drop(verified);
        let request = CandidateRequest {
            package,
            manifest_sha256,
            package_mode: if fixture.internet_client {
                PackageMode::AppContainerInternetClient
            } else if restricted {
                PackageMode::AppContainer
            } else {
                PackageMode::FullTrust
            },
            executable: historical.requested_executable.clone(),
            name: "AIW.Retained.OperatorControl".into(),
            publisher: "CN=AIW Native Operator Lab".into(),
            version: "1.0.0.0".into(),
            output: fixture.output_parent.join("operator-candidate.msix"),
        };
        let reviewed = review(request.clone()).unwrap();
        assert_eq!(reviewed["status"], "review");
        assert_eq!(
            reviewed["plan"]["fullTrust"],
            !restricted && !fixture.internet_client
        );
        if fixture.internet_client {
            assert_eq!(
                reviewed["plan"]["schema"],
                "aiw.dev/portable-msix-candidate/v2"
            );
            assert_eq!(reviewed["plan"]["internetClient"], true);
        } else {
            assert_eq!(
                reviewed["plan"]["schema"],
                "aiw.dev/portable-msix-candidate/v1"
            );
            assert!(reviewed["plan"].get("internetClient").is_none());
        }
        assert_eq!(
            reviewed["plan"]["architecture"],
            if x86 { "x86" } else { "x64" }
        );
        assert!(!request.output.exists());
        let approval = reviewed["planSha256"].as_str().unwrap();
        let built = build(request, approval.to_owned()).unwrap();
        assert_eq!(built["status"], "pre-sign candidate");
        assert_eq!(built["planSha256"], approval);
        assert_eq!(built["signed"], false);
        if fixture.internet_client {
            assert_eq!(built["internetClient"], true);
        } else {
            assert!(built.get("internetClient").is_none());
        }
        assert_eq!(built["installationTested"], false);
        assert_eq!(built["isolationTested"], false);
        let (_, after) = load_portable_operator_result(&fixture.workspace, &fixture.run_id)
            .unwrap()
            .unwrap();
        assert_eq!(before.report_markdown, after.report_markdown);
        println!(
            "{}",
            json!({"runId":fixture.run_id,"sourceManifestSha256":historical.source_manifest_sha256,
            "review":reviewed,"build":built,"historicalReportUnchanged":true})
        );
    }

    #[test]
    #[ignore = "requires an enrolled harmless portable GUI control and an operator to close each reviewed window in separate disposable Windows Sandbox sessions"]
    fn native_portable_operator_repeat_control() {
        let fixture_path = PathBuf::from(
            std::env::var_os("AIW_DESKTOP_PORTABLE_OPERATOR_FIXTURE")
                .expect("set fixture JSON path"),
        );
        let fixture: NativeOperatorFixture =
            serde_json::from_slice(&fs::read(&fixture_path).unwrap()).unwrap();
        let choices = inspect_executables(&fixture.source, fixture.kind).unwrap();
        assert!(choices.executables.contains(&fixture.entry));
        let measured_architecture = choices
            .architectures
            .get(&fixture.entry)
            .copied()
            .expect("held control executable architecture");
        let ordinary_gate = TestGate {
            approve: true,
            start: true,
            offered_start: Cell::new(false),
        };
        let task = fixture.task.as_deref().unwrap_or(
            "Type AIW portable operator control into the visible field and close normally.",
        );
        println!(
            "Preparing ordinary reviewed session. When its window appears, perform the reviewed task: {task}"
        );
        let measured_file_check = fixture.artifact.is_some();
        let (phase, ordinary) = run_guided_portable_operator_with_state(
            &fixture.source,
            fixture.kind,
            &choices.manifest_sha256,
            &fixture.entry,
            240,
            task,
            aiw_admin_workflow::guided_assessment::AssessmentMode::Ordinary,
            &fixture.guest_agent,
            &fixture.guest_agent_sha256,
            &fixture.evidence_parent,
            &fixture.operator,
            fixture.artifact,
            fixture.state_scope.clone(),
            &ordinary_gate,
        )
        .unwrap();
        println!("Ordinary report: {}", ordinary.report_markdown);
        assert_eq!(phase, Phase::Completed);
        assert_eq!(
            ordinary.outcome,
            ResultOutcome::Verified,
            "{}",
            ordinary.summary
        );
        assert!(ordinary_gate.offered_start.get());

        let restricted_gate = TestGate {
            approve: true,
            start: true,
            offered_start: Cell::new(false),
        };
        println!(
            "Preparing fresh reviewed repeat in Classic AppContainer mode. When its window appears, repeat the same task and close normally."
        );
        let (phase, restricted) = run_repeat_portable_operator(
            Path::new(&ordinary.workspace),
            &ordinary.run_id,
            &fixture.operator,
            &restricted_gate,
        )
        .unwrap();
        println!("Restricted report: {}", restricted.report_markdown);
        assert_eq!(phase, Phase::Completed);
        assert_eq!(
            restricted.outcome,
            ResultOutcome::Verified,
            "{}",
            restricted.summary
        );
        assert!(restricted_gate.offered_start.get());

        for result in [&ordinary, &restricted] {
            let (_, reopened) =
                load_portable_operator_result(Path::new(&result.workspace), &result.run_id)
                    .unwrap()
                    .unwrap();
            assert_eq!(reopened.report_markdown, result.report_markdown);
        }
        let comparison = crate::retained_assessments::compare(
            Path::new(&ordinary.workspace),
            &ordinary.run_id,
            Path::new(&restricted.workspace),
            &restricted.run_id,
        )
        .unwrap();
        println!("Comparison: {comparison}");
        assert_eq!(comparison["comparisonKind"], "portableOperator");
        assert_eq!(comparison["comparable"], true);
        assert_eq!(comparison["baseline"]["workflowStatus"], "passed");
        assert_eq!(comparison["candidate"]["workflowStatus"], "passed");
        assert_eq!(comparison["measuredFileCheck"], measured_file_check);
        if measured_architecture
            == aiw_admin_workflow::guided_assessment::ApplicationArchitecture::X86
        {
            for result in [&ordinary, &restricted] {
                let report: Value = serde_json::from_str(&result.report_markdown).unwrap();
                assert_eq!(report["requestedArchitecture"], "x86");
                let root = &report["observation"]["process"];
                assert_eq!(
                    root["wow64Architecture"],
                    json!({"processMachine":332,"nativeMachine":34404})
                );
                assert_eq!(root["token"]["isElevated"], false);
                assert!(result.summary.contains("WOW64"));
                // Unsigned packaging is independently qualified from a retained
                // result; do not repeat provider runs just to build a package.
            }
        }
        if let Some(expected) = &fixture.expected_sampled_workers {
            let (ordinary_unknown, restricted_unknown) =
                assert_sampled_pair(&ordinary, &restricted, &comparison, expected);
            println!(
                "Sampled member observations: unknown image names ordinary={ordinary_unknown}, Classic={restricted_unknown}."
            );
        }
        if let Some(scope) = &fixture.state_scope {
            let ordinary_report: Value = serde_json::from_str(&ordinary.report_markdown).unwrap();
            let restricted_report: Value =
                serde_json::from_str(&restricted.report_markdown).unwrap();
            let requested = serde_json::to_value(scope).unwrap();
            for (role, report) in [
                ("baseline", &ordinary_report),
                ("candidate", &restricted_report),
            ] {
                assert_eq!(report["requestedStateScope"], requested);
                assert_eq!(report["observation"]["state"]["scope"], requested);
                assert!(report["observation"]["state"]["before"].is_object());
                assert!(report["observation"]["state"]["after"].is_object());
                assert!(report["stateChanges"].is_object());
                assert_eq!(comparison[role]["requestedStateScope"], requested);
                assert_eq!(
                    comparison[role]["stateObservation"],
                    report["observation"]["state"]
                );
                assert_eq!(comparison[role]["stateChanges"], report["stateChanges"]);
            }
            if fixture.expected_state_control {
                assert_eq!(
                    requested,
                    json!({"filesystem":{"root":"localAppData","relativePath":"AIW-State-Control"},"registrySoftwareSubtree":"AIW-State-Control"})
                );
                let observed = &ordinary_report["observation"]["state"];
                assert_eq!(observed["before"]["filesystem"]["rootPresent"], false);
                assert_eq!(
                    observed["before"]["filesystem"]["snapshot"]["entries"],
                    json!([])
                );
                assert_eq!(
                    observed["before"]["filesystem"]["snapshot"]["issues"],
                    json!([])
                );
                assert_eq!(observed["after"]["filesystem"]["rootPresent"], true);
                assert_eq!(
                    observed["after"]["filesystem"]["snapshot"]["issues"],
                    json!([])
                );
                let files = observed["after"]["filesystem"]["snapshot"]["entries"]
                    .as_array()
                    .unwrap();
                assert!(files.iter().any(|f| f["path"] == "settings.txt"
                    && f["sizeBytes"] == 24
                    && f["sha256"]
                        == "52287c2fa482fcfe0eade90228a4715e681bae3f05fb13eae970766a3fd94909"));
                assert_eq!(observed["before"]["registry"]["issues"], json!([]));
                assert_eq!(
                    observed["before"]["registry"]["absentRoots"]
                        .as_array()
                        .unwrap()
                        .len(),
                    2
                );
                assert_eq!(observed["after"]["registry"]["issues"], json!([]));
                let values = observed["after"]["registry"]["values"].as_array().unwrap();
                assert!(values.iter().any(|v| v["name"] == "Setting"
                    && v["valueType"] == 1
                    && v["sizeBytes"] == 44
                    && v["sha256"]
                        == "997e51906163b88467023481b0cdb24eb866f1ddd238e3884475c9e1716ca31a"));
                assert!(
                    ordinary_report["stateChanges"]["filesystem"]["diffs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|d| d["kind"] == "added" && d["after"]["path"] == "settings.txt")
                );
                assert!(
                    ordinary_report["stateChanges"]["registry"]["valueChanges"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|d| d["kind"] == "added" && d["after"]["name"] == "Setting")
                );
                // Restricted behavior is an independent real observation, not
                // an expectation of denied writes or an isolation verdict.
                println!(
                    "Restricted reviewed-state observations: {}",
                    restricted_report["stateChanges"]
                );
            }
        } else {
            assert!(!fixture.expected_state_control);
        }
        if measured_file_check {
            let ordinary: Value = serde_json::from_str(&ordinary.report_markdown).unwrap();
            let restricted: Value = serde_json::from_str(&restricted.report_markdown).unwrap();
            assert_eq!(
                ordinary["requestedArtifact"],
                restricted["requestedArtifact"]
            );
            assert_eq!(
                ordinary["requestedArtifact"],
                ordinary["observation"]["operatorArtifact"]
            );
            assert_eq!(
                restricted["requestedArtifact"],
                restricted["observation"]["operatorArtifact"]
            );
            assert!(ordinary["requestedArtifact"]["output"]["sha256"].is_string());
        }
    }

    #[test]
    fn dispatch_requires_durable_approval_and_separate_start() {
        for (approve, start) in [(false, false), (true, false), (true, true)] {
            let root =
                std::env::temp_dir().join(format!("aiw-desktop-dispatch-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&root).unwrap();
            let fixture = OwnedFixture(root);
            let plan = RunPlan::new(
                "desktop-test",
                "project",
                "a".repeat(64),
                RunLifecycleKind::Assessment,
                "now",
                vec![PlannedAction::AssessHost],
                vec![],
            )
            .unwrap();
            let layout = RunLayout::new(&fixture.0, &plan.run_id).unwrap();
            layout.create(&plan).unwrap();
            let review = ApprovalReview {
                run_id: plan.run_id.clone(),
                workspace: fixture.0.clone(),
                evidence_root: fixture.0.clone(),
                recipe: json!({}),
                proposed_approval: ApprovalRecord::for_plan(&plan, "operator", "now").unwrap(),
                plan,
            };
            let gate = TestGate {
                approve,
                start,
                offered_start: Cell::new(false),
            };
            let mut started = false;
            let dispatch = dispatch_with_gate(&gate, &review, || {
                assert!(gate.offered_start.get());
                started = true;
                Ok(())
            })
            .unwrap();
            assert_eq!(gate.offered_start.get(), approve);
            assert_eq!(started, start);
            assert_eq!(layout.approval_path().exists(), approve);
            assert_not_started(&layout);
            assert!(matches!(
                (approve, start, dispatch),
                (false, false, AssessmentDispatch::ApprovalDeclined)
                    | (true, false, AssessmentDispatch::StartDeclined)
                    | (true, true, AssessmentDispatch::Attempted(Ok(())))
            ));
        }
    }

    #[test]
    fn desktop_cancellation_preserves_the_verified_retained_outcome() {
        for (verified, status, expected) in [
            (false, Some("notRun"), ResultOutcome::NotRun),
            (
                true,
                Some("authenticatedLocalStart"),
                ResultOutcome::Verified,
            ),
            (
                false,
                Some("authenticatedLocalStart"),
                ResultOutcome::Incomplete,
            ),
            (false, Some("incompleteStart"), ResultOutcome::Incomplete),
            (false, None, ResultOutcome::Incomplete),
        ] {
            assert_eq!(cancelled_assessment_outcome(verified, status), expected);
        }
    }

    struct OwnedTestGate {
        controller: Controller,
        id: String,
    }

    impl ApprovalGate for OwnedTestGate {
        fn review(&self, review: &ApprovalReview) -> Result<Option<String>> {
            let shown = Review {
                workflow_name: "First-party assessment control".into(),
                challenge_id: String::new(),
                plan_hash: review.proposed_approval.plan_hash.to_string(),
                exact_confirmation: format!("approve {}", review.proposed_approval.plan_hash),
                operator_identity: review.proposed_approval.approved_by.to_string(),
                recipe_json: String::new(),
                plan_json: String::new(),
                approval_json: String::new(),
                evidence_root: review.evidence_root.display().to_string(),
                workspace: review.workspace.display().to_string(),
            };
            let response = self
                .controller
                .offer_review(&self.id, shown)
                .map_err(anyhow::Error::msg)?;
            let review = self.controller.snapshot().review.unwrap();
            self.controller
                .approve(&self.id, &review.challenge_id, &review.exact_confirmation)
                .map_err(anyhow::Error::msg)?;
            Ok(response.recv_timeout(Duration::from_secs(1))?)
        }

        fn wait_for_start(&self, review: &ApprovalReview) -> Result<bool> {
            let layout = RunLayout::new(&review.workspace, &review.run_id)?;
            assert!(matches!(
                layout.status()?,
                RecoveryStatus::Ready { approval, .. } if approval == review.proposed_approval
            ));
            assert_not_started(&layout);
            let response = self
                .controller
                .offer_start(&self.id)
                .map_err(anyhow::Error::msg)?;
            assert!(
                self.controller
                    .cancel_application_assessment(&self.id)
                    .is_err()
            );
            assert!(!layout.cancellation_path().exists());
            let challenge = self.controller.snapshot().start_challenge_id.unwrap();
            self.controller
                .start(&self.id, &challenge)
                .map_err(anyhow::Error::msg)?;
            Ok(response.recv_timeout(Duration::from_secs(1))?)
        }
    }

    #[test]
    #[ignore = "starts the enrolled delayed first-party control in a disposable Windows VM"]
    fn cancels_running_assessment_in_sandbox_owner_context() {
        let fixture = load_native_fixture();
        let prepared = prepare_native_fixture(&fixture);
        let run = prepared.run.clone();
        let layout = run.validate().unwrap();
        let acknowledgement = run
            .workspace
            .join("output")
            .join("assessment-channel-ack.json");
        let controller = Controller::new("test".into());
        let id = controller.begin().unwrap();
        println!("{}", json!({"run": run, "status": "pendingApproval"}));
        let gate = OwnedTestGate {
            controller: controller.clone(),
            id: id.clone(),
        };
        let worker = std::thread::spawn(move || {
            run_with_gate(prepared, &gate, |run, waiting| {
                gate.controller
                    .observe_assessment_wait(&gate.id, run, waiting);
            })
        });

        let deadline = Instant::now() + Duration::from_secs(180);
        let acknowledgement_published = loop {
            let available = controller.snapshot().assessment_cancel_available;
            if available && fs::metadata(&acknowledgement).is_ok_and(|file| file.len() > 0) {
                break true;
            }
            if worker.is_finished() || Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        // Even if acknowledgement did not arrive, the request can safely settle
        // the owned worker so the retained evidence can be inspected.
        let active_session = aiw_runner::observe_wsb_session_status(&layout);
        let authenticated_acknowledgement = acknowledgement_published
            && active_session
                .as_ref()
                .is_ok_and(|status| status.reason_code.as_deref() == Some("channel-ack-latched"));
        let close_refused = !controller.request_close();
        let stale_rejected = controller
            .cancel_application_assessment("another-workflow")
            .is_err();
        let request = controller.cancel_application_assessment(&id);
        let requested = controller.snapshot().assessment_cancel_requested;
        let duplicate_rejected = controller.cancel_application_assessment(&id).is_err();
        println!(
            "{}",
            json!({
                "authenticatedAcknowledgement": authenticated_acknowledgement,
                "activeSession": active_session.as_ref().ok(),
                "closeRefused": close_refused,
                "request": request,
                "requested": requested,
                "staleRejected": stale_rejected,
                "duplicateRejected": duplicate_rejected,
            })
        );

        let (phase, result) = worker.join().unwrap().unwrap();
        controller.finish(&id, phase, Some(result.clone()), None);
        let report = application_assessment::report(&run).unwrap();
        println!(
            "{}",
            json!({"phase": phase, "result": result, "report": report})
        );
        assert!(authenticated_acknowledgement);
        assert_eq!(
            active_session.unwrap().current_state,
            Some(aiw_runner::SessionTransactionState::Active)
        );
        assert!(close_refused && stale_rejected && requested && duplicate_rejected);
        request.unwrap();
        assert_eq!(phase, Phase::Cancelled);
        assert_eq!(result.outcome, ResultOutcome::Incomplete);
        assert_eq!(result.run_id, run.run_id);
        assert_eq!(report.recorded_outcome, Some(RunOutcome::Cancelled));
        assert_eq!(report.recorded_cleanup_verified, Some(true));
        assert_eq!(
            serde_json::from_str::<Value>(&result.report_markdown).unwrap(),
            serde_json::to_value(report).unwrap()
        );
        assert!(layout.cancellation_path().is_file());
        assert!(!controller.snapshot().assessment_cancel_available);
        assert!(!controller.snapshot().assessment_cancel_requested);
        assert!(controller.request_close());
    }

    #[test]
    #[ignore = "starts Windows Sandbox for the enrolled round-trip control in a disposable Windows VM"]
    fn starts_reviewed_assessment_in_sandbox_owner_context() {
        let expected_output_sha256 = std::env::var("AIW_DESKTOP_ASSESSMENT_TEST_OUTPUT_SHA256")
            .expect("set the independently verified round-trip output SHA-256");
        assert!(
            expected_output_sha256.len() == 64
                && expected_output_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        let fixture = load_native_fixture();
        let prepared = prepare_native_fixture(&fixture);
        let run = prepared.run.clone();
        println!("{}", json!({"run": run, "status": "pendingApproval"}));
        let gate = TestGate {
            approve: true,
            start: true,
            offered_start: Cell::new(false),
        };
        let (phase, result) = run_with_gate(prepared, &gate, |_, _| {}).unwrap();
        println!("{}", json!({"phase": phase, "result": result}));
        assert!(gate.offered_start.get());
        assert_eq!(phase, Phase::Completed);
        assert_eq!(result.outcome, ResultOutcome::Verified);
        assert_eq!(
            serde_json::to_value(&result).unwrap()["liveGenericAssessment"],
            true
        );
        assert_eq!(result.run_id, run.run_id);
        assert_eq!(Path::new(&result.workspace), run.workspace.as_path());
        assert_eq!(
            Path::new(&result.evidence_root),
            run.evidence_root.as_path()
        );
        let report = application_assessment::report(&run).unwrap();
        assert!(report.has_verified_workflow());
        let evidence = report.evidence.as_ref().unwrap();
        assert!(evidence.assertions.iter().any(|assertion| {
            assertion.actual_sha256.as_deref() == Some(expected_output_sha256.as_str())
        }));
        assert_eq!(
            serde_json::from_str::<Value>(&result.report_markdown).unwrap(),
            serde_json::to_value(report).unwrap()
        );
    }
}
