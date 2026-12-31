//! Desktop boundary for reading, exporting and comparing retained assessments.
use crate::results::{LocalChain, LocalLocationKind, hold_existing_location, write_new};
use aiw_admin_workflow::application_assessment::{self, ApplicationAssessmentRun};
use aiw_runner::{
    FailureProgressEvidence, GenericApplicationRunReport, UnverifiedGuestDiagnostic,
    WsbMsiRunReport,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::Path;

pub fn load_report(
    workspace: &Path,
    run_id: &str,
) -> Result<(ApplicationAssessmentRun, GenericApplicationRunReport), String> {
    let (run, _held) = open_run("Assessment", workspace, run_id)?;
    let report = application_assessment::report(&run).map_err(|error| format!("{error:#}"))?;
    Ok((run, report))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum InstallerReportKind {
    InstallDiscovery,
    ReviewedMsiSession,
    MsiCapture,
    CurrentUserMsiInstalledOperator,
    ExeInstaller,
}

/// A desktop UI projection of an existing independently verified report.
/// This locator is not a new receipt or an execution authority.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GenericInstallerReport {
    kind: InstallerReportKind,
    workspace: std::path::PathBuf,
    run_id: String,
    project: std::path::PathBuf,
    guest_agent_sha256: String,
    report: Value,
}

fn msi_report_kind(
    receipt: &aiw_runner::WsbPreparationReceipt,
) -> anyhow::Result<InstallerReportKind> {
    let scenario = &receipt
        .msi
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Missing MSI preparation profile."))?
        .scenario;
    if scenario.is_generic_install_only() {
        Ok(InstallerReportKind::InstallDiscovery)
    } else if scenario.is_reviewed_launch() {
        Ok(InstallerReportKind::ReviewedMsiSession)
    } else if scenario.is_capture() {
        Ok(InstallerReportKind::MsiCapture)
    } else if scenario.is_current_user_installed_operator() {
        Ok(InstallerReportKind::CurrentUserMsiInstalledOperator)
    } else {
        anyhow::bail!(
            "This retained MSI uses a historical profile. Use its historical reader or advanced installer report inputs."
        )
    }
}

/// Resolve the exact recorded installer action and its typed preparation
/// profile, then invoke only its existing independent report verifier.
/// None is reserved for a verified plan that contains no installer action.
pub fn load_generic_installer_report(
    workspace: &Path,
    run_id: &str,
) -> anyhow::Result<Option<GenericInstallerReport>> {
    use aiw_orchestrator::{PlannedAction, RunLayout};
    let root = hold_location(
        "retained workspace",
        workspace,
        LocalLocationKind::Directory,
    )?;
    let layout = RunLayout::new(root.resolved_path(), run_id)?;
    let _plan = hold_location(
        "retained plan",
        &layout.plan_path(),
        LocalLocationKind::File,
    )?;
    let plan = layout.read_plan()?;
    let mut installer_actions = plan.actions.iter().filter_map(|action| match action {
        PlannedAction::ExecuteWindowsSandboxImportedMsiScenario {
            guest_agent_sha256, ..
        } => Some((false, guest_agent_sha256)),
        PlannedAction::ExecuteWindowsSandboxExeInstallCapture {
            guest_agent_sha256, ..
        } => Some((true, guest_agent_sha256)),
        _ => None,
    });
    let Some((exe, agent)) = installer_actions.next() else {
        return Ok(None);
    };
    anyhow::ensure!(
        installer_actions.next().is_none(),
        "Retained plan has multiple installer actions."
    );
    let _receipt_location = hold_location(
        "retained preparation receipt",
        &root.resolved_path().join("preparation.json"),
        LocalLocationKind::File,
    )?;
    let (_receipt_file, receipt) = aiw_runner::open_preparation_receipt(root.resolved_path())?;
    anyhow::ensure!(
        receipt.run_id == run_id && receipt.guest_agent.sha256 == *agent,
        "Retained preparation does not match the recorded run and guest-agent pin."
    );
    anyhow::ensure!(
        receipt.msi.is_some() != exe && receipt.exe_install_capture.is_some() == exe,
        "Retained preparation profile does not match the recorded installer action."
    );
    let kind = if exe {
        InstallerReportKind::ExeInstaller
    } else {
        msi_report_kind(&receipt)?
    };
    let parent = root
        .resolved_path()
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Retained workspace parent missing."))?;
    let project_path = match receipt.msi.as_ref() {
        Some(msi) => aiw_admin_workflow::msi_replay_package::retained_desktop_msi_project_path(
            root.resolved_path(),
            run_id,
            &msi.scenario,
        )?,
        None => parent.join("project.json"),
    };
    let project = hold_location(
        "generated installer project (advanced installer inputs are available for externally authored workspaces)",
        &project_path,
        LocalLocationKind::File,
    )?;
    let root_path = root.resolved_path();
    let project_path = project.resolved_path();
    let report = match kind {
        InstallerReportKind::InstallDiscovery => serde_json::to_value(
            load_msi_install_discovery(root_path, run_id, project_path, agent)
                .map_err(anyhow::Error::msg)?,
        )?,
        InstallerReportKind::ReviewedMsiSession => serde_json::to_value(
            load_reviewed_msi_session(root_path, run_id, project_path, agent)
                .map_err(anyhow::Error::msg)?,
        )?,
        InstallerReportKind::MsiCapture => {
            crate::msi_capture::load(root_path, run_id, project_path, agent)?
        }
        InstallerReportKind::CurrentUserMsiInstalledOperator => {
            crate::msi_capture::load_installed_operator(root_path, run_id, project_path, agent)?
        }
        InstallerReportKind::ExeInstaller => {
            crate::exe_install_capture::load(root_path, run_id, project_path, agent)?
        }
    };
    anyhow::ensure!(report["runId"] == run_id, "Retained report run ID differs.");
    Ok(Some(GenericInstallerReport {
        kind,
        workspace: root_path.to_owned(),
        run_id: run_id.to_owned(),
        project: project_path.to_owned(),
        guest_agent_sha256: agent.clone(),
        report,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewedMsiSession {
    run_id: String,
    cleanup_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_task: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_limit_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_artifact: Option<aiw_admin_workflow::msi_replay_package::OperatorArtifactContract>,
    #[serde(flatten)]
    observation: ReviewedMsiObservation,
}

#[derive(Serialize)]
#[serde(
    tag = "outcome",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum ReviewedMsiObservation {
    BasicClose {
        launch_exit_code: i32,
    },
    InteractiveSession {
        launch_exit_code: i32,
        document_edit: Option<ObservedDocumentEdit>,
    },
    UnsuccessfulAttempt {
        outcome_recorded: aiw_orchestrator::RunOutcome,
        diagnostic: Option<ReviewedMsiDiagnostic>,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ObservedDocumentEdit {
    initial_sha256: String,
    saved_sha256: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReviewedMsiDiagnostic {
    pub(crate) receipt_bound: bool,
    pub(crate) summary: String,
}

pub(crate) fn reviewed_msi_diagnostic(
    report: &aiw_runner::WsbMsiUnsuccessfulReport,
) -> Option<ReviewedMsiDiagnostic> {
    match (&report.failure_progress, &report.guest_diagnostic) {
        (FailureProgressEvidence::Verified(verified), _) => Some(ReviewedMsiDiagnostic {
            receipt_bound: true,
            summary: verified.attempt.diagnostic.clone(),
        }),
        (_, UnverifiedGuestDiagnostic::Available { summary }) => Some(ReviewedMsiDiagnostic {
            receipt_bound: false,
            summary: summary.clone(),
        }),
        _ => None,
    }
}
fn hold_msi_inputs(
    workspace: &Path,
    run_id: &str,
    project: &Path,
    guest_agent_sha256: &str,
) -> Result<(LocalChain, LocalChain), String> {
    if run_id.trim().is_empty() {
        return Err("Enter the retained run ID.".into());
    }
    if guest_agent_sha256.len() != 64
        || !guest_agent_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("Enter the independently supplied guest-agent SHA-256.".into());
    }
    let workspace = hold_location("workspace folder", workspace, LocalLocationKind::Directory)
        .map_err(|error| format!("{error:#}"))?;
    let project = hold_location("original project file", project, LocalLocationKind::File)
        .map_err(|error| format!("{error:#}"))?;
    Ok((workspace, project))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopInstallDiscovery {
    #[serde(flatten)]
    pub report: aiw_runner::WsbMsiInstallDiscoveryReport,
    pub(crate) receipt_sha256: String,
    pub(crate) evidence_root_hash: String,
}

pub fn load_msi_install_discovery(
    workspace: &Path,
    run_id: &str,
    project: &Path,
    guest_agent_sha256: &str,
) -> Result<DesktopInstallDiscovery, String> {
    let (workspace, project) = hold_msi_inputs(workspace, run_id, project, guest_agent_sha256)?;
    let project_document = application_assessment::read_assessment_project(project.resolved_path())
        .map_err(|error| format!("{error:#}"))?;
    aiw_runner::report_windows_sandbox_msi(
        workspace.resolved_path(),
        run_id,
        &project_document,
        &guest_agent_sha256.to_ascii_lowercase(),
    )
    .and_then(|source| {
        Ok(DesktopInstallDiscovery {
            report: source.install_discovery_report()?,
            receipt_sha256: source.receipt_sha256,
            evidence_root_hash: source.evidence_root_hash,
        })
    })
    .map_err(|error| format!("{error:#}"))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MsiExportInputs {
    workspace: std::path::PathBuf,
    run_id: String,
    project: std::path::PathBuf,
    guest_agent_sha256: String,
    receipt_sha256: String,
    evidence_root_hash: String,
    entry_point: String,
    installer: std::path::PathBuf,
    launch: MsiExportLaunch,
    output_parent: std::path::PathBuf,
    package_id: String,
}

#[derive(serde::Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
enum MsiExportLaunch {
    OpenAndClose {},
    Custom {
        project: std::path::PathBuf,
        scenario: String,
    },
}

pub fn export_reviewed_msi_package(
    inputs: MsiExportInputs,
) -> anyhow::Result<aiw_admin_workflow::msi_replay_package::MsiReplayReview> {
    use aiw_admin_workflow::msi_replay_package::{
        BASIC_MSI_LAUNCH_SCENARIO, MsiReplayExport, basic_launch_project, export_package,
    };

    let (workspace, project) = hold_msi_inputs(
        &inputs.workspace,
        &inputs.run_id,
        &inputs.project,
        &inputs.guest_agent_sha256,
    )
    .map_err(anyhow::Error::msg)?;
    let install = application_assessment::read_assessment_project(project.resolved_path())?;
    let verified = aiw_runner::verify_windows_sandbox_msi_entry_point(
        workspace.resolved_path(),
        &inputs.run_id,
        &install,
        &inputs.guest_agent_sha256.to_ascii_lowercase(),
        &inputs.entry_point,
    )?;
    let selection = verified.selection();
    anyhow::ensure!(
        selection.source_receipt_sha256 == inputs.receipt_sha256
            && selection.source_evidence_root_hash == inputs.evidence_root_hash,
        "The retained result changed. Reopen install discovery and select the entry point again."
    );
    let (launch, launch_scenario) = match &inputs.launch {
        MsiExportLaunch::OpenAndClose {} => (
            basic_launch_project(&install, &verified)?,
            BASIC_MSI_LAUNCH_SCENARIO,
        ),
        MsiExportLaunch::Custom { project, scenario } => {
            let held = hold_location("launch project", project, LocalLocationKind::File)?;
            (
                application_assessment::read_assessment_project(held.resolved_path())?,
                scenario.as_str(),
            )
        }
    };
    export_package(MsiReplayExport {
        installer: &inputs.installer,
        install_project: &install,
        install_scenario: verified.install_scenario(),
        launch_project: &launch,
        launch_scenario,
        verified_selection: &verified,
        output_parent: &inputs.output_parent,
        package_id: &inputs.package_id,
    })
}

pub fn load_reviewed_msi_session(
    workspace: &Path,
    run_id: &str,
    project: &Path,
    guest_agent_sha256: &str,
) -> Result<ReviewedMsiSession, String> {
    let (workspace, project) = hold_msi_inputs(workspace, run_id, project, guest_agent_sha256)?;
    let project_document = application_assessment::read_assessment_project(project.resolved_path())
        .map_err(|error| format!("{error:#}"))?;
    let requested_task =
        aiw_admin_workflow::msi_replay_package::requested_operator_task(&project_document)
            .map(str::to_owned);
    let report = aiw_runner::report_windows_sandbox_reviewed_msi_launch(
        workspace.resolved_path(),
        run_id,
        &project_document,
        &guest_agent_sha256.to_ascii_lowercase(),
    )
    .map_err(|error| format!("{error:#}"))?;
    match report {
        WsbMsiRunReport::InteractiveSession(report) => Ok(ReviewedMsiSession {
            run_id: report.run_id,
            cleanup_verified: report.recorded_cleanup_verified,
            requested_task: requested_task.filter(|_| {
                report.scenario.scenario_id
                    == aiw_admin_workflow::msi_replay_package::GUIDED_MSI_LAUNCH_SCENARIO
            }),
            session_limit_seconds: Some(report.session_limit_seconds),
            verified_artifact: report.scenario.operator_artifact.clone(),
            observation: ReviewedMsiObservation::InteractiveSession {
                launch_exit_code: report.scenario.launch_exit_code,
                document_edit: report
                    .scenario
                    .document_edit
                    .map(|edit| ObservedDocumentEdit {
                        initial_sha256: edit.initial_sha256,
                        saved_sha256: edit.saved_sha256,
                    }),
            },
        }),
        WsbMsiRunReport::UnsuccessfulAttempt(report) => {
            let diagnostic = reviewed_msi_diagnostic(&report);
            Ok(ReviewedMsiSession {
                run_id: report.run_id,
                cleanup_verified: report.recorded_cleanup_verified,
                requested_task: requested_task
                    .filter(|_| report.interactive_session_seconds.is_some()),
                session_limit_seconds: report.interactive_session_seconds,
                verified_artifact: None,
                observation: ReviewedMsiObservation::UnsuccessfulAttempt {
                    outcome_recorded: report.outcome,
                    diagnostic,
                },
            })
        }
        WsbMsiRunReport::CompletedAssessment(report)
            if report.scenario.process_observed
                && report.scenario.process_closed
                && report.scenario.graceful_close_requested
                && report.scenario.install_exit_code == 0
                && report.scenario.launch_exit_code == 0 =>
        {
            Ok(ReviewedMsiSession {
                run_id: report.run_id,
                cleanup_verified: report.recorded_cleanup_verified,
                requested_task: None,
                session_limit_seconds: None,
                verified_artifact: None,
                observation: ReviewedMsiObservation::BasicClose {
                    launch_exit_code: report.scenario.launch_exit_code,
                },
            })
        }
        WsbMsiRunReport::CompletedAssessment(_) => {
            Err("The retained run has no completed reviewed MSI open-and-close evidence.".into())
        }
    }
}

pub fn export_report(
    expected: &ApplicationAssessmentRun,
    displayed: &str,
    destination: &Path,
) -> Result<(), String> {
    if destination
        .extension()
        .and_then(|extension| extension.to_str())
        .is_none_or(|extension| !extension.eq_ignore_ascii_case("json"))
    {
        return Err("Choose a new destination with a .json extension.".into());
    }
    let (run, _held) = open_run("Assessment", &expected.workspace, &expected.run_id)?;
    if &run != expected {
        return Err("The retained assessment changed. Reopen the report before exporting.".into());
    }
    let evidence_root = hold_existing_location(&run.evidence_root, LocalLocationKind::Directory)?;
    let report = application_assessment::report(&run).map_err(|error| format!("{error:#}"))?;
    let json = serde_json::to_string_pretty(&report).map_err(|_| "Report encoding failed.")?;
    if json != displayed {
        return Err("The retained report changed. Reopen the report before exporting.".into());
    }
    write_new(
        destination,
        &[evidence_root.resolved_path().to_path_buf()],
        json.as_bytes(),
    )
}

pub fn compare(
    baseline_workspace: &Path,
    baseline_run_id: &str,
    candidate_workspace: &Path,
    candidate_run_id: &str,
) -> Result<Value, String> {
    use crate::application_assessment::open_operator_run;
    let baseline_operator = open_operator_run(baseline_workspace, baseline_run_id)
        .map_err(|e| format!("Baseline: {e:#}"))?;
    let candidate_operator = open_operator_run(candidate_workspace, candidate_run_id)
        .map_err(|e| format!("Candidate: {e:#}"))?;
    match (baseline_operator, candidate_operator) {
        (Some(b), Some(c)) => {
            let comparison = aiw_runner::compare_windows_sandbox_portable_operator_sessions(
                aiw_runner::WsbPortableOperatorReportInput { root: b.root.resolved_path(), run_id: baseline_run_id, project: &b.project, expected_agent: &b.agent },
                aiw_runner::WsbPortableOperatorReportInput { root: c.root.resolved_path(), run_id: candidate_run_id, project: &c.project, expected_agent: &c.agent },
            ).map_err(|e| format!("{e:#}"))?;
            let mut gaps = vec![comparison.interpretation, comparison.limitation];
            gaps.extend(comparison.context_gaps);
            gaps.extend(comparison.ordinary.gaps.iter().map(|gap| format!("Ordinary: {gap}")));
            gaps.extend(comparison.restricted.gaps.iter().map(|gap| format!("AppContainer: {gap}")));
            return Ok(json!({"comparable":comparison.comparable,"comparisonKind":"portableOperator",
                "gaps":gaps,"measuredFileCheck":comparison.ordinary.requested_artifact.is_some(),"baseline":operator_row(&comparison.ordinary),"candidate":operator_row(&comparison.restricted)}));
        }
        (None,None) => {}
        _ => return Err("Compare two portable operator sessions or two noninteractive assessments, not a mixture.".into()),
    }
    let (baseline, _baseline_locations) =
        open_run("Baseline", baseline_workspace, baseline_run_id)?;
    let (candidate, _candidate_locations) =
        open_run("Candidate", candidate_workspace, candidate_run_id)?;
    let comparison = application_assessment::compare_retained(&baseline, &candidate)
        .map_err(|error| format!("{error:#}"))?;
    Ok(json!({
        "comparable": comparison.comparable,
        "gaps": comparison.gaps,
        "baseline": assessment_row(&comparison.baseline),
        "candidate": assessment_row(&comparison.candidate),
    }))
}

fn open_run(
    side: &str,
    workspace: &Path,
    run_id: &str,
) -> Result<(ApplicationAssessmentRun, [LocalChain; 4]), String> {
    if run_id.trim().is_empty() {
        return Err(format!("{side}: Enter the retained assessment run ID."));
    }
    let parent = workspace
        .parent()
        .ok_or_else(|| format!("{side}: Choose a workspace folder below the drive root."))?;
    let side_error = |error: anyhow::Error| format!("{side}: {error:#}");
    let selected = hold_location("workspace folder", workspace, LocalLocationKind::Directory)
        .map_err(side_error)?;
    let locator = hold_location(
        "assessment locator",
        &parent.join("application-assessment.json"),
        LocalLocationKind::File,
    )
    .map_err(side_error)?;
    let (run, (retained_workspace, project)) =
        application_assessment::open_retained_with_guard(workspace, run_id, |run| {
            // A case-folded locator match cannot distinguish physical folders in a
            // case-sensitive parent. Resolve and compare before opening the plan.
            let retained_workspace = hold_location(
                "retained workspace folder",
                &run.workspace,
                LocalLocationKind::Directory,
            )?;
            if retained_workspace.resolved_path() != selected.resolved_path() {
                anyhow::bail!("The retained workspace differs from the selected folder.");
            }
            let project = hold_location(
                "retained project file",
                &run.project_path,
                LocalLocationKind::File,
            )?;
            Ok((retained_workspace, project))
        })
        .map_err(|error| format!("{side}: Could not open the retained assessment. {error:#}"))?;
    Ok((run, [selected, locator, retained_workspace, project]))
}

fn hold_location(label: &str, path: &Path, kind: LocalLocationKind) -> anyhow::Result<LocalChain> {
    hold_existing_location(path, kind)
        .map_err(|error| anyhow::anyhow!("Could not hold the {label}. {error}"))
}

fn operator_row(report: &aiw_runner::WsbPortableOperatorSessionReport) -> Value {
    let observation = report.observation.as_ref();
    let status = observation.map(|o| {
        if o.passed() && report.recorded_cleanup_verified == Some(true) {
            "passed"
        } else {
            "failed"
        }
    });
    let detail = observation.map(|o| {
        let token = o.process.as_ref().map(|p| {
            let kind = if p.token.is_app_container {"AppContainer"} else {"Ordinary"};
            format!("{kind} root token observed ({:?} integrity, {} capabilities)", p.token.integrity.level, p.token.capabilities.len())
        }).unwrap_or_else(|| "Root token unobserved".into());
        let account = o.account_cleanup.environment_destroyed == Some(true)
            && o.account_cleanup.profile_unloaded == Some(true)
            && o.account_cleanup.account_deleted == Some(true)
            && o.account_cleanup.errors.is_empty();
        let fact = |value: Option<bool>| match value {Some(true) => "verified", Some(false) => "not verified", None => "unobserved"};
        let mut detail = format!("{token}; visible window: {}; natural exit: {}; guest job: {}; account cleanup: {}; AppContainer profile cleanup: {}.",
            if o.window_observed {"observed"} else {"not observed"},
            o.exit_code.map(|v| v.to_string()).unwrap_or_else(|| "unobserved".into()),
            fact(o.job_empty),
            if account {"verified"} else {"not fully verified"},
            if report.requested_mode == aiw_admin_workflow::guided_assessment::AssessmentMode::Ordinary {"not applicable"} else {fact(o.profile_cleanup)});
        if report.requested_architecture==aiw_admin_workflow::guided_assessment::ApplicationArchitecture::X86 {
            let measured=o.process.as_ref().and_then(|process|process.wow64_architecture.as_ref())
                .is_some_and(|wow64|wow64.process_machine==0x014c && wow64.native_machine==0x8664);
            detail.push_str(if measured {" Reviewed x86; actual x86 root on x64 guest (WOW64) verified."} else {" Reviewed x86; actual WOW64 root evidence unverified."});
        }        match &report.requested_artifact {
            Some(requested) if o.operator_artifact.as_ref() == Some(requested) => detail.push_str(&format!(" Saved file {} matched the reviewed size and SHA-256.", requested.output.leaf)),
            Some(requested) => detail.push_str(&format!(" Saved file {} was not verified.", requested.output.leaf)),
            None => detail.push_str(" Operator task not independently measured."),
        }
        if let Some(error) = &o.error { detail.push_str(&format!(" Recorded diagnostic: {error}")); }
        detail
    });
    let sampled_job_root_context = observation.and_then(|o| {
        o.process.as_ref().map(|p| {
            json!({"userSid":p.token.user_sid, "isAppContainer":p.token.is_app_container,
            "appContainerSid":p.token.app_container_sid, "profileSid":o.profile_sid})
        })
    });
    json!({"runId":report.run_id,"mode":report.requested_mode,"workflowStatus":status,"cleanupVerified":report.recorded_cleanup_verified,"observedDetail":detail,
        "sampledJobMembers":observation.and_then(|o|o.sampled_job_members.as_ref()),
        "sampledJobRootContext":sampled_job_root_context,
        "requestedStateScope":report.requested_state_scope,"stateObservation":observation.and_then(|o|o.state.as_ref()),"stateChanges":report.state_changes})
}

fn assessment_row(report: &GenericApplicationRunReport) -> Value {
    let evidence = report
        .evidence
        .as_ref()
        .filter(|_| report.has_authenticated_start_evidence());
    let workflow_status = evidence
        .map(|evidence| json!(evidence.workflow_status))
        .filter(|status| matches!(status.as_str(), Some("passed" | "failed" | "notRun")));
    // Project only typed facts from the same authenticated report as the verdict.
    let failure = evidence
        .filter(|_| workflow_status.as_ref().and_then(Value::as_str) == Some("failed"))
        .map(|evidence| {
            let step = evidence
                .steps
                .iter()
                .filter(|step| json!(step.status) == "failed")
                .min_by_key(|step| step.index);
            let assertion = evidence
                .assertions
                .iter()
                .filter(|assertion| json!(assertion.status) == "failed")
                .map(|assertion| assertion.index)
                .min();
            let mut launches = evidence
                .steps
                .iter()
                .filter(|step| json!(step.kind) == "launch");
            let launch = launches.next().filter(|_| launches.next().is_none());
            json!({
                "step": step.map(|step| json!({ "index": step.index, "kind": step.kind })),
                "assertionIndex": assertion,
                "exitCode": launch.and_then(|step| step.exit_code),
                "timedOut": launch.and_then(|step| step.timed_out),
            })
        });
    json!({
        "runId": report.run_id,
        "mode": report.mode,
        "workflowStatus": workflow_status,
        "failure": failure,
        "cleanupVerified": report.recorded_cleanup_verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msi_export_modes_have_no_independent_launch_path() {
        assert!(matches!(
            serde_json::from_str::<MsiExportLaunch>(r#"{"type":"openAndClose"}"#).unwrap(),
            MsiExportLaunch::OpenAndClose {}
        ));
        assert!(
            serde_json::from_str::<MsiExportLaunch>(
                r#"{"type":"openAndClose","path":"other.exe","arguments":["other"]}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<MsiExportLaunch>(r#"{"type":"custom","scenario":"edit"}"#)
                .is_err()
        );
    }
    use std::{fs, path::PathBuf};

    struct OwnedFixture(PathBuf);

    impl Drop for OwnedFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reviewed_msi_session_checks_pin_and_local_inputs_before_opening_run() {
        let root = std::env::temp_dir().join(format!("aiw-reviewed-msi-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let fixture = OwnedFixture(root);
        let workspace = fixture.0.join("workspace");
        fs::create_dir(&workspace).unwrap();
        let project = fixture.0.join("project.yaml");
        let pin = "A".repeat(64);
        let refusal = |workspace: &Path, run_id, project: &Path, pin: &str| {
            load_reviewed_msi_session(workspace, run_id, project, pin)
                .err()
                .unwrap()
        };
        assert_eq!(
            refusal(&workspace, "", &project, &pin),
            "Enter the retained run ID."
        );
        assert_eq!(
            refusal(&workspace, "retained", &project, "unpinned"),
            "Enter the independently supplied guest-agent SHA-256."
        );
        assert!(
            refusal(
                Path::new(r"\\not-contacted.example\share\workspace"),
                "retained",
                &project,
                &pin,
            )
            .starts_with("Could not hold the workspace folder.")
        );
        assert!(
            refusal(
                &workspace,
                "retained",
                &project.with_file_name("project.yaml:stream"),
                &pin,
            )
            .starts_with("Could not hold the original project file.")
        );
        fs::write(&project, b"not a project").unwrap();
        assert!(
            refusal(&workspace, "retained", &project, &pin)
                .starts_with("Could not read the assessment project")
        );
        assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
        assert_eq!(fs::read(&project).unwrap(), b"not a project");
    }

    /// Reopen existing retained desktop runs only. No provider or execution
    /// is invoked; each fixture is an already settled local workspace.
    #[test]
    #[ignore = "requires retained desktop installer workspaces supplied by AIW_DESKTOP_RETAINED_INSTALLER_FIXTURES"]
    fn generic_installer_router_matches_existing_report_readers() {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Fixture {
            workspace: PathBuf,
            run_id: String,
            project: PathBuf,
            guest_agent_sha256: String,
            kind: String,
        }
        let fixture_path = std::env::var("AIW_DESKTOP_RETAINED_INSTALLER_FIXTURES").unwrap();
        let fixtures: Vec<Fixture> =
            serde_json::from_slice(&fs::read(fixture_path).unwrap()).unwrap();
        assert!(!fixtures.is_empty());
        for fixture in fixtures {
            let selected = load_generic_installer_report(&fixture.workspace, &fixture.run_id)
                .unwrap()
                .unwrap();
            assert_eq!(serde_json::to_value(selected.kind).unwrap(), fixture.kind);
            assert_eq!(selected.guest_agent_sha256, fixture.guest_agent_sha256);
            assert_eq!(
                selected.project,
                hold_location("fixture project", &fixture.project, LocalLocationKind::File)
                    .unwrap()
                    .resolved_path()
            );
            let direct = match selected.kind {
                InstallerReportKind::InstallDiscovery => serde_json::to_value(
                    load_msi_install_discovery(
                        &fixture.workspace,
                        &fixture.run_id,
                        &fixture.project,
                        &fixture.guest_agent_sha256,
                    )
                    .unwrap(),
                )
                .unwrap(),
                InstallerReportKind::ReviewedMsiSession => serde_json::to_value(
                    load_reviewed_msi_session(
                        &fixture.workspace,
                        &fixture.run_id,
                        &fixture.project,
                        &fixture.guest_agent_sha256,
                    )
                    .unwrap(),
                )
                .unwrap(),
                InstallerReportKind::MsiCapture => crate::msi_capture::load(
                    &fixture.workspace,
                    &fixture.run_id,
                    &fixture.project,
                    &fixture.guest_agent_sha256,
                )
                .unwrap(),
                InstallerReportKind::CurrentUserMsiInstalledOperator => {
                    crate::msi_capture::load_installed_operator(
                        &fixture.workspace,
                        &fixture.run_id,
                        &fixture.project,
                        &fixture.guest_agent_sha256,
                    )
                    .unwrap()
                }
                InstallerReportKind::ExeInstaller => crate::exe_install_capture::load(
                    &fixture.workspace,
                    &fixture.run_id,
                    &fixture.project,
                    &fixture.guest_agent_sha256,
                )
                .unwrap(),
            };
            assert_eq!(selected.report, direct);
        }
    }

    #[test]
    fn generic_installer_router_only_falls_back_for_a_retained_noninstaller_plan() {
        use aiw_orchestrator::{PlannedAction, RunLayout, RunLifecycleKind, RunPlan};
        let root =
            std::env::temp_dir().join(format!("aiw-installer-router-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let fixture = OwnedFixture(root);
        let workspace = fixture.0.join("workspace");
        fs::create_dir(&workspace).unwrap();
        assert!(load_generic_installer_report(&workspace, "absent").is_err());
        assert!(load_generic_installer_report(&workspace, "../wrong").is_err());
        let plan = RunPlan::new(
            "retained",
            "project",
            "a".repeat(64),
            RunLifecycleKind::Assessment,
            "now",
            vec![PlannedAction::AssessHost],
            vec![],
        )
        .unwrap();
        let layout = RunLayout::new(&workspace, "retained").unwrap();
        layout.create(&plan).unwrap();
        assert!(
            load_generic_installer_report(&workspace, "retained")
                .unwrap()
                .is_none()
        );
        let before = fs::read(layout.plan_path()).unwrap();
        fs::write(layout.plan_path(), b"{}").unwrap();
        assert!(load_generic_installer_report(&workspace, "retained").is_err());
        fs::write(layout.plan_path(), &before).unwrap();
        assert!(
            load_generic_installer_report(&workspace, "retained")
                .unwrap()
                .is_none()
        );
        assert_eq!(fs::read(layout.plan_path()).unwrap(), before);
    }

    #[test]
    fn comparison_refuses_unsafe_or_unavailable_inputs_at_the_right_stage() {
        let root =
            std::env::temp_dir().join(format!("aiw-retained-comparison-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let fixture = OwnedFixture(root);
        let workspace = fixture.0.join("workspace");
        fs::create_dir(&workspace).unwrap();
        let locator = fixture.0.join("application-assessment.json");

        let refusal = |side, path: &Path| open_run(side, path, "assessment-control").err().unwrap();
        for unsafe_workspace in [
            workspace.join("..\\workspace"),
            fixture.0.join("workspace:stream"),
            fixture.0.join("work\0space"),
            PathBuf::from(r"\\not-contacted.example\share\workspace"),
        ] {
            assert!(
                refusal("Baseline", &unsafe_workspace)
                    .starts_with("Baseline: Could not hold the workspace folder.")
            );
        }
        assert!(
            refusal("Candidate", &workspace)
                .starts_with("Candidate: Could not hold the assessment locator.")
        );
        fs::create_dir(&locator).unwrap();
        assert!(refusal("Candidate", &workspace).ends_with("Expected a regular file"));
        fs::remove_dir(&locator).unwrap();
        fs::write(&locator, b"{}\n").unwrap();

        let held = hold_location("assessment locator", &locator, LocalLocationKind::File).unwrap();
        assert_eq!(fs::read(&locator).unwrap(), b"{}\n");
        assert!(fs::OpenOptions::new().write(true).open(&locator).is_err());
        drop(held);
        assert!(
            refusal("Candidate", &workspace)
                .starts_with("Candidate: Could not open the retained assessment.")
        );

        // The locator passes the shared shape check, but the project must be
        // refused before the shared service tries to open the absent plan.
        let digest = "a".repeat(64);
        let mut retained = json!({
            "schemaVersion": application_assessment::APPLICATION_RUN_SCHEMA,
            "runId": "assessment-control",
            "workspace": workspace,
            "evidenceRoot": fixture.0,
            "projectPath": fixture.0.join("missing.yaml"),
            "projectRevisionSha256": digest,
            "planSha256": digest,
            "assessmentSha256": digest,
            "agentSha256": digest,
        });
        fs::write(&locator, serde_json::to_vec(&retained).unwrap()).unwrap();
        assert_eq!(
            refusal("Candidate", &workspace),
            "Candidate: Could not open the retained assessment. Could not hold the retained project file. Selected local location unavailable"
        );
        retained["projectPath"] = json!(fixture.0.join("project.yaml:stream"));
        fs::write(&locator, serde_json::to_vec(&retained).unwrap()).unwrap();
        assert_eq!(
            refusal("Candidate", &workspace),
            "Candidate: Could not open the retained assessment. Could not hold the retained project file. Invalid local path component"
        );
    }

    #[test]
    #[ignore = "requires an existing verified generic report from a disposable Windows VM or Sandbox"]
    fn exports_exact_retained_assessment_report() {
        let workspace = PathBuf::from(
            std::env::var_os("AIW_DESKTOP_ASSESSMENT_EXPORT_WORKSPACE")
                .expect("set the original retained Windows workspace"),
        );
        let run_id = std::env::var("AIW_DESKTOP_ASSESSMENT_EXPORT_RUN_ID")
            .expect("set the retained assessment run ID");
        let (run, report) = load_report(&workspace, &run_id).unwrap();
        assert!(report.has_verified_workflow());
        let displayed = serde_json::to_string_pretty(&report).unwrap();
        let parent =
            std::env::temp_dir().join(format!("aiw-assessment-export-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&parent).unwrap();
        let fixture = OwnedFixture(parent);
        let destination = fixture.0.join("Assessment résumé 日本語.json");
        let locator = run.evidence_root.join("application-assessment.json");
        let locator_before = fs::read(&locator).unwrap();
        let mut changed_run = run.clone();
        changed_run.plan_sha256 = "0".repeat(64);
        assert!(
            export_report(&changed_run, &displayed, &destination)
                .unwrap_err()
                .contains("retained assessment changed")
        );
        assert!(
            export_report(&run, "{}", &destination)
                .unwrap_err()
                .contains("retained report changed")
        );
        assert!(!destination.exists());

        let leaf = format!("aiw-export-refused-{}.json", uuid::Uuid::new_v4());
        for inside in [run.evidence_root.join(&leaf), run.workspace.join(&leaf)] {
            assert!(
                export_report(&run, &displayed, &inside)
                    .unwrap_err()
                    .contains("outside")
            );
            assert!(!inside.exists());
        }
        let invalid = fixture.0.join("assessment:stream.json");
        assert!(export_report(&run, &displayed, &invalid).is_err());
        assert!(fs::read_dir(&fixture.0).unwrap().next().is_none());

        export_report(&run, &displayed, &destination).unwrap();
        let exported = fs::read(&destination).unwrap();
        assert_eq!(exported, displayed.as_bytes());
        assert!(export_report(&run, &displayed, &destination).is_err());
        assert_eq!(fs::read(&destination).unwrap(), exported);
        assert_eq!(fs::read(locator).unwrap(), locator_before);
        assert_eq!(
            serde_json::to_vec_pretty(&load_report(&workspace, &run_id).unwrap().1).unwrap(),
            exported
        );
        println!(
            "{}",
            json!({
                "runId": run_id,
                "schemaVersion": report.schema_version,
                "evidenceStatus": report.evidence_status,
                "cleanupVerified": report.recorded_cleanup_verified,
                "fileBytes": exported.len(),
                "checks": ["changedLocator", "changedReport", "insideEvidence", "insideWorkspace", "alternateStream", "exactJson", "existingFile", "sourceUnchanged"]
            })
        );
    }
}
