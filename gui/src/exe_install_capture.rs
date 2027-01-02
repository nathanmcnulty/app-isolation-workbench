//! Desktop EXE installer capture: one normal prepared Review and Start.
use crate::{
    Phase, ResultOutcome, ResultView, RetainedInstallerLocator,
    application_assessment::{AssessmentDispatch, dispatch_with_gate},
    msi_launch::hold,
    results::LocalLocationKind,
};
use aiw_admin_workflow::{
    ApprovalGate, application_assessment,
    exe_install_capture::{
        ExeInstallCaptureScope, InstalledExeOperatorPrepareInput, PreparedExeInstallCapture,
        prepare_installed_exe_operator, prepare_new_exe_install_capture,
    },
};
use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExeInstallCaptureInputs {
    source: PathBuf,
    arguments: Vec<String>,
    root_relative_path: String,
    timeout_seconds: u32,
    #[serde(default)]
    scope: ExeInstallCaptureScope,
    #[serde(default)]
    installation_state_scope: Option<aiw_admin_workflow::guided_assessment::OperatorStateScope>,
    guest_agent: PathBuf,
    guest_agent_sha256: String,
    evidence_parent: PathBuf,
    operator: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExeInstallCaptureExportInputs {
    workspace: PathBuf,
    run_id: String,
    project: PathBuf,
    guest_agent_sha256: String,
    receipt_sha256: String,
    evidence_root_hash: String,
    entry_point: String,
    destination_parent: PathBuf,
    destination_leaf: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstalledExeOperatorInputs {
    pub(crate) workspace: PathBuf,
    pub(crate) run_id: String,
    pub(crate) project: PathBuf,
    pub(crate) guest_agent_sha256: String,
    #[serde(default)]
    pub(crate) current_guest_agent: Option<PathBuf>,
    #[serde(default)]
    pub(crate) current_guest_agent_sha256: Option<String>,
    pub(crate) receipt_sha256: String,
    pub(crate) evidence_root_hash: String,
    pub(crate) entry_point: String,
    pub(crate) task: String,
    pub(crate) arguments: Vec<String>,
    pub(crate) window_wait_seconds: u32,
    pub(crate) operator_session_seconds: u32,
    pub(crate) operator: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiscoveredExeCaptureInputs {
    workspace: PathBuf,
    run_id: String,
    project: PathBuf,
    guest_agent_sha256: String,
    receipt_sha256: String,
    evidence_root_hash: String,
    anchor: aiw_admin_workflow::exe_install_capture::InstalledLocationAnchor,
    root_relative_path: String,
    operator: String,
}

pub fn run_discovered_capture(
    inputs: DiscoveredExeCaptureInputs,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::{Directory, File};
    use aiw_admin_workflow::exe_install_capture::{
        DiscoveredExeCapturePrepareInput, prepare_discovered_exe_capture,
    };
    let pin = inputs.guest_agent_sha256.to_ascii_lowercase();
    gate.progress("Rechecking the retained installer location and preparing a fresh capture for review. Nothing has started.");
    let prepared = {
        let workspace = hold("retained discovery workspace", &inputs.workspace, Directory)?;
        let project = hold("retained discovery project", &inputs.project, File)?;
        let project = application_assessment::read_assessment_project(project.resolved_path())?;
        let parent = workspace
            .resolved_path()
            .parent()
            .ok_or_else(|| anyhow::anyhow!("The retained workspace has no evidence parent."))?;
        let parent = hold("evidence parent for fresh capture", parent, Directory)?;
        prepare_discovered_exe_capture(DiscoveredExeCapturePrepareInput {
            workspace: workspace.resolved_path(),
            run_id: &inputs.run_id,
            project: &project,
            guest_agent_sha256: &pin,
            receipt_sha256: &inputs.receipt_sha256,
            evidence_root_hash: &inputs.evidence_root_hash,
            anchor: inputs.anchor,
            root_relative_path: &inputs.root_relative_path,
            evidence_parent: parent.resolved_path(),
            operator: &inputs.operator,
        })?
    };
    let scope = prepared.scope;
    run_prepared(prepared, &pin, scope, false, gate)
}

pub fn run_installed_operator(
    inputs: InstalledExeOperatorInputs,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::{Directory, File};
    let pin = inputs.guest_agent_sha256.to_ascii_lowercase();
    let new_pin = inputs
        .current_guest_agent_sha256
        .as_ref()
        .map(|value| value.to_ascii_lowercase());
    let current_agent = match (&inputs.current_guest_agent, &new_pin) {
        (Some(path), Some(_)) => Some(hold("replacement enrolled guest-agent file", path, File)?),
        (None, None) => None,
        _ => bail!(
            "Choose both a replacement enrolled guest agent and its independently recorded SHA-256, or keep the prior agent."
        ),
    };
    gate.progress("Rechecking the retained installer, measured executable and exact capture receipts. Nothing has started.");
    let prepared = {
        let workspace = hold(
            "retained EXE capture workspace",
            &inputs.workspace,
            Directory,
        )?;
        let project = hold("retained EXE capture project", &inputs.project, File)?;
        let project = application_assessment::read_assessment_project(project.resolved_path())?;
        let parent = workspace
            .resolved_path()
            .parent()
            .ok_or_else(|| anyhow::anyhow!("The retained workspace has no evidence parent."))?;
        let parent = hold(
            "evidence parent for the fresh installed-app test",
            parent,
            Directory,
        )?;
        prepare_installed_exe_operator(InstalledExeOperatorPrepareInput {
            workspace: workspace.resolved_path(),
            run_id: &inputs.run_id,
            project: &project,
            guest_agent_sha256: &pin,
            current_guest_agent: current_agent.as_ref().map(|held| held.resolved_path()),
            current_guest_agent_sha256: new_pin.as_deref(),
            receipt_sha256: &inputs.receipt_sha256,
            evidence_root_hash: &inputs.evidence_root_hash,
            selected_entrypoint: &inputs.entry_point,
            task: &inputs.task,
            arguments: &inputs.arguments,
            window_wait_seconds: inputs.window_wait_seconds,
            operator_session_seconds: inputs.operator_session_seconds,
            evidence_parent: parent.resolved_path(),
            operator: &inputs.operator,
        })?
    };
    let scope = prepared.scope;
    run_prepared(
        prepared,
        new_pin.as_deref().unwrap_or(&pin),
        scope,
        true,
        gate,
    )
}
pub fn run(
    inputs: ExeInstallCaptureInputs,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    use LocalLocationKind::{Directory, File};
    let pin = inputs.guest_agent_sha256.to_ascii_lowercase();
    gate.progress(if inputs.scope==ExeInstallCaptureScope::MachineProgramFilesDiscovery {
        "Measuring the installer and preparing bounded offline location discovery. Nothing has started."
    } else {
        "Measuring EXE installer and preparing the offline capture plan. Nothing has started."
    });
    let prepared = {
        let source = hold("EXE installer", &inputs.source, File)?;
        let agent = hold("enrolled guest agent", &inputs.guest_agent, File)?;
        let evidence = hold("evidence parent", &inputs.evidence_parent, Directory)?;
        prepare_new_exe_install_capture(
            source.resolved_path(),
            &inputs.arguments,
            &inputs.root_relative_path,
            inputs.timeout_seconds,
            inputs.scope,
            inputs.installation_state_scope,
            agent.resolved_path(),
            &pin,
            evidence.resolved_path(),
            &inputs.operator,
        )?
    };
    run_prepared(prepared, &pin, inputs.scope, false, gate)
}

fn run_prepared(
    prepared: PreparedExeInstallCapture,
    pin: &str,
    scope: ExeInstallCaptureScope,
    installed_operator: bool,
    gate: &dyn ApprovalGate,
) -> Result<(Phase, ResultView)> {
    let held = hold(
        "generated capture project",
        &prepared.project,
        LocalLocationKind::File,
    )?;
    let project = application_assessment::read_assessment_project(held.resolved_path())?;
    let review = prepared.review;
    if aiw_orchestrator::project_revision_hash(&project)? != review.plan.project_revision_hash {
        bail!("The generated installer test project changed before approval.");
    }
    let discovery = scope == ExeInstallCaptureScope::MachineProgramFilesDiscovery;
    let dispatch = dispatch_with_gate(gate, &review, || {
        gate.progress(if discovery {
            "Run the reviewed machine EXE in the disposable offline Sandbox. Use the installer as needed and close it normally. AIW inventories newly created bounded Program Files subtrees without separately launching an installed app."
        } else if installed_operator && scope.is_current_user() {
            "Reinstall the reviewed current-user EXE as a fresh ordinary user in the offline Sandbox. Close the installer normally, then use the verified installed app in the same ordinary-user logon and close the app normally. Do not elevate."
        } else if installed_operator {
            "Reinstall the reviewed machine EXE in the fresh offline Sandbox. Close the installer normally; AIW then opens the verified installed executable as a fresh ordinary user. Perform the requested task and close the app normally."
        } else if scope.is_current_user() {
            "Install the reviewed EXE as the fresh ordinary user in the disposable Sandbox. Use its UI if needed; do not elevate or open the installed app. Close normally before the deadline."
        } else {
            "Install the reviewed EXE in the disposable Sandbox; use the installer if interactive, and close it normally before the deadline. Do not open the installed app."
        });
        let result = aiw_runner::start_approved_windows_sandbox(
            &review.workspace,
            held.resolved_path(),
            &project,
            pin,
            if installed_operator { 1800 } else { 1200 },
        )?;
        let aiw_runner::WsbApprovedExecution::ExeInstallCapture(result) = result else {
            bail!("Start returned another workflow kind.");
        };
        if !result.lifecycle.cleanup_complete || !result.observation.passed() {
            bail!("Reviewed installer workflow or cleanup did not complete.");
        }
        Ok(())
    })?;
    let (phase,outcome,summary,observed,locator)=match dispatch{
        AssessmentDispatch::ApprovalDeclined=>(Phase::Cancelled,ResultOutcome::NotRun,"Approval was not recorded. No installer ran.".into(),String::new(),None),
        AssessmentDispatch::StartDeclined=>(Phase::Cancelled,ResultOutcome::NotRun,"Start was not requested. No installer ran.".into(),String::new(),None),
        AssessmentDispatch::Attempted(start)=>{
            match aiw_runner::report_windows_sandbox_exe_install_capture(&review.workspace,&review.run_id,&project,pin){
                Ok(report)=>{
                    let verified=start.is_ok() && report.requested_operator.is_some()==installed_operator && report.recorded_cleanup_verified==Some(true) && report.observation.as_ref().is_some_and(|o|o.passed());
                    let locator=match (&report.receipt_sha256,&report.evidence_root_hash){
                        (Some(receipt),Some(root))=>Some(RetainedInstallerLocator{project:held.resolved_path().to_path_buf(),guest_agent_sha256:pin.to_owned(),
                            receipt_sha256:receipt.clone(),evidence_root_hash:root.clone()}),
                        _=>None,
                    };
                    let observed = capture_summary(&report);
                    if verified && locator.is_some(){
                        let summary = if discovery {
                            "Installer location discovery and cleanup recorded. Inspect measured locations and any partial search. If a location is eligible, prepare a separate capture Review. No archive was created."
                        } else if installed_operator {
                            "Installer and ordinary installed-app window, natural exit and cleanup observed. The requested manual task is not independently measured."
                        } else {
                            "Installed files captured and cleanup verified. Choose a measured executable to export the portable candidate."
                        };
                        (Phase::Completed,ResultOutcome::Verified,summary.into(),observed,locator)
                    }else {
                        let phase=if report.recorded_outcome==Some(aiw_orchestrator::RunOutcome::Cancelled){Phase::Cancelled}else{Phase::Failed};
                        let summary = if discovery {
                            "Installer location discovery did not complete with fully verified evidence. Inspect the retained observations and limitations; no capture archive was created."
                        } else if installed_operator {
                            "Installed-app test did not produce fully verified installer, application and cleanup observations. Review the retained facts and diagnostic."
                        } else {
                            "Installer capture did not complete with verified cleanup. No exportable capture accepted."
                        };
                        (phase,ResultOutcome::Incomplete,summary.into(),observed,if installed_operator || (discovery && report.evidence_status=="receiptBound") {locator} else {None})
                    }
                }
                Err(error)=>(Phase::Failed,ResultOutcome::Incomplete,"No completed reviewed installer workflow with verified cleanup was accepted. Inspect the retained run.".into(),
                    format!("Start detail: {}\n\nReport detail: {error}",start.err().map(|e|format!("{e:#}")).unwrap_or_else(||"No start error.".into())),None),
            }
        }
    };
    let heading = if discovery {
        "EXE installer location discovery"
    } else if installed_operator {
        "EXE installed application test"
    } else {
        "EXE installed-file capture"
    };
    let limits = if discovery {
        "The reviewed operation only observes newly created Program Files subtrees and candidate executable metadata; incomplete scans and other installer effects are not compatibility, isolation, or capture findings."
    } else if installed_operator {
        "The review intends an in-place installed application test; manual task functionality, installer and app behavior beyond their owned jobs, dependencies outside the observed scope, and effective isolation were not established. No new portable export is produced."
    } else {
        "AIW does not separately launch installed applications; installer child behavior beyond owned-job completion and compatibility/isolation are unmeasured."
    };
    let report_markdown = format!(
        "# {heading}\n\n{summary}\n\n{observed}\n\nRetained project: {}. Guest-agent SHA-256: {pin}. {limits}",
        held.resolved_path().display()
    );
    Ok((
        phase,
        ResultView {
            outcome,
            portable_operator_mode: None,
            msi_discovery: None,
            msi_capture: None,
            msi_installed_operator: None,
            exe_install_capture: if installed_operator {
                None
            } else {
                locator.clone()
            },
            exe_installed_operator: if installed_operator { locator } else { None },
            live_generic_assessment: false,
            assessment_report_run: None,
            run_id: review.run_id,
            workspace: review.workspace.display().to_string(),
            evidence_root: review.evidence_root.display().to_string(),
            summary,
            can_export_document: false,
            report_markdown,
        },
    ))
}

fn capture_summary(report: &aiw_runner::WsbExeInstallCaptureReport) -> String {
    let cleanup = if report.recorded_cleanup_verified == Some(true) {
        "Verified"
    } else {
        "Not verified"
    };
    if let Some(requested) = &report.requested_operator {
        let mixed_machine = report.requested_scope.is_machine_x86();
        let current_user = report.requested_scope.is_current_user();
        let fact = |value: Option<bool>| match value {
            Some(true) => "verified",
            Some(false) => "not verified",
            None => "not observed",
        };
        let mut lines = vec![format!(
            "Requested installed executable: {}. Task (not independently measured): {}. Historical Sandbox cleanup: {cleanup}.",
            requested.selected.relative_path, requested.task
        )];
        if mixed_machine {
            let architecture = |value| match value {
                aiw_admin_workflow::guided_assessment::ApplicationArchitecture::X86 => "x86",
                aiw_admin_workflow::guided_assessment::ApplicationArchitecture::X64 => "x64",
                _ => "unrecorded",
            };
            lines.push(format!(
                "Reviewed installer architecture: {}. Selected captured executable architecture: {}.",
                report.requested_installer_architecture.map_or("unrecorded", architecture),
                architecture(requested.selected.architecture)
            ));
        }
        if let Some(observed) = &report.observation {
            if mixed_machine {
                let installer_wow64 = observed
                    .process
                    .as_ref()
                    .and_then(|p| p.wow64_architecture.as_ref())
                    .is_some_and(|pair| pair.is_i386_on_amd64());
                let app_wow64 = observed
                    .operator
                    .as_ref()
                    .and_then(|app| app.process.as_ref())
                    .and_then(|p| p.wow64_architecture.as_ref())
                    .is_some_and(|pair| pair.is_i386_on_amd64());
                let window_wow64 = observed
                    .operator
                    .as_ref()
                    .and_then(|app| app.window_wow64_architecture.as_ref())
                    .is_some_and(|pair| pair.is_i386_on_amd64());
                let x86 = aiw_admin_workflow::guided_assessment::ApplicationArchitecture::X86;
                if report.requested_installer_architecture == Some(x86) {
                    lines.push(format!(
                        "Actual installer root I386-on-AMD64 (WOW64): {}.",
                        if installer_wow64 {
                            "observed"
                        } else {
                            "unverified or not observed"
                        }
                    ));
                }
                if requested.selected.architecture == x86 {
                    lines.push(format!(
                        "Actual app root I386-on-AMD64 (WOW64): {}; application window WOW64: {}.",
                        if app_wow64 {
                            "observed"
                        } else {
                            "unverified or not observed"
                        },
                        if window_wow64 {
                            "observed"
                        } else {
                            "unverified or not observed"
                        }
                    ));
                }
            }
            lines.push(format!(
                "Installer root exit: {}. Installer owned job empty: {}.",
                observed
                    .exit_code
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "not observed".into()),
                fact(observed.job_empty)
            ));
            if let Some(process) = &observed.process {
                lines.push(format!("Observed installer root token: {:?} integrity, elevated: {}, AppContainer: {}.",process.token.integrity.level,process.token.is_elevated,process.token.is_app_container));
            } else {
                lines.push("Installer root token not observed.".into());
            }
            if let Some(app) = &observed.operator {
                lines.push(format!("Installed application: selected executable remeasured: {}; visible window: {}; natural exit: {}; owned job empty: {}.",
                    if app.selected.as_ref()==Some(&requested.selected) {"verified"} else {"not verified"},
                    if app.window_observed {"observed"} else {"not observed"},
                    app.exit_code.map(|value|value.to_string()).unwrap_or_else(||"not observed".into()),fact(app.job_empty)));
                if let Some(process) = &app.process {
                    lines.push(format!("Observed application root token: {:?} integrity, elevated: {}, AppContainer: {}.",process.token.integrity.level,process.token.is_elevated,process.token.is_app_container));
                } else {
                    lines.push("Application root token not observed.".into());
                }
            } else {
                lines.push("No accepted installed application observation.".into());
            }
            let account = if current_user {
                let same_user = report.evidence_status == "receiptBound"
                    && observed.current_user_same_logon_verified();
                lines.push(format!(
                    "Same measured ordinary account, interactive session and logon: {}.",
                    if same_user {
                        "verified"
                    } else {
                        "unverified or not observed"
                    }
                ));
                observed.account_cleanup.as_ref()
            } else {
                observed.operator.as_ref().map(|app| &app.account_cleanup)
            };
            if let Some(account) = account {
                lines.push(format!("Temporary ordinary user cleanup: environment destroyed {}; profile unloaded {}; account deleted {}.",
                    fact(account.environment_destroyed),fact(account.profile_unloaded),fact(account.account_deleted)));
                if !account.errors.is_empty() {
                    lines.push(format!(
                        "Account cleanup diagnostics: {}",
                        account.errors.join("; ")
                    ));
                }
            } else {
                lines.push("Temporary ordinary account cleanup not observed.".into());
            }
            if let Some(error) = &observed.error {
                lines.push(format!("Recorded diagnostic: {error}"));
            }
        } else {
            lines.push(format!(
                "No accepted installer or application observation. Evidence: {}.",
                report.evidence_status
            ));
        }
        lines.extend(report.limitations.iter().cloned());
        return lines.join("\n\n");
    }
    if report.requested_scope == ExeInstallCaptureScope::MachineProgramFilesDiscovery {
        let mut lines = vec![format!(
            "Requested: bounded machine installer location discovery. Historical cleanup: {cleanup}. Evidence: {}.",
            report.evidence_status
        )];
        if let Some(observed) = &report.observation {
            lines.push(format!(
                "Installer exit: {:?}. Owned job empty: {:?}.",
                observed.exit_code, observed.job_empty
            ));
            if let Some(discovery) = &observed.location_discovery {
                lines.push(format!(
                    "Location roster complete: {}.",
                    discovery.locations_complete
                ));
                for root in &discovery.roots {
                    lines.push(format!(
                        "{:?}: before complete {}, after complete {}. {}",
                        root.anchor,
                        root.pre_scan_complete,
                        root.post_scan_complete,
                        root.diagnostic.as_deref().unwrap_or("")
                    ));
                    for location in &root.locations {
                        let candidates = location
                            .candidates
                            .iter()
                            .map(|entry| {
                                format!("{} ({:?})", entry.relative_path, entry.architecture)
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        lines.push(format!("{}: absence confirmed {}, candidate scan complete {}, measured candidates: {}. {}",location.root_relative_path,location.absence_confirmed,location.candidate_scan_complete,candidates,location.diagnostic.as_deref().unwrap_or("")));
                    }
                }
            } else {
                lines.push("No accepted location discovery. No archive.".into());
            }
            if let Some(error) = &observed.error {
                lines.push(error.clone());
            }
        }
        lines.extend(report.limitations.iter().cloned());
        return lines.join("\n\n");
    }
    let requested_scope = if report.requested_scope.is_current_user()
        && report.requested_scope.allows_mixed_pe()
    {
        "Requested: for this user, below the fresh ordinary user's LocalAppData\\Programs (x86/x64 capture only; no installed-context test)."
    } else if report.requested_scope.is_current_user() {
        "Requested: for this user, below the fresh ordinary user’s LocalAppData\\Programs."
    } else if report.requested_scope.is_machine_x86() {
        "Requested: for everyone, below Program Files (x86). Capture only; no installed-context test."
    } else {
        "Requested: for everyone, below Program Files."
    };
    let observation = match &report.observation {
        Some(o) => {
            let mut result = format!(
                "Installer root exit: {}. Owned job empty: {}. Historical cleanup: {cleanup}.",
                o.exit_code
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "not observed".into()),
                o.job_empty
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unmeasured".into())
            );
            if let Some(process) = &o.process {
                result.push_str(&format!("\n\nObserved installer root: {:?} integrity; elevated: {}. Process session: {}.", process.token.integrity.level, process.token.is_elevated, process.process_session_id));
            }
            if report.requested_scope.allows_mixed_pe() {
                use aiw_admin_workflow::guided_assessment::ApplicationArchitecture;
                let architecture = match report.requested_installer_architecture {
                    Some(ApplicationArchitecture::X86) => "x86",
                    Some(ApplicationArchitecture::X64) => "x64",
                    _ => "unrecorded",
                };
                let actual = if report.requested_installer_architecture
                    == Some(ApplicationArchitecture::X86)
                {
                    if o.process
                        .as_ref()
                        .and_then(|process| process.wow64_architecture.as_ref())
                        .is_some_and(|pair| {
                            pair.process_machine == 332 && pair.native_machine == 34404
                        })
                    {
                        "Actual x86-on-AMD64 installer root (WOW64) observed."
                    } else {
                        "Actual x86 installer WOW64 root was not verified."
                    }
                } else {
                    "Candidate architecture is measured separately."
                };
                result.push_str(&format!(
                    "\n\nReviewed installer architecture: {architecture}. {actual}"
                ));
            }
            if report.requested_scope.is_current_user() {
                if let Some(context) = &o.standard_context {
                    result.push_str(&format!("\n\nObserved fresh user profile: {}; local app data: {}; administrators enabled: {}.", context.profile_path, context.local_app_data, context.administrators_enabled));
                } else {
                    result.push_str("\n\nFresh ordinary-user context not recorded.");
                }
                if let Some(account) = &o.account_cleanup {
                    let fact = |value: Option<bool>| match value {
                        Some(true) => "verified",
                        Some(false) => "not verified",
                        None => "not recorded",
                    };
                    result.push_str(&format!("\n\nTemporary user cleanup: environment destroyed {}; profile unloaded {}; account deleted {}.", fact(account.environment_destroyed), fact(account.profile_unloaded), fact(account.account_deleted)));
                    if !account.errors.is_empty() {
                        result.push_str(&format!(
                            " Cleanup diagnostics: {}",
                            account.errors.join("; ")
                        ));
                    }
                } else {
                    result.push_str("\n\nTemporary user cleanup not recorded.");
                }
            }
            if let Some(payload) = &o.captured_payload {
                let by_architecture =
                    if report.requested_scope.allows_mixed_pe() {
                        use aiw_admin_workflow::guided_assessment::ApplicationArchitecture;
                        format!(
                            " {} measured x86; {} measured x64.",
                            o.candidates
                                .iter()
                                .filter(|candidate| candidate.architecture
                                    == ApplicationArchitecture::X86)
                                .count(),
                            o.candidates
                                .iter()
                                .filter(|candidate| candidate.architecture
                                    == ApplicationArchitecture::X64)
                                .count()
                        )
                    } else {
                        String::new()
                    };
                format!(
                    "{result}

Captured {} entries ({} bytes). Archive: {} bytes, SHA-256 {}. {} measured executable candidates.{by_architecture}",
                    payload.manifest.entries.len(),
                    payload.manifest.total_size_bytes,
                    payload.archive_size_bytes,
                    payload.archive_sha256,
                    o.candidates.len()
                )
            } else {
                format!(
                    "{result}\n\n{}",
                    o.error
                        .as_deref()
                        .unwrap_or("No exportable capture accepted.")
                )
            }
        }
        None => format!(
            "No accepted installer observation. Historical cleanup: {cleanup}. Evidence: {}.",
            report.evidence_status
        ),
    };
    format!(
        "{requested_scope}\n\n{observation}\n\n{}",
        report.limitations.join("\n")
    )
}
pub fn load(workspace: &Path, run_id: &str, project: &Path, pin: &str) -> Result<Value> {
    let workspace = hold(
        "retained capture workspace",
        workspace,
        LocalLocationKind::Directory,
    )?;
    let project = hold("retained capture project", project, LocalLocationKind::File)?;
    let project = application_assessment::read_assessment_project(project.resolved_path())?;
    Ok(serde_json::to_value(
        aiw_runner::report_windows_sandbox_exe_install_capture(
            workspace.resolved_path(),
            run_id,
            &project,
            &pin.to_ascii_lowercase(),
        )?,
    )?)
}
pub fn export(inputs: ExeInstallCaptureExportInputs) -> Result<Value> {
    let workspace = hold(
        "retained capture workspace",
        &inputs.workspace,
        LocalLocationKind::Directory,
    )?;
    let project = hold(
        "retained capture project",
        &inputs.project,
        LocalLocationKind::File,
    )?;
    let project = application_assessment::read_assessment_project(project.resolved_path())?;
    Ok(serde_json::to_value(
        aiw_runner::export_verified_exe_captured_payload(
            workspace.resolved_path(),
            &inputs.run_id,
            &project,
            &inputs.guest_agent_sha256.to_ascii_lowercase(),
            &inputs.receipt_sha256,
            &inputs.evidence_root_hash,
            &inputs.entry_point,
            &inputs.destination_parent,
            &inputs.destination_leaf,
        )?,
    )?)
}
