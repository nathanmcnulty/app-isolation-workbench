#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("Application Isolation Workbench desktop requires Windows.");
}

#[cfg(windows)]
mod desktop {
    use aiw_admin_workflow::{self as service, ApprovalGate, ApprovalReview};
    use aiw_desktop::{Controller, ErrorView, Phase, ResultOutcome, ResultView, Review, Snapshot};
    use anyhow::{Context, Result};
    use std::{
        collections::BTreeMap,
        path::{Path, PathBuf},
        time::Duration,
    };
    use tauri::{Manager, State};
    use tauri_plugin_dialog::DialogExt;

    fn path_text(path: &Path) -> Result<String> {
        Ok(path
            .to_str()
            .context("Path must contain valid Unicode")?
            .into())
    }
    fn review_json<T: serde::Serialize>(value: &T) -> Result<String> {
        let mut bytes = Vec::new();
        service::approval_review::write_review_json(&mut bytes, value)?;
        Ok(String::from_utf8(bytes)?)
    }
    fn public_error(error: anyhow::Error) -> ErrorView {
        let error = service::public_error(error);
        if let Some(e) = error.downcast_ref::<aiw_orchestrator::AiwError>() {
            ErrorView {
                code: e.code.to_string(),
                summary: e.summary.to_string(),
                remediation: e.remediation.to_string(),
                detail: e.detail.to_string(),
                run_id: e.run_id.as_ref().map(ToString::to_string),
            }
        } else {
            ErrorView { code: "AIW_DESKTOP_FAILED".into(), summary: "The workflow needs attention".into(), remediation: "Preserve the retained evidence and inspect the exact run status before retrying.".into(), detail: error.to_string(), run_id: None }
        }
    }
    struct GuiGate {
        controller: Controller,
        id: String,
        workflow_name: String,
    }
    impl ApprovalGate for GuiGate {
        fn sevenzip_prepared(&self, run: &service::sevenzip::SevenZipRun) -> Result<()> {
            self.controller
                .register_paired(&self.id, &run.plan_sha256, serde_json::to_string(run)?)
                .map_err(anyhow::Error::msg)
        }
        fn sevenzip_finished(&self, run: &service::sevenzip::SevenZipRun, recovery_required: bool) {
            self.controller
                .settle_paired(&self.id, &run.plan_sha256, recovery_required);
            self.controller.progress(&self.id,if recovery_required {"Exact worker cleanup is unresolved. Preserve the run and use its separate recovery action."} else {"Worker operation settled; reading the retained fixed-control evidence."});
        }
        fn paired_prepared(&self, run: &service::paired::PairedRun) -> Result<()> {
            self.controller
                .register_paired(&self.id, &run.plan_sha256, serde_json::to_string(run)?)
                .map_err(anyhow::Error::msg)
        }
        fn paired_finished(&self, run: &service::paired::PairedRun, recovery_required: bool) {
            self.controller
                .settle_paired(&self.id, &run.plan_sha256, recovery_required);
            self.controller.progress(&self.id,if recovery_required {"Exact worker cleanup is unresolved. Preserve the run and use its separate recovery action."} else {"Worker operation settled; reading the retained fixed-control evidence."});
        }
        fn progress(&self, message: &str) {
            self.controller.progress(&self.id, message);
        }
        fn review(&self, r: &ApprovalReview) -> Result<Option<String>> {
            let review = Review {
                workflow_name: self.workflow_name.clone(),
                challenge_id: String::new(),
                plan_hash: r.proposed_approval.plan_hash.to_string(),
                exact_confirmation: format!("approve {}", r.proposed_approval.plan_hash),
                operator_identity: r.proposed_approval.approved_by.to_string(),
                recipe_json: review_json(&r.recipe)?,
                plan_json: review_json(&r.plan)?,
                approval_json: review_json(&r.proposed_approval)?,
                evidence_root: path_text(&r.evidence_root)?,
                workspace: path_text(&r.workspace)?,
            };
            let rx = self
                .controller
                .offer_review(&self.id, review)
                .map_err(anyhow::Error::msg)?;
            match rx.recv_timeout(Duration::from_secs(1800)) {
                Ok(value) => Ok(value),
                Err(_) => {
                    let _ = self.controller.cancel(&self.id);
                    Ok(None)
                }
            }
        }
        fn wait_for_start(&self, _: &ApprovalReview) -> Result<bool> {
            let rx = self
                .controller
                .offer_start(&self.id)
                .map_err(anyhow::Error::msg)?;
            match rx.recv_timeout(Duration::from_secs(1800)) {
                Ok(value) => Ok(value),
                Err(_) => {
                    let _ = self.controller.cancel(&self.id);
                    Ok(false)
                }
            }
        }
    }
    fn complete(
        app: &tauri::AppHandle,
        controller: &Controller,
        id: &str,
        outcome: Result<(Phase, ResultView)>,
    ) {
        let closing = match outcome {
            Ok((phase, result)) => controller.finish(id, phase, Some(result), None),
            Err(error) => controller.finish(id, Phase::Failed, None, Some(public_error(error))),
        };
        if closing && let Some(window) = app.get_webview_window("main") {
            let _ = window.destroy();
        }
    }
    fn spawn_work(
        app: tauri::AppHandle,
        c: Controller,
        id: String,
        work: impl FnOnce() -> Result<(Phase, ResultView)> + Send + 'static,
    ) {
        std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or_else(|_| Err(anyhow::anyhow!("Worker panicked. Retained status must be inspected; cleanup is not established.")));
            complete(&app, &c, &id, result);
        });
    }
    #[tauri::command]
    async fn open_results(
        app: tauri::AppHandle,
        store: State<'_, std::sync::Arc<aiw_desktop::results::ResultsStore>>,
    ) -> std::result::Result<Option<aiw_desktop::results::Loaded>, String> {
        let store = store.inner().clone();
        tauri::async_runtime::spawn_blocking(move || {
            let Some(path) = app
                .dialog()
                .file()
                .add_filter("Assessment selection JSON", &["json"])
                .blocking_pick_file()
            else {
                return Ok(None);
            };
            let path = path
                .into_path()
                .map_err(|_| "Selection must be a local file")?;
            store.load(&path).map(Some)
        })
        .await
        .map_err(|_| "Results reader stopped".to_string())?
    }
    #[tauri::command]
    async fn export_results(
        app: tauri::AppHandle,
        store: State<'_, std::sync::Arc<aiw_desktop::results::ResultsStore>>,
        token: String,
        format: String,
    ) -> std::result::Result<bool, String> {
        if !["json", "markdown"].contains(&format.as_str()) {
            return Err("Unsupported summary format".into());
        }
        let store = store.inner().clone();
        tauri::async_runtime::spawn_blocking(move || {
            let name = if format == "json" {
                "results-summary.json"
            } else {
                "results-summary.md"
            };
            let Some(path) = app.dialog().file().set_file_name(name).blocking_save_file() else {
                return Ok(false);
            };
            let path = path
                .into_path()
                .map_err(|_| "Export must be a local file")?;
            store.export(&token, &path, &format)?;
            Ok(true)
        })
        .await
        .map_err(|_| "Summary export stopped".to_string())?
    }
    #[tauri::command]
    async fn export_generic_assessment_report(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        workflow_id: String,
    ) -> std::result::Result<Option<String>, String> {
        let controller = c.inner().clone();
        tauri::async_runtime::spawn_blocking(move || {
            controller.with_assessment_report_export(&workflow_id, |run, displayed| {
                let Some(path) = app
                    .dialog()
                    .file()
                    .add_filter("Assessment report JSON", &["json"])
                    .set_file_name("application-assessment-report.json")
                    .blocking_save_file()
                else {
                    return Ok(None);
                };
                let destination = path
                    .into_path()
                    .map_err(|_| "Export must be a local file.")?;
                let destination_text =
                    path_text(&destination).map_err(|error| error.to_string())?;
                aiw_desktop::retained_assessments::export_report(run, displayed, &destination)?;
                Ok(Some(destination_text))
            })
        })
        .await
        .map_err(|_| "The desktop could not finish the assessment report export.".to_owned())?
    }

    #[tauri::command]
    fn get_state(c: State<'_, Controller>) -> Snapshot {
        c.snapshot()
    }
    #[tauri::command]
    async fn choose_input(
        app: tauri::AppHandle,
        kind: String,
    ) -> std::result::Result<Option<String>, String> {
        tauri::async_runtime::spawn_blocking(move || {
            let builder = app.dialog().file();
            let path = match kind.as_str() {
                "installer" => builder
                    .add_filter("Supported MSI", &["msi"])
                    .blocking_pick_file(),
                "bambu-installer" => builder
                    .add_filter("Supported Bambu Studio EXE", &["exe"])
                    .blocking_pick_file(),
                "msix" => builder
                    .add_filter("Supported signed MSIX", &["msix"])
                    .blocking_pick_file(),
                "document" => builder
                    .add_filter("UTF-8 text", &["txt"])
                    .blocking_pick_file(),
                "assessment-project" => builder
                    .add_filter("Assessment project", &["yaml", "yml", "json", "jsn"])
                    .blocking_pick_file(),
                "assessment-settings" => builder
                    .add_filter("Assessment settings", &["yaml", "yml", "json"])
                    .blocking_pick_file(),
                "assessment-exe" => builder
                    .add_filter("Standalone EXE", &["exe"])
                    .blocking_pick_file(),
                "assessment-input" => builder.blocking_pick_file(),
                "msix-cli" => builder.add_filter("AIW CLI", &["exe"]).blocking_pick_file(),
                "msix-file" => builder
                    .add_filter("MSIX package", &["msix"])
                    .blocking_pick_file(),
                "msix-receipts" => builder
                    .add_filter("Workbench receipt pair", &["json"])
                    .blocking_pick_file(),
                "msix-test-result" => builder
                    .add_filter("MSIX test result", &["json"])
                    .blocking_pick_file(),
                "msix-output" => builder
                    .add_filter("Unsigned MSIX", &["msix"])
                    .blocking_save_file(),
                "assessment-agent" => builder
                    .add_filter("Workbench guest agent", &["exe"])
                    .blocking_pick_file(),
                "evidence" | "workspace" | "package-output" => builder.blocking_pick_folder(),
                "destination" => builder
                    .add_filter("Text document", &["txt"])
                    .set_file_name("edited-document.txt")
                    .blocking_save_file(),
                _ => return Err("Unknown file selection kind.".to_owned()),
            };
            path.map(|p| {
                p.into_path()
                    .map_err(|_| "An ordinary local file path is required.".to_owned())
                    .and_then(|p| path_text(&p).map_err(|e| e.to_string()))
            })
            .transpose()
        })
        .await
        .map_err(|e| e.to_string())?
    }
    async fn background_action<T: Send + 'static>(
        app: tauri::AppHandle,
        c: Controller,
        id: String,
        panic_message: &'static str,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> std::result::Result<T, String> {
        let outcome = tauri::async_runtime::spawn_blocking(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
                .unwrap_or_else(|_| Err(anyhow::anyhow!(panic_message)))
        })
        .await
        .map_err(|error| anyhow::anyhow!(error))
        .and_then(|result| result);
        let (returned, error) = match outcome {
            Ok(value) => (Ok(value), None),
            Err(error) => {
                let has_specific_remediation = error.is::<aiw_orchestrator::AiwError>();
                let view = public_error(error);
                let mut message = format!("{}: {}", view.summary, view.detail);
                if has_specific_remediation && !view.remediation.is_empty() {
                    message.push(' ');
                    message.push_str(&view.remediation);
                }
                (Err(message), Some(view))
            }
        };
        let phase = if returned.is_ok() {
            Phase::Idle
        } else {
            Phase::Failed
        };
        if c.finish(&id, phase, None, error)
            && let Some(window) = app.get_webview_window("main")
        {
            let _ = window.destroy();
        }
        returned
    }
    #[tauri::command]
    async fn export_portable_replay(
        project: PathBuf,
        settings: PathBuf,
        source: PathBuf,
        inputs: BTreeMap<String, PathBuf>,
        output_parent: PathBuf,
        package_id: String,
        expected_semantic_sha256: String,
    ) -> std::result::Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            let (package, pin) = aiw_desktop::application_assessment::export_portable_replay(
                &project, &settings, &source, &inputs, &output_parent, &package_id, &expected_semantic_sha256,
            ).map_err(|error| format!("{error:#}"))?;
            Ok(serde_json::json!({"package": path_text(&package).map_err(|err| err.to_string())?, "packageManifestSha256": pin}))
        })
        .await
        .map_err(|_| "The desktop could not finish the package export.".to_owned())?
    }

    #[tauri::command]
    async fn export_operator_packaging_source(
        workspace: PathBuf,
        run_id: String,
        output_parent: PathBuf,
        package_id: String,
    ) -> std::result::Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            let (package, pin) = aiw_desktop::application_assessment::export_operator_packaging_source(
                &workspace, &run_id, &output_parent, &package_id,
            ).map_err(|error| format!("{error:#}"))?;
            Ok(serde_json::json!({"package": path_text(&package).map_err(|err| err.to_string())?, "packageManifestSha256": pin}))
        })
        .await
        .map_err(|_| "The desktop could not finish the packaging source export.".to_owned())?
    }

    #[tauri::command]
    async fn export_direct_packaging_source(
        source: PathBuf,
        kind: service::guided_assessment::PortableKind,
        manifest_sha256: String,
        entry: String,
        mode: service::guided_assessment::AssessmentMode,
        output_parent: PathBuf,
        package_id: String,
    ) -> std::result::Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            let (package,pin)=aiw_desktop::application_assessment::export_direct_packaging_source(&source,kind,&manifest_sha256,&entry,mode,&output_parent,&package_id).map_err(|error|format!("{error:#}"))?;
            Ok(serde_json::json!({"package":path_text(&package).map_err(|err|err.to_string())?,"packageManifestSha256":pin}))
        }).await.map_err(|_|"The desktop could not finish the packaging source export.".to_owned())?
    }

    #[tauri::command]
    async fn inspect_portable_executables(
        source: PathBuf,
        kind: service::guided_assessment::PortableKind,
    ) -> std::result::Result<service::guided_assessment::ExecutableChoices, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::application_assessment::inspect_executables(&source, kind)
                .map_err(|e| format!("{e:#}"))
        })
        .await
        .map_err(|_| "Could not inspect the application.".to_owned())?
    }

    #[tauri::command]
    async fn save_basic_portable_check(
        source: PathBuf,
        kind: service::guided_assessment::PortableKind,
        manifest_sha256: String,
        entry: String,
        mode: service::guided_assessment::AssessmentMode,
        destination: PathBuf,
    ) -> std::result::Result<aiw_desktop::application_assessment::SavedCheck, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::application_assessment::save_basic_check(
                &source,
                kind,
                &manifest_sha256,
                &entry,
                mode,
                &destination,
            )
            .map_err(|e| format!("{e:#}"))
        })
        .await
        .map_err(|_| "Could not save the assessment files.".to_owned())?
    }

    #[tauri::command]
    async fn preview_application_assessment(
        project: String,
        settings: String,
        source: String,
    ) -> std::result::Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            let preview = service::application_assessment::preview_from_files(
                Path::new(&project),
                Path::new(&settings),
                Path::new(&source),
            )
            .map_err(|error| format!("{error:#}"))?;
            let compiled = preview.compiled.map(|plan| {
                let inputs: Vec<_> = plan
                    .settings
                    .inputs
                    .iter()
                    .map(|input| serde_json::json!({"id": input.id, "guestPath": input.path}))
                    .collect();
                serde_json::json!({
                    "mode": plan.mode,
                    "semanticSha256": plan.semantic_sha256,
                    "userContext": plan.user_context,
                    "networkBlocked": plan.network_blocked,
                    "steps": plan.steps,
                    "inputs": inputs,
                    "assertions": plan.settings.assertions,
                    "totalTimeoutSeconds": plan.settings.total_timeout_seconds,
                    "processTimeoutSeconds": plan.settings.process_timeout_seconds,
                })
            });
            Ok(serde_json::json!({
                "applicationDisplayName": preview.application_display_name,
                "blockers": preview.blockers,
                "compiled": compiled,
            }))
        })
        .await
        .map_err(|_| "The desktop could not finish the assessment preview.".to_owned())?
    }

    #[tauri::command]
    #[allow(clippy::too_many_arguments)]
    fn prepare_portable_operator_session(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        source: PathBuf,
        kind: service::guided_assessment::PortableKind,
        manifest_sha256: String,
        entry: String,
        seconds: u32,
        task: String,
        mode: service::guided_assessment::AssessmentMode,
        artifact: Option<service::operator_artifact::OperatorArtifactSelection>,
        state_scope: Option<service::guided_assessment::OperatorStateScope>,
        guest_agent: PathBuf,
        guest_agent_sha256: String,
        evidence_parent: PathBuf,
        operator: String,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "Portable application operator session".into(),
        };
        spawn_work(app, c, id, move || {
            aiw_desktop::application_assessment::run_guided_portable_operator_with_state(
                &source,
                kind,
                &manifest_sha256,
                &entry,
                seconds,
                &task,
                mode,
                &guest_agent,
                &guest_agent_sha256,
                &evidence_parent,
                &operator,
                artifact,
                state_scope,
                &gate,
            )
        });
        Ok(())
    }

    #[tauri::command]
    fn repeat_portable_operator(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        workspace: PathBuf,
        run_id: String,
        operator: String,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "Repeat portable application operator session".into(),
        };
        spawn_work(app, c, id, move || {
            aiw_desktop::application_assessment::run_repeat_portable_operator(
                &workspace, &run_id, &operator, &gate,
            )
        });
        Ok(())
    }

    #[tauri::command]
    #[allow(clippy::too_many_arguments)]
    fn prepare_application_assessment(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        project: PathBuf,
        settings: PathBuf,
        source: PathBuf,
        inputs: BTreeMap<String, PathBuf>,
        guest_agent: PathBuf,
        guest_agent_sha256: String,
        evidence_parent: PathBuf,
        operator: String,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "Generic application assessment".into(),
        };
        spawn_work(app, c, id, move || {
            use service::application_assessment::PreparationPhase;
            let prepared = aiw_desktop::application_assessment::prepare(
                &project,
                &settings,
                &source,
                &inputs,
                &guest_agent,
                &guest_agent_sha256,
                &evidence_parent,
                &operator,
                &mut |phase| {
                    gate.progress(match phase {
                        PreparationPhase::CheckingInputs => {
                            "Checking the selected assessment inputs."
                        }
                        PreparationPhase::StagingAssessment => "Staging the protected assessment.",
                        PreparationPhase::VerifyingWorkspace => "Verifying the prepared workspace.",
                    })
                },
            )?;
            aiw_desktop::application_assessment::run_with_gate(prepared, &gate, |run, waiting| {
                gate.controller
                    .observe_assessment_wait(&gate.id, run, waiting);
            })
        });
        Ok(())
    }

    #[tauri::command]
    #[allow(clippy::too_many_arguments)]
    fn prepare_portable_replay(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        package: PathBuf,
        expected_manifest_sha256: String,
        guest_agent: PathBuf,
        guest_agent_sha256: String,
        evidence_parent: PathBuf,
        operator: String,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "Portable assessment replay".into(),
        };
        spawn_work(app, c, id, move || {
            gate.progress("Rechecking the reviewed replay and preparing a fresh assessment.");
            let prepared = aiw_desktop::application_assessment::prepare_portable_replay(
                &package,
                &expected_manifest_sha256,
                &guest_agent,
                &guest_agent_sha256,
                &evidence_parent,
                &operator,
            )?;
            aiw_desktop::application_assessment::run_with_gate(prepared, &gate, |run, waiting| {
                gate.controller
                    .observe_assessment_wait(&gate.id, run, waiting);
            })
        });
        Ok(())
    }

    #[tauri::command]
    #[allow(clippy::too_many_arguments)]
    fn prepare_new_msi(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        source: PathBuf,
        scope: service::msi_replay_package::InstallScope,
        guest_agent: PathBuf,
        guest_agent_sha256: String,
        evidence_parent: PathBuf,
        operator: String,
        capture_root_relative_path: Option<String>,
    ) -> std::result::Result<(), String> {
        use service::msi_replay_package::InstallScope;
        if (capture_root_relative_path.is_some() && matches!(scope, InstallScope::Machine))
            || (capture_root_relative_path.is_none()
                && matches!(
                    scope,
                    InstallScope::MachineX86Capture | InstallScope::CurrentUserX86Capture
                ))
        {
            return Err("Choose the explicit capture scope and its new relative folder.".into());
        }
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "MSI install assessment".into(),
        };
        spawn_work(app, c, id, move || {
            if let Some(root) = capture_root_relative_path {
                if matches!(scope, InstallScope::CurrentUserX86Capture) {
                    return aiw_desktop::msi_capture::run_new_current_user_x86(
                        &source,
                        &root,
                        &guest_agent,
                        &guest_agent_sha256,
                        &evidence_parent,
                        &operator,
                        &gate,
                    );
                }
                if matches!(scope, InstallScope::MachineX86Capture) {
                    return aiw_desktop::msi_capture::run_new_machine_x86(
                        &source,
                        &root,
                        &guest_agent,
                        &guest_agent_sha256,
                        &evidence_parent,
                        &operator,
                        &gate,
                    );
                }
                return aiw_desktop::msi_capture::run_new_current_user(
                    &source,
                    &root,
                    &guest_agent,
                    &guest_agent_sha256,
                    &evidence_parent,
                    &operator,
                    &gate,
                );
            }
            aiw_desktop::application_assessment::run_new_msi(
                &source,
                scope,
                &guest_agent,
                &guest_agent_sha256,
                &evidence_parent,
                &operator,
                &gate,
            )
        });
        Ok(())
    }

    #[tauri::command]
    #[allow(clippy::too_many_arguments)]
    fn prepare_msi_replay(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        package: PathBuf,
        expected_manifest_sha256: String,
        guest_agent: PathBuf,
        guest_agent_sha256: String,
        evidence_parent: PathBuf,
        operator: String,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "MSI replay installation".into(),
        };
        spawn_work(app, c, id, move || {
            aiw_desktop::application_assessment::run_msi_replay(
                &package,
                &expected_manifest_sha256,
                &guest_agent,
                &guest_agent_sha256,
                &evidence_parent,
                &operator,
                &gate,
            )
        });
        Ok(())
    }

    #[tauri::command]
    fn prepare_reviewed_msi_launch(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        inputs: aiw_desktop::msi_launch::MsiLaunchInputs,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "Reviewed MSI application test".into(),
        };
        spawn_work(app, c, id, move || {
            aiw_desktop::msi_launch::run(inputs, &gate)
        });
        Ok(())
    }

    #[tauri::command]
    fn prepare_reviewed_msi_capture(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        inputs: aiw_desktop::msi_capture::MsiCaptureInputs,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "Reviewed MSI installed-file capture".into(),
        };
        spawn_work(app, c, id, move || {
            aiw_desktop::msi_capture::run(inputs, &gate)
        });
        Ok(())
    }

    #[tauri::command]
    async fn verify_bundled_guest_agent(
        receipt_sha256: String,
    ) -> std::result::Result<aiw_windows_platform::VerifiedBundledGuestAgent, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_windows_platform::verify_current_desktop_bundled_agent(&receipt_sha256)
        })
        .await
        .map_err(|_| "The desktop could not verify its bundled guest agent.".to_owned())?
    }

    #[tauri::command]
    async fn load_generic_installer_report(
        workspace: PathBuf,
        run_id: String,
    ) -> std::result::Result<
        Option<aiw_desktop::retained_assessments::GenericInstallerReport>,
        String,
    > {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::retained_assessments::load_generic_installer_report(&workspace, &run_id)
                .map_err(|error| format!("{error:#}"))
        })
        .await
        .map_err(|_| "The desktop could not verify the retained installer report.".to_owned())?
    }

    #[tauri::command]
    async fn load_msi_capture(
        workspace: PathBuf,
        run_id: String,
        project: PathBuf,
        guest_agent_sha256: String,
    ) -> std::result::Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::msi_capture::load(&workspace, &run_id, &project, &guest_agent_sha256)
                .map_err(|e| format!("{e:#}"))
        })
        .await
        .map_err(|_| "The desktop could not verify the MSI capture.".to_owned())?
    }

    #[tauri::command]
    async fn export_msi_capture(
        inputs: aiw_desktop::msi_capture::MsiCaptureExportInputs,
    ) -> std::result::Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::msi_capture::export(inputs).map_err(|e| format!("{e:#}"))
        })
        .await
        .map_err(|_| "The desktop could not export the verified MSI capture.".to_owned())?
    }
    #[tauri::command]
    fn prepare_exe_install_capture(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        inputs: aiw_desktop::exe_install_capture::ExeInstallCaptureInputs,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "EXE installed-file capture".into(),
        };
        spawn_work(app, c, id, move || {
            aiw_desktop::exe_install_capture::run(inputs, &gate)
        });
        Ok(())
    }
    #[tauri::command]
    fn prepare_discovered_exe_capture(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        inputs: aiw_desktop::exe_install_capture::DiscoveredExeCaptureInputs,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "EXE selected-location capture".into(),
        };
        spawn_work(app, c, id, move || {
            aiw_desktop::exe_install_capture::run_discovered_capture(inputs, &gate)
        });
        Ok(())
    }

    #[tauri::command]
    fn prepare_installed_exe_operator(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        inputs: aiw_desktop::exe_install_capture::InstalledExeOperatorInputs,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "Installed EXE application test".into(),
        };
        spawn_work(app, c, id, move || {
            aiw_desktop::exe_install_capture::run_installed_operator(inputs, &gate)
        });
        Ok(())
    }
    #[tauri::command]
    fn prepare_installed_current_user_msi_operator(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        inputs: aiw_desktop::exe_install_capture::InstalledExeOperatorInputs,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "Current-user MSI installed application test".into(),
        };
        spawn_work(app, c, id, move || {
            aiw_desktop::msi_capture::run_installed_operator(inputs, &gate)
        });
        Ok(())
    }
    #[tauri::command]
    async fn load_installed_current_user_msi_operator(
        workspace: PathBuf,
        run_id: String,
        project: PathBuf,
        guest_agent_sha256: String,
    ) -> std::result::Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::msi_capture::load_installed_operator(
                &workspace,
                &run_id,
                &project,
                &guest_agent_sha256,
            )
            .map_err(|e| format!("{e:#}"))
        })
        .await
        .map_err(|_| {
            "The desktop could not verify the installed MSI application test.".to_owned()
        })?
    }
    #[tauri::command]
    async fn load_exe_install_capture(
        workspace: PathBuf,
        run_id: String,
        project: PathBuf,
        guest_agent_sha256: String,
    ) -> std::result::Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::exe_install_capture::load(
                &workspace,
                &run_id,
                &project,
                &guest_agent_sha256,
            )
            .map_err(|e| format!("{e:#}"))
        })
        .await
        .map_err(|_| "The desktop could not verify the EXE install capture.".to_owned())?
    }
    #[tauri::command]
    async fn export_exe_install_capture(
        inputs: aiw_desktop::exe_install_capture::ExeInstallCaptureExportInputs,
    ) -> std::result::Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::exe_install_capture::export(inputs).map_err(|e| format!("{e:#}"))
        })
        .await
        .map_err(|_| "The desktop could not export the EXE install capture.".to_owned())?
    }
    #[tauri::command]
    async fn compare_retained_assessments(
        baseline_workspace: PathBuf,
        baseline_run_id: String,
        candidate_workspace: PathBuf,
        candidate_run_id: String,
    ) -> std::result::Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::retained_assessments::compare(
                &baseline_workspace,
                &baseline_run_id,
                &candidate_workspace,
                &candidate_run_id,
            )
        })
        .await
        .map_err(|_| "The desktop could not finish retained assessment comparison.".to_owned())?
    }

    #[tauri::command]
    async fn load_msi_install_discovery(
        workspace: PathBuf,
        run_id: String,
        project: PathBuf,
        guest_agent_sha256: String,
    ) -> std::result::Result<aiw_desktop::retained_assessments::DesktopInstallDiscovery, String>
    {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::retained_assessments::load_msi_install_discovery(
                &workspace,
                &run_id,
                &project,
                &guest_agent_sha256,
            )
        })
        .await
        .map_err(|_| "The desktop could not finish verifying MSI install discovery.".to_owned())?
    }

    #[tauri::command]
    async fn export_reviewed_msi_package(
        inputs: aiw_desktop::retained_assessments::MsiExportInputs,
    ) -> std::result::Result<service::msi_replay_package::MsiReplayReview, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::retained_assessments::export_reviewed_msi_package(inputs)
                .map_err(|error| format!("{error:#}"))
        })
        .await
        .map_err(|_| "The desktop could not finish exporting the MSI replay package.".to_owned())?
    }

    #[tauri::command]
    async fn load_reviewed_msi_session(
        workspace: PathBuf,
        run_id: String,
        project: PathBuf,
        guest_agent_sha256: String,
    ) -> std::result::Result<aiw_desktop::retained_assessments::ReviewedMsiSession, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::retained_assessments::load_reviewed_msi_session(
                &workspace,
                &run_id,
                &project,
                &guest_agent_sha256,
            )
        })
        .await
        .map_err(|_| {
            "The desktop could not finish verifying the retained MSI session.".to_owned()
        })?
    }

    #[tauri::command]
    async fn review_replay_packages(
        candidate: PathBuf,
        baseline: Option<PathBuf>,
    ) -> std::result::Result<serde_json::Value, String> {
        use service::application_package::{
            ReplayValidationError, compare_packages_with_candidate_review, review_package,
        };

        if !candidate.is_absolute() || baseline.as_ref().is_some_and(|path| !path.is_absolute()) {
            return Err("Choose the candidate and optional baseline package folders.".into());
        }
        tauri::async_runtime::spawn_blocking(move || {
            if let Some(baseline) = baseline {
                Ok(serde_json::to_value(
                    compare_packages_with_candidate_review(&baseline, &candidate)?,
                )?)
            } else {
                Ok(serde_json::to_value(review_package(&candidate)?)?)
            }
        })
        .await
        .map_err(|_| "The desktop could not finish package verification.".to_owned())?
        .map_err(|error: anyhow::Error| {
            error
                .downcast_ref::<ReplayValidationError>()
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    "The selected folder could not be verified as a replay package.".into()
                })
        })
    }

    #[tauri::command]
    async fn review_portable_msix(
        request: service::portable_msix::CandidateRequest,
    ) -> Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || service::portable_msix::review(request))
            .await
            .map_err(|_| "The package review did not finish.".to_owned())?
            .map_err(|error| format!("{error:#}"))
    }

    #[tauri::command]
    async fn build_portable_msix(
        request: service::portable_msix::CandidateRequest,
        approval: String,
    ) -> Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            service::portable_msix::build(request, approval)
        })
        .await
        .map_err(|_| {
            "Package assembly did not finish. Inspect the chosen output before retrying.".to_owned()
        })?
        .map_err(|error| format!("{error:#}"))
    }

    #[tauri::command]
    async fn save_portable_msix_receipts(
        app: tauri::AppHandle,
        receipts: service::portable_msix_receipts::ReceiptPair,
    ) -> Result<Option<String>, String> {
        tauri::async_runtime::spawn_blocking(move || {
            receipts.validate().map_err(|error| format!("{error:#}"))?;
            let Some(path) = app
                .dialog()
                .file()
                .add_filter("Workbench receipt pair", &["json"])
                .set_file_name("portable-msix-receipts.json")
                .blocking_save_file()
            else {
                return Ok(None);
            };
            let destination = path
                .into_path()
                .map_err(|_| "Export must be a local file.")?;
            aiw_desktop::portable_msix_receipts::save(&receipts, &destination)?;
            Ok(Some(
                path_text(&destination).map_err(|error| error.to_string())?,
            ))
        })
        .await
        .map_err(|_| "Receipt export did not finish.".to_owned())?
    }

    #[tauri::command]
    async fn load_portable_msix_receipts(
        path: PathBuf,
    ) -> Result<service::portable_msix_receipts::ReceiptPair, String> {
        tauri::async_runtime::spawn_blocking(move || service::portable_msix_receipts::load(&path))
            .await
            .map_err(|_| "Receipt loading did not finish.".to_owned())?
            .map_err(|error| format!("{error:#}"))
    }

    #[tauri::command]
    async fn verify_signed_portable_msix(
        request: service::portable_msix_receipts::SignedCopyRequest,
    ) -> Result<serde_json::Value, String> {
        tauri::async_runtime::spawn_blocking(move || {
            service::portable_msix_receipts::verify(request)
        })
        .await
        .map_err(|_| "Signed-copy verification did not finish.".to_owned())?
        .map_err(|error| format!("{error:#}"))
    }

    #[tauri::command]
    async fn export_signed_msix_test(
        app: tauri::AppHandle,
        request: service::portable_msix_receipts::SignedCopyRequest,
        worker_id: String,
        expected_signed_sha256: String,
        operator_use: Option<service::portable_msix_test::SignedMsixOperatorUse>,
        artifact: Option<service::operator_artifact::OperatorArtifactSelection>,
        retained_task: Option<aiw_desktop::portable_msix_test::RetainedTaskLocator>,
    ) -> Result<Option<aiw_desktop::portable_msix_test::TestPackageHandoff>, String> {
        tauri::async_runtime::spawn_blocking(move || {
            let Some(parent) = app.dialog().file().blocking_pick_folder() else {
                return Ok(None);
            };
            let parent = parent
                .into_path()
                .map_err(|_| "Export must use a local folder.")?;
            aiw_desktop::portable_msix_test::export(
                request,
                &worker_id,
                &expected_signed_sha256,
                &parent,
                operator_use,
                artifact,
                retained_task,
            )
            .map(Some)
        })
        .await
        .map_err(|_| "Test package export did not finish.".to_owned())?
    }

    #[tauri::command]
    async fn open_signed_msix_test_report(
        folder: PathBuf,
        result: PathBuf,
    ) -> Result<service::portable_msix_test::RetainedTestReport, String> {
        tauri::async_runtime::spawn_blocking(move || {
            aiw_desktop::portable_msix_test::reopen(&folder, &result)
        })
        .await
        .map_err(|_| "Test report loading did not finish.".to_owned())?
    }

    #[tauri::command]
    async fn review_msi_replay_package(
        candidate: PathBuf,
        expected_manifest_sha256: String,
    ) -> std::result::Result<service::msi_replay_package::MsiReplayReview, String> {
        if !candidate.is_absolute() {
            return Err("Choose the MSI replay package folder.".into());
        }
        tauri::async_runtime::spawn_blocking(move || {
            service::msi_replay_package::verify_package(&candidate, &expected_manifest_sha256)
                .map(service::msi_replay_package::VerifiedMsiReplay::into_review)
                .map_err(|error| error.to_string())
        })
        .await
        .map_err(|_| "The desktop could not finish MSI package verification.".to_owned())?
    }

    #[tauri::command]
    async fn analyze_package(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        installer: String,
        product: Option<PackageApplication>,
    ) -> std::result::Result<service::packaging::SandboxPackageAnalysis, String> {
        let c = c.inner().clone();
        let id = c.begin_analysis()?;
        background_action(
            app,
            c,
            id,
            "Packaging worker panicked. Preserve evidence and partial output before retrying.",
            move || match product.unwrap_or(PackageApplication::Notepad) {
                PackageApplication::Notepad => {
                    service::packaging::analyze_notepad_sandbox_installer(Path::new(&installer))
                }
                PackageApplication::Bambu => {
                    service::packaging::analyze_bambu_installer(Path::new(&installer))
                }
            },
        )
        .await
    }
    #[tauri::command]
    async fn create_package(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        request: service::packaging::SandboxPackageRequest,
    ) -> std::result::Result<service::packaging::SandboxPackageResult, String> {
        let c = c.inner().clone();
        let id = c.begin_packaging()?;
        background_action(
            app,
            c,
            id,
            "Packaging worker panicked. Preserve evidence and partial output before retrying.",
            move || service::packaging::create_sandbox_package(&request),
        )
        .await
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    enum PackageApplication {
        Notepad,
        Bambu,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct PackageValidationInput {
        bundle_root: String,
        manifest_sha256: String,
    }
    #[tauri::command]
    // Keep the existing named IPC arguments compatible; package is an optional source.
    #[allow(clippy::too_many_arguments)]
    fn prepare_workflow(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        kind: String,
        installer: String,
        document_input: Option<String>,
        evidence: String,
        operator_identity: String,
        paired_guest_windows: Option<String>,
        package: Option<PackageValidationInput>,
    ) -> std::result::Result<(), String> {
        if !matches!(
            kind.as_str(),
            "assessment" | "interactive" | "bambu" | "msix" | "paired" | "sevenzip"
        ) {
            return Err("Unsupported workflow.".into());
        }
        if (!matches!(kind.as_str(), "paired" | "sevenzip")
            && package.is_none()
            && installer.is_empty())
            || evidence.is_empty()
            || operator_identity.trim().is_empty()
        {
            return Err(
                "Choose the supported installer, evidence folder, and operator identity.".into(),
            );
        }
        if matches!(kind.as_str(), "paired" | "sevenzip")
            && (!installer.is_empty() || document_input.is_some() || package.is_some())
        {
            return Err(
                "Fixed paired controls accept no installer, document or executable input.".into(),
            );
        }
        if kind == "interactive" && document_input.as_deref().is_none_or(str::is_empty) {
            return Err("Choose a UTF-8 text input.".into());
        }
        if !matches!(kind.as_str(), "paired" | "sevenzip") && paired_guest_windows.is_some() {
            return Err("A guest-version commitment belongs only to fixed paired controls.".into());
        }
        let expected_guest_windows = paired_guest_windows
            .as_deref()
            .map(service::paired::parse_guest_windows)
            .transpose()?;
        if kind == "sevenzip" && expected_guest_windows.is_none() {
            return Err(
                "7-Zip requires the exact guest Windows version shown in retained diagnostics."
                    .into(),
            );
        }
        let c = c.inner().clone();
        let id = c.begin()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: if kind == "sevenzip" {
                "7-Zip 26.05 baseline / AppContainer archive assessment"
            } else if kind == "paired" {
                "Fixed ordinary-user / classic AppContainer controls"
            } else if kind == "msix" {
                "Signed Notepad++ MSIX on VM107"
            } else if kind == "interactive" {
                "Interactive Notepad++ document transfer"
            } else if kind == "bambu" {
                "Fixed Bambu Studio STL-to-3MF export"
            } else {
                "Fixed Notepad++ assessment"
            }
            .into(),
        };
        spawn_work(app, c, id, move || {
            if kind == "sevenzip" {
                let result = service::sevenzip::assess_with_gate(
                    Path::new(&evidence),
                    &operator_identity,
                    expected_guest_windows.as_ref(),
                    &gate,
                )?;
                let summary=result.report.as_ref().map(service::sevenzip::summary).unwrap_or_else(|| if result.start_requested {"No verified archive comparison is available. Preserve evidence; inspect exact session status before retrying.".into()} else {"Preparation retained; explicit approval/Start was cancelled. No provider was executed.".into()});
                let summary = format!(
                    "{summary}\n\nOpen Results and choose {} to reopen or export this assessment without rerunning it.",
                    result
                        .run
                        .evidence_root
                        .join("results-selection.json")
                        .display()
                );
                let summary = match &result.operation_error {
                    Some(error) => format!(
                        "{summary}\n\nOperation stopped: {error}\nPreserve the retained evidence. Inspect this exact run's status; use recovery only when cleanup is unresolved. Do not repeat Start for this run."
                    ),
                    None => summary,
                };
                return Ok((
                    if result.report.as_ref().is_some_and(|r| {
                        r.recorded_outcome == Some(aiw_orchestrator::RunOutcome::Cancelled)
                    }) && !result.recovery_required
                    {
                        Phase::Cancelled
                    } else if result.recovery_required || result.operation_failed {
                        Phase::Failed
                    } else if result.start_requested {
                        Phase::Completed
                    } else {
                        Phase::Cancelled
                    },
                    ResultView {
                        portable_operator_mode: None,
                        live_generic_assessment: false,
                        msi_discovery: None,
                        msi_capture: None,
                        msi_installed_operator: None,
                        exe_install_capture: None,
                        exe_installed_operator: None,
                        assessment_report_run: None,
                        outcome: if result.start_requested {
                            ResultOutcome::Incomplete
                        } else {
                            ResultOutcome::NotRun
                        },
                        run_id: result.run.run_id.clone(),
                        workspace: path_text(&result.run.workspace)?,
                        evidence_root: path_text(&result.run.evidence_root)?,
                        summary: summary.clone(),
                        can_export_document: false,
                        report_markdown: summary,
                    },
                ));
            }
            if kind == "paired" {
                let result = service::paired::assess_with_gate(
                    Path::new(&evidence),
                    &operator_identity,
                    expected_guest_windows.as_ref(),
                    &gate,
                )?;
                let summary=result.report.as_ref().map(service::paired::summary).unwrap_or_else(|| if result.start_requested {"No verified paired result is available. Preserve evidence; inspect exact session status before retrying.".into()} else {"Preparation retained; explicit approval/Start was cancelled. No provider was executed.".into()});
                let summary = match &result.operation_error {
                    Some(error) => format!(
                        "{summary}\n\nOperation stopped: {error}\nPreserve the retained evidence. Inspect this exact run's status; use recovery only when cleanup is unresolved. Do not repeat Start for this run."
                    ),
                    None => summary,
                };
                return Ok((
                    if result.report.as_ref().is_some_and(|r| {
                        r.recorded_outcome == Some(aiw_orchestrator::RunOutcome::Cancelled)
                    }) && !result.recovery_required
                    {
                        Phase::Cancelled
                    } else if result.recovery_required || result.operation_failed {
                        Phase::Failed
                    } else if result.start_requested {
                        Phase::Completed
                    } else {
                        Phase::Cancelled
                    },
                    ResultView {
                        portable_operator_mode: None,
                        live_generic_assessment: false,
                        msi_discovery: None,
                        msi_capture: None,
                        msi_installed_operator: None,
                        exe_install_capture: None,
                        exe_installed_operator: None,
                        assessment_report_run: None,
                        outcome: if result.start_requested {
                            ResultOutcome::Incomplete
                        } else {
                            ResultOutcome::NotRun
                        },
                        run_id: result.run.run_id.clone(),
                        workspace: path_text(&result.run.workspace)?,
                        evidence_root: path_text(&result.run.evidence_root)?,
                        summary: summary.clone(),
                        can_export_document: false,
                        report_markdown: summary,
                    },
                ));
            }
            if kind == "msix" {
                if package.is_some() {
                    anyhow::bail!("VM MSIX requires its distinct protected file intake")
                }
                let result = service::msix::assess_with_gate(
                    Path::new(&installer),
                    Path::new(&evidence),
                    &operator_identity,
                    &gate,
                )?;
                let report = if result.execution_started {
                    Some(service::msix::read_report(
                        &result.workspace,
                        &result.run_id,
                    )?)
                } else {
                    None
                };
                let verified = report
                    .as_ref()
                    .is_some_and(|value| value["workflowVerified"] == true);
                let summary = result.summary_text().unwrap_or(result.next).to_owned();
                return Ok((
                    if result.execution_started {
                        Phase::Completed
                    } else {
                        Phase::Cancelled
                    },
                    ResultView {
                        portable_operator_mode: None,
                        live_generic_assessment: false,
                        msi_discovery: None,
                        msi_capture: None,
                        msi_installed_operator: None,
                        exe_install_capture: None,
                        exe_installed_operator: None,
                        assessment_report_run: None,
                        outcome: if verified {
                            ResultOutcome::Verified
                        } else if result.execution_started {
                            ResultOutcome::Incomplete
                        } else {
                            ResultOutcome::NotRun
                        },
                        run_id: result.run_id.clone(),
                        workspace: path_text(&result.workspace)?,
                        evidence_root: path_text(&result.evidence_root)?,
                        summary: summary.clone(),
                        can_export_document: false,
                        report_markdown: summary,
                    },
                ));
            }
            let result = if let Some(package) = package {
                if kind == "bambu" {
                    service::assess_bambu_package_with_gate(
                        Path::new(&package.bundle_root),
                        &package.manifest_sha256,
                        Path::new(&evidence),
                        &operator_identity,
                        &gate,
                    )?
                } else {
                    service::assess_package_with_gate(
                        Path::new(&package.bundle_root),
                        &package.manifest_sha256,
                        if kind == "interactive" {
                            document_input.as_deref().map(Path::new)
                        } else {
                            None
                        },
                        Path::new(&evidence),
                        &operator_identity,
                        &gate,
                    )?
                }
            } else if kind == "interactive" {
                service::launch_document_with_gate(
                    Path::new(&installer),
                    Path::new(
                        document_input
                            .as_deref()
                            .context("Missing document input")?,
                    ),
                    Path::new(&evidence),
                    &operator_identity,
                    &gate,
                    false,
                )?
            } else if kind == "bambu" {
                service::assess_bambu_with_gate(
                    Path::new(&installer),
                    Path::new(&evidence),
                    &operator_identity,
                    &gate,
                    false,
                )?
            } else {
                service::assess_with_gate(
                    Path::new(&installer),
                    Path::new(&evidence),
                    &operator_identity,
                    &gate,
                    false,
                )?
            };
            let phase = if result.execution_started {
                Phase::Completed
            } else {
                Phase::Cancelled
            };
            if result.execution_started && kind == "bambu" {
                let report = service::report_bambu(&result.workspace, &result.run_id)?;
                return Ok((
                    phase,
                    ResultView {
                        portable_operator_mode: None,
                        live_generic_assessment: false,
                        msi_discovery: None,
                        msi_capture: None,
                        msi_installed_operator: None,
                        exe_install_capture: None,
                        exe_installed_operator: None,
                        assessment_report_run: None,
                        outcome: bambu_report_outcome(&report),
                        run_id: result.run_id.clone(),
                        workspace: path_text(&result.workspace)?,
                        evidence_root: path_text(&result.evidence_root)?,
                        summary: result
                            .summary_text()
                            .unwrap_or("No verified summary is available.")
                            .into(),
                        can_export_document: false,
                        report_markdown: aiw_runner::render_bambu_run_report_markdown(&report),
                    },
                ));
            }
            let report = if result.execution_started {
                if kind == "interactive" {
                    service::report_document(&result.workspace, &result.run_id)?
                } else {
                    service::report_assessment(&result.workspace, &result.run_id)?
                }
            } else {
                return Ok((
                    phase,
                    ResultView {
                        portable_operator_mode: None,
                        live_generic_assessment: false,
                        msi_discovery: None,
                        msi_capture: None,
                        msi_installed_operator: None,
                        exe_install_capture: None,
                        exe_installed_operator: None,
                        assessment_report_run: None,
                        outcome: ResultOutcome::NotRun,
                        run_id: result.run_id.clone(),
                        workspace: path_text(&result.workspace)?,
                        evidence_root: path_text(&result.evidence_root)?,
                        summary: result.next.into(),
                        can_export_document: false,
                        report_markdown: String::new(),
                    },
                ));
            };
            let can_export = export_eligible(&report);
            Ok((
                phase,
                ResultView {
                    portable_operator_mode: None,
                    live_generic_assessment: false,
                    msi_discovery: None,
                    msi_capture: None,
                    msi_installed_operator: None,
                    exe_install_capture: None,
                    exe_installed_operator: None,
                    assessment_report_run: None,
                    outcome: report_outcome(&report),
                    run_id: result.run_id.clone(),
                    workspace: path_text(&result.workspace)?,
                    evidence_root: path_text(&result.evidence_root)?,
                    summary: result
                        .summary_text()
                        .unwrap_or("No verified summary is available.")
                        .into(),
                    can_export_document: can_export,
                    report_markdown: report.to_markdown(),
                },
            ))
        });
        Ok(())
    }
    fn export_eligible(report: &aiw_runner::WsbMsiRunReport) -> bool {
        matches!(report, aiw_runner::WsbMsiRunReport::InteractiveSession(r) if r.recorded_cleanup_verified && r.document_transfer.is_some())
    }
    fn report_outcome(report: &aiw_runner::WsbMsiRunReport) -> ResultOutcome {
        match report {
            aiw_runner::WsbMsiRunReport::CompletedAssessment(r)
                if r.recorded_cleanup_verified
                    && r.administrator_function_results()
                        .iter()
                        .all(|(_, v)| *v == Some(true)) =>
            {
                ResultOutcome::Verified
            }
            aiw_runner::WsbMsiRunReport::InteractiveSession(r)
                if r.recorded_cleanup_verified && r.document_transfer.is_some() =>
            {
                ResultOutcome::Verified
            }
            _ => ResultOutcome::Incomplete,
        }
    }
    fn bambu_report_outcome(report: &aiw_runner::WsbBambuRunReport) -> ResultOutcome {
        if report.verified_workflow_completed() {
            ResultOutcome::Verified
        } else {
            ResultOutcome::Incomplete
        }
    }
    #[tauri::command]
    fn submit_approval(
        c: State<'_, Controller>,
        workflow_id: String,
        challenge_id: String,
        confirmation: String,
    ) -> std::result::Result<(), String> {
        c.approve(&workflow_id, &challenge_id, &confirmation)
    }
    #[tauri::command]
    fn start_approved_workflow(
        c: State<'_, Controller>,
        workflow_id: String,
        challenge_id: String,
    ) -> std::result::Result<(), String> {
        c.start(&workflow_id, &challenge_id)
    }
    #[tauri::command]
    fn cancel_pending(
        c: State<'_, Controller>,
        workflow_id: String,
    ) -> std::result::Result<(), String> {
        c.cancel(&workflow_id)
    }
    #[tauri::command]
    async fn cancel_application_assessment(
        c: State<'_, Controller>,
        workflow_id: String,
    ) -> std::result::Result<(), String> {
        let controller = c.inner().clone();
        tauri::async_runtime::spawn_blocking(move || {
            controller.cancel_application_assessment(&workflow_id)
        })
        .await
        .map_err(|_| "The desktop could not finish recording cancellation.".to_owned())?
    }

    #[tauri::command]
    fn cancel_paired_workflow(
        c: State<'_, Controller>,
        workflow_id: String,
    ) -> std::result::Result<(), String> {
        let context = c.claim_paired_cancel(&workflow_id)?;
        let result = (|| -> Result<()> {
            if serde_json::from_str::<serde_json::Value>(&context)?["schemaVersion"]
                == "aiw.dev/sevenzip-workflow-run/v0alpha1"
            {
                return service::sevenzip::request_cancellation(&serde_json::from_str(&context)?);
            }
            let run: service::paired::PairedRun = serde_json::from_str(&context)?;
            service::paired::request_cancellation(&run)
        })();
        if let Err(error) = result {
            c.paired_cancel_failed(&workflow_id);
            return Err(error.to_string());
        }
        c.progress(
            &workflow_id,
            "Cancellation recorded. The leased runner is cleaning only this exact owned session.",
        );
        Ok(())
    }
    #[tauri::command]
    fn recover_paired_workflow(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        workflow_id: String,
    ) -> std::result::Result<(), String> {
        let context = c.claim_paired_recovery(&workflow_id)?;
        let controller = c.inner().clone();
        let id = workflow_id.clone();
        spawn_work(app, controller.clone(), workflow_id, move || {
            if serde_json::from_str::<serde_json::Value>(&context)?["schemaVersion"]
                == "aiw.dev/sevenzip-workflow-run/v0alpha1"
            {
                let run: service::sevenzip::SevenZipRun = serde_json::from_str(&context)?;
                let needed = service::sevenzip::needs_recovery(&run)?;
                let operation = if needed {
                    service::sevenzip::recover_owned(&run).map(|_| ())
                } else {
                    Ok(())
                };
                let unresolved = service::sevenzip::needs_recovery(&run).unwrap_or(true);
                controller.settle_paired(&id, &run.plan_sha256, unresolved);
                operation?;
                let summary=service::sevenzip::report(&run).as_ref().map(service::sevenzip::summary).unwrap_or_else(|_|if needed { "Exact recovery completed; no assessment was replayed. Inspect Results for retained evidence.".into() } else { "Retained status requires no recovery; no provider was acquired and no assessment was replayed. Inspect Results for retained evidence.".into() });
                return Ok((
                    Phase::Completed,
                    ResultView {
                        portable_operator_mode: None,
                        live_generic_assessment: false,
                        msi_discovery: None,
                        msi_capture: None,
                        msi_installed_operator: None,
                        exe_install_capture: None,
                        exe_installed_operator: None,
                        assessment_report_run: None,
                        outcome: ResultOutcome::Incomplete,
                        run_id: run.run_id.clone(),
                        workspace: path_text(&run.workspace)?,
                        evidence_root: path_text(&run.evidence_root)?,
                        summary: summary.clone(),
                        can_export_document: false,
                        report_markdown: summary,
                    },
                ));
            }
            let run: service::paired::PairedRun = serde_json::from_str(&context)?;
            let needed = service::paired::needs_recovery(&run)?;
            let operation = if needed {
                service::paired::recover_owned(&run).map(|_| ())
            } else {
                Ok(())
            };
            let unresolved = service::paired::needs_recovery(&run).unwrap_or(true);
            controller.settle_paired(&id, &run.plan_sha256, unresolved);
            operation?;
            let summary=service::paired::report(&run).as_ref().map(service::paired::summary).unwrap_or_else(|_|if needed { "Exact recovery completed; no assessment was replayed. Inspect Results for retained evidence.".into() } else { "Retained status requires no recovery; no provider was acquired and no assessment was replayed. Inspect Results for retained evidence.".into() });
            Ok((
                Phase::Completed,
                ResultView {
                    portable_operator_mode: None,
                    live_generic_assessment: false,
                    msi_discovery: None,
                    msi_capture: None,
                    msi_installed_operator: None,
                    exe_install_capture: None,
                    exe_installed_operator: None,
                    assessment_report_run: None,
                    outcome: ResultOutcome::Incomplete,
                    run_id: run.run_id.clone(),
                    workspace: path_text(&run.workspace)?,
                    evidence_root: path_text(&run.evidence_root)?,
                    summary: summary.clone(),
                    can_export_document: false,
                    report_markdown: summary,
                },
            ))
        });
        Ok(())
    }
    #[tauri::command]
    fn export_document(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        destination: String,
    ) -> std::result::Result<(), String> {
        if destination.is_empty() {
            return Err("Choose a new destination first.".into());
        }
        let c = c.inner().clone();
        let (id, mut result) = c.begin_export()?;
        // Destination rejection retains the verified result; every export re-verifies evidence.
        std::thread::spawn(move || {
            let export = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                service::export_document(
                    Path::new(&result.workspace),
                    &result.run_id,
                    Path::new(&destination),
                )
            }));
            let error = match export {
                Ok(Ok(_)) => {
                    result.summary.push_str(&format!(
                        "\nDocument exported to {destination}. No existing file was overwritten."
                    ));
                    None
                }
                Ok(Err(e)) => {
                    let error = public_error(e);
                    if error.code != "AIW_WSB_EXPORT_DESTINATION_REJECTED" {
                        result.can_export_document = false;
                        result.outcome = ResultOutcome::Incomplete;
                        result.summary.push_str("\nExport re-verification failed. Preserve the evidence and any destination file; no current export is available.");
                    }
                    Some(error)
                }
                Err(_) => {
                    result.can_export_document = false;
                    Some(public_error(anyhow::anyhow!(
                        "Export worker panicked. Preserve any destination file before retrying."
                    )))
                }
            };
            let closing = c.finish(&id, Phase::Completed, Some(result), error);
            if closing && let Some(w) = app.get_webview_window("main") {
                let _ = w.destroy();
            }
        });
        Ok(())
    }
    #[tauri::command]
    fn recover_msix_worker(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        workspace: String,
        run_id: String,
    ) -> std::result::Result<(), String> {
        let c = c.inner().clone();
        let id = c.begin_recovery()?;
        let gate = GuiGate {
            controller: c.clone(),
            id: id.clone(),
            workflow_name: "VM107 recovery".into(),
        };
        spawn_work(app, c, id, move || {
            let report = service::msix::recover(Path::new(&workspace), &run_id, &gate)?;
            let summary = report["summary"]
                .as_str()
                .unwrap_or("VM107 recovery retained")
                .to_owned();
            Ok((
                Phase::Completed,
                ResultView {
                    portable_operator_mode: None,
                    live_generic_assessment: false,
                    msi_discovery: None,
                    msi_capture: None,
                    msi_installed_operator: None,
                    exe_install_capture: None,
                    exe_installed_operator: None,
                    assessment_report_run: None,
                    outcome: ResultOutcome::Incomplete,
                    run_id,
                    workspace,
                    evidence_root: "Original retained run".into(),
                    summary: summary.clone(),
                    can_export_document: false,
                    report_markdown: summary,
                },
            ))
        });
        Ok(())
    }
    #[tauri::command]
    fn load_retained_report(
        app: tauri::AppHandle,
        c: State<'_, Controller>,
        kind: String,
        workspace: String,
        run_id: String,
    ) -> std::result::Result<(), String> {
        if !matches!(
            kind.as_str(),
            "genericAssessment"
                | "assessment"
                | "interactive"
                | "bambu"
                | "msix"
                | "paired"
                | "sevenzip"
        ) || workspace.is_empty()
            || run_id.is_empty()
        {
            return Err("Select a retained workflow kind, workspace, and run ID.".into());
        }
        let c = c.inner().clone();
        let id = c.begin()?;
        let paired_controller = c.clone();
        let paired_id = id.clone();
        spawn_work(app, c, id, move || {
            if kind == "genericAssessment" {
                if let Some(result) =
                    aiw_desktop::application_assessment::load_portable_operator_result(
                        Path::new(&workspace),
                        &run_id,
                    )?
                {
                    return Ok(result);
                }
                let (run, report) =
                    aiw_desktop::retained_assessments::load_report(Path::new(&workspace), &run_id)
                        .map_err(anyhow::Error::msg)?;
                let (outcome, summary) = if report.has_verified_workflow() {
                    (
                        ResultOutcome::Verified,
                        "The declared workflow and recorded cleanup were verified. Review the coverage gaps in the report.",
                    )
                } else {
                    (
                        ResultOutcome::Incomplete,
                        "Review the recorded workflow state, cleanup and coverage gaps.",
                    )
                };
                let evidence_root = path_text(&run.evidence_root)?;
                return Ok((
                    Phase::Completed,
                    ResultView {
                        portable_operator_mode: None,
                        live_generic_assessment: false,
                        msi_discovery: None,
                        msi_capture: None,
                        msi_installed_operator: None,
                        exe_install_capture: None,
                        exe_installed_operator: None,
                        assessment_report_run: Some(run),
                        outcome,
                        run_id,
                        workspace,
                        evidence_root,
                        summary: summary.into(),
                        can_export_document: false,
                        report_markdown: serde_json::to_string_pretty(&report)?,
                    },
                ));
            }
            if kind == "sevenzip" {
                let run = service::sevenzip::open_retained(Path::new(&workspace), &run_id)?;
                paired_controller
                    .register_paired(&paired_id, &run.plan_sha256, serde_json::to_string(&run)?)
                    .map_err(anyhow::Error::msg)?;
                paired_controller.settle_paired(
                    &paired_id,
                    &run.plan_sha256,
                    service::sevenzip::native_recovery_required(&run).unwrap_or(true),
                );
                let report = service::sevenzip::report(&run)?;
                let summary = service::sevenzip::summary(&report);
                return Ok((
                    Phase::Completed,
                    ResultView {
                        portable_operator_mode: None,
                        live_generic_assessment: false,
                        msi_discovery: None,
                        msi_capture: None,
                        msi_installed_operator: None,
                        exe_install_capture: None,
                        exe_installed_operator: None,
                        assessment_report_run: None,
                        outcome: ResultOutcome::Incomplete,
                        run_id,
                        workspace,
                        evidence_root: path_text(&run.evidence_root)?,
                        summary: summary.clone(),
                        can_export_document: false,
                        report_markdown: summary,
                    },
                ));
            }
            if kind == "paired" {
                let run = service::paired::open_retained(Path::new(&workspace), &run_id)?;
                paired_controller
                    .register_paired(&paired_id, &run.plan_sha256, serde_json::to_string(&run)?)
                    .map_err(anyhow::Error::msg)?;
                paired_controller.settle_paired(
                    &paired_id,
                    &run.plan_sha256,
                    service::paired::native_recovery_required(&run).unwrap_or(true),
                );
                let report = service::paired::report(&run)?;
                let summary = service::paired::summary(&report);
                return Ok((
                    Phase::Completed,
                    ResultView {
                        portable_operator_mode: None,
                        live_generic_assessment: false,
                        msi_discovery: None,
                        msi_capture: None,
                        msi_installed_operator: None,
                        exe_install_capture: None,
                        exe_installed_operator: None,
                        assessment_report_run: None,
                        outcome: ResultOutcome::Incomplete,
                        run_id,
                        workspace,
                        evidence_root: path_text(&run.evidence_root)?,
                        summary: summary.clone(),
                        can_export_document: false,
                        report_markdown: summary,
                    },
                ));
            }
            if kind == "msix" {
                let report = service::msix::read_report(Path::new(&workspace), &run_id)?;
                let summary = report["summary"]
                    .as_str()
                    .unwrap_or("Retained MSIX report")
                    .to_owned();
                return Ok((
                    Phase::Completed,
                    ResultView {
                        portable_operator_mode: None,
                        live_generic_assessment: false,
                        msi_discovery: None,
                        msi_capture: None,
                        msi_installed_operator: None,
                        exe_install_capture: None,
                        exe_installed_operator: None,
                        assessment_report_run: None,
                        outcome: if report["workflowVerified"] == true {
                            ResultOutcome::Verified
                        } else {
                            ResultOutcome::Incomplete
                        },
                        run_id,
                        workspace,
                        evidence_root: "Recorded in the protected run".into(),
                        summary: summary.clone(),
                        can_export_document: false,
                        report_markdown: summary,
                    },
                ));
            }
            if kind == "bambu" {
                let report = service::report_bambu(Path::new(&workspace), &run_id)?;
                return Ok((Phase::Completed, ResultView {
                    portable_operator_mode: None,
                    live_generic_assessment: false,
                    msi_discovery: None, msi_capture: None, msi_installed_operator: None, exe_install_capture: None, exe_installed_operator: None,
                    assessment_report_run: None,
                    outcome: bambu_report_outcome(&report),
                    run_id,
                    evidence_root: "Not recorded by this retained-report selection".into(),
                    workspace,
                    summary: "Retained Bambu report reverified. Loading did not start or recover Sandbox. Read the verified function, artifact, and cleanup results below.".into(),
                    can_export_document: false,
                    report_markdown: aiw_runner::render_bambu_run_report_markdown(&report),
                }));
            }
            let report = if kind == "interactive" {
                service::report_document(Path::new(&workspace), &run_id)?
            } else {
                service::report_assessment(Path::new(&workspace), &run_id)?
            };
            let markdown = report.to_markdown();
            Ok((Phase::Completed, ResultView { portable_operator_mode: None, live_generic_assessment: false, msi_discovery: None, msi_capture: None, msi_installed_operator: None, exe_install_capture: None, exe_installed_operator: None, assessment_report_run: None, outcome: report_outcome(&report), run_id, evidence_root: "Not recorded by this retained-report selection".into(), workspace, summary: "Retained report reverified. Loading did not start or recover Sandbox. Read the verified function and cleanup results below.".into(), can_export_document: export_eligible(&report), report_markdown: markdown }))
        });
        Ok(())
    }
    pub fn run() -> Result<()> {
        let parent =
            PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is unavailable")?)
                .join("AppIsolationWorkbench")
                .join("Evidence");
        std::fs::create_dir_all(&parent)?;
        let c = Controller::new(path_text(&parent)?);
        tauri::Builder::default()
            .manage(c)
            .manage(std::sync::Arc::new(
                aiw_desktop::results::ResultsStore::default(),
            ))
            .plugin(tauri_plugin_dialog::init())
            .invoke_handler(tauri::generate_handler![
                open_results,
                export_results,
                export_generic_assessment_report,
                get_state,
                choose_input,
                inspect_portable_executables,
                save_basic_portable_check,
                preview_application_assessment,
                export_portable_replay,
                export_operator_packaging_source,
                export_direct_packaging_source,
                prepare_application_assessment,
                prepare_portable_operator_session,
                repeat_portable_operator,
                compare_retained_assessments,
                load_reviewed_msi_session,
                load_msi_install_discovery,
                export_reviewed_msi_package,
                prepare_portable_replay,
                prepare_msi_replay,
                prepare_new_msi,
                prepare_reviewed_msi_launch,
                prepare_exe_install_capture,
                prepare_discovered_exe_capture,
                prepare_installed_exe_operator,
                prepare_installed_current_user_msi_operator,
                load_installed_current_user_msi_operator,
                load_exe_install_capture,
                export_exe_install_capture,
                prepare_reviewed_msi_capture,
                verify_bundled_guest_agent,
                load_generic_installer_report,
                load_msi_capture,
                export_msi_capture,
                review_replay_packages,
                review_portable_msix,
                build_portable_msix,
                save_portable_msix_receipts,
                load_portable_msix_receipts,
                verify_signed_portable_msix,
                export_signed_msix_test,
                open_signed_msix_test_report,
                review_msi_replay_package,
                analyze_package,
                create_package,
                prepare_workflow,
                submit_approval,
                start_approved_workflow,
                cancel_pending,
                cancel_application_assessment,
                cancel_paired_workflow,
                recover_paired_workflow,
                export_document,
                load_retained_report,
                recover_msix_worker
            ])
            .setup(|app| {
                tauri::WebviewWindowBuilder::new(
                    app,
                    "main",
                    tauri::WebviewUrl::App("index.html".into()),
                )
                .title("Application Isolation Workbench — Development preview")
                .inner_size(1080.0, 820.0)
                .min_inner_size(760.0, 600.0)
                .devtools(false)
                .on_navigation(|url| {
                    url.port().is_none()
                        && ((url.scheme() == "tauri" && url.host_str() == Some("localhost"))
                            || (url.scheme() == "http"
                                && url.host_str() == Some("tauri.localhost")))
                })
                .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
                .build()?;
                Ok(())
            })
            .on_window_event(|window, event| {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event
                    && !window.state::<Controller>().request_close()
                {
                    api.prevent_close();
                }
            })
            .run(tauri::generate_context!())
            .context("Desktop application failed")?;
        Ok(())
    }
}

#[cfg(windows)]
fn main() {
    if let Err(error) = desktop::run() {
        let mut message = format!("Application Isolation Workbench could not start.\n\n{error:#}");
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let folder = std::path::PathBuf::from(local)
                .join("AppIsolationWorkbench")
                .join("Diagnostics");
            if std::fs::create_dir_all(&folder).is_ok() {
                let file = folder.join(format!("startup-{}.txt", uuid::Uuid::new_v4()));
                if std::fs::write(&file, &message).is_ok() {
                    message.push_str(&format!("\n\nDiagnostics: {}", file.display()));
                }
            }
        }
        let text: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
        let title: Vec<u16> = "Application Isolation Workbench"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // Startup can fail before there is a WebView or IPC surface to display diagnostics.
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                windows_sys::Win32::UI::WindowsAndMessaging::MB_OK
                    | windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONERROR,
            );
        }
        std::process::exit(1);
    }
}
