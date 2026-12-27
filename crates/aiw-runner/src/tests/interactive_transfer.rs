use super::*;
use aiw_provider_wsb::{
    CompiledMsiScenario, ImportedMsiDocumentTransferResult, ImportedMsiScenarioResult,
    MAX_INTERACTIVE_DOCUMENT_BYTES, compile_notepad_plus_plus_msi_scenario,
    compile_notepad_plus_plus_msi_scenario_with_document,
};

fn transfer_result(start: &WsbGoldenProbeStart, bytes: &[u8]) -> ImportedMsiScenarioResult {
    let request = msi_request_for(start);
    let input = request.scenario.interactive_document.as_ref().unwrap();
    ImportedMsiScenarioResult::succeeded_with_document_transfer(
        &request,
        0,
        42,
        0,
        Some(ImportedMsiDocumentTransferResult {
            input_sha256: input.input_sha256.clone(),
            input_size_bytes: input.input_size_bytes,
            output_sha256: hex::encode(Sha256::digest(bytes)),
            output_size_bytes: bytes.len() as u64,
        }),
    )
    .unwrap()
}

fn transfer_process(
    start: &WsbGoldenProbeStart,
    result: ImportedMsiScenarioResult,
    bytes: Option<Vec<u8>>,
    protected_document: bool,
) -> FakeProcess {
    let writer_start = start.clone();
    successful_msi_process(start, result.clone()).with_start_action(Box::new(move || {
        write_msi_completion(
            &writer_start,
            result,
            false,
            RegistryFixture::Missing,
            ProductRegistrationFixture::Missing,
            bytes.as_deref().map(|bytes| (bytes, protected_document)),
        );
    }))
}

fn interactive_markdown(report: &WsbMsiRunReport, expected_schema: &str) -> String {
    let WsbMsiRunReport::InteractiveSession(session) = report else {
        panic!("expected interactive report")
    };
    assert_eq!(session.schema_version, expected_schema);
    let markdown = report.to_markdown();
    assert_eq!(
        markdown.lines().next(),
        Some("# Interactive MSI Sandbox session")
    );
    assert!(markdown.contains(&format!("Run: {}\n", session.run_id)));
    assert!(markdown.contains(&format!(
        "exited normally within the {} second limit after window readiness",
        session.session_limit_seconds
    )));
    assert!(markdown.contains("Recorded exact-session cleanup verified: true."));
    assert!(markdown.contains("Application PID: 42; elevated: false; integrity RID: 8192."));
    for (label, hash) in [
        ("Installer", &session.scenario.installer_sha256),
        ("Scenario", &session.scenario.scenario_sha256),
        ("Receipt", &session.receipt_sha256),
    ] {
        assert!(markdown.contains(&format!("{label} SHA-256: `{hash}`\n")));
    }
    markdown
}

#[test]
fn reviewed_msi_operator_session_markdown_preserves_scratch_only_coverage() {
    use aiw_provider_wsb::{
        ImportedMsiApplicationToken, ImportedMsiGuestRequest, ImportedMsiRuntimeContext,
        MSI_ENTRY_POINT_SELECTION_VERSION, MsiInstallDiscovery, MsiLaunchCandidate,
        MsiMachineProductState, MsiReviewedEntryPoint, StandardUserRuntimeContext,
        compile_reviewed_msi_launch,
    };
    let mut project: Project = serde_yaml::from_str(include_str!(
        "../../../../examples/notepad-plus-plus-msi.aiw.yaml"
    ))
    .unwrap();
    let aiw_schema::ApplicationSource::Msi(source) = &mut project.application else {
        panic!("expected MSI project")
    };
    let code = "{A1234567-89AB-CDEF-0123-456789ABCDEF}";
    let candidate = MsiLaunchCandidate {
        component_code: code.into(),
        relative_path: r"Vendor\Tool.exe".into(),
        size_bytes: 1024,
        sha256: "a".repeat(64),
    };
    source.entry_points[0].path = candidate.relative_path.clone();
    let installer_sha256 = source.sha256.clone();
    let scenario = &mut project.scenarios[0];
    let aiw_schema::ScenarioStep::WaitForProcess { image, .. } = &mut scenario.steps[2] else {
        panic!("expected wait for application process")
    };
    *image = "Tool.exe".into();
    scenario.steps[3] = aiw_schema::ScenarioStep::WaitForUserClose {
        timeout_seconds: 90,
    };
    let run_id = "reviewed-session";
    let reviewed = MsiReviewedEntryPoint {
        schema_version: MSI_ENTRY_POINT_SELECTION_VERSION.into(),
        source_run_id: "install-only".into(),
        source_receipt_sha256: "b".repeat(64),
        source_evidence_root_hash: "c".repeat(64),
        source_project_revision_sha256: "d".repeat(64),
        installer_sha256: installer_sha256.clone(),
        product_code: code.into(),
        candidate: candidate.clone(),
    };
    let compiled =
        compile_reviewed_msi_launch(&project, "install-launch-close", run_id, &reviewed).unwrap();
    assert!(compiled.is_reviewed_operator_session());
    let session_limit_seconds = compiled.interactive_session_seconds.unwrap();
    let request = ImportedMsiGuestRequest::new(
        run_id,
        deterministic_sandbox_id(run_id),
        "e".repeat(64),
        "f".repeat(64),
        compiled,
        installer_sha256,
        2048,
        "1".repeat(64),
    )
    .unwrap();
    let scenario = ImportedMsiScenarioResult::reviewed_launch(
        &request,
        MsiInstallDiscovery {
            product_code: code.into(),
            before_install: MsiMachineProductState::NotRegistered,
            after_install: MsiMachineProductState::Installed,
            candidates: vec![candidate],
            candidate_scan_complete: true,
            reported_executable_outside_launch_root: false,
            current_user: None,
        },
        42,
        0,
        false,
    )
    .unwrap();
    let application_token = ImportedMsiApplicationToken::new(
        &request,
        &scenario,
        serde_json::from_value(serde_json::json!({
            "schemaVersion": "aiw.dev/token-evidence/v0alpha1",
            "processId": 42, "tokenType": "primary", "isAppContainer": false,
            "userSid": "S-1-5-21-1-2-3-1001",
            "integrity": {"sid": "S-1-16-8192", "rid": 8192, "level": "medium"},
            "elevationType": "default", "isElevated": false,
            "capabilities": [], "restrictedSidCount": 0
        }))
        .unwrap(),
    )
    .unwrap();
    let standard_user_context = ImportedMsiRuntimeContext::new(
        &request,
        &scenario,
        &application_token,
        StandardUserRuntimeContext {
            user_sid: application_token.token.user_sid.clone(),
            profile_path: r"C:\Users\AiwStandardUser".into(),
            roaming_app_data: r"C:\Users\AiwStandardUser\AppData\Roaming".into(),
            local_app_data: r"C:\Users\AiwStandardUser\AppData\Local".into(),
            administrators_enabled: false,
        },
    )
    .unwrap();
    let report = WsbMsiRunReport::InteractiveSession(Box::new(crate::WsbMsiInteractiveReport {
        schema_version: "aiw.dev/wsb-msi-interactive-report/v0alpha1".into(),
        run_id: run_id.into(),
        session_limit_seconds,
        recorded_cleanup_verified: true,
        receipt_sha256: "2".repeat(64),
        evidence_root_hash: "3".repeat(64),
        scenario,
        application_token,
        standard_user_context,
        document_transfer: None,
    }));
    let markdown = interactive_markdown(&report, "aiw.dev/wsb-msi-interactive-report/v0alpha1");
    assert!(markdown.contains("No document workflow or human interaction is verified."));
    assert!(markdown.contains(
        "Scratch data is discarded with the worker; no host document transfer was requested."
    ));
    assert!(!markdown.contains("Notepad++"));
}

#[test]
fn transfer_execution_rejects_contradictory_output_after_cleanup() {
    // Each receipt hashes its actual artifact correctly. Cross-artifact binding
    // and the text policy must still reject these otherwise valid completions.
    for case in ["hash", "size", "utf8", "nul", "missing", "input"] {
        let (_root, layout, start, readiness) = setup_msi_profile(Some(b"approved input"));
        let bytes = match case {
            "utf8" => vec![0xff],
            "nul" => b"edited\0text".to_vec(),
            _ => b"edited text".to_vec(),
        };
        let mut result = transfer_result(&start, &bytes);
        let transfer = result.document_transfer.as_mut().unwrap();
        match case {
            "hash" => transfer.output_sha256 = "f".repeat(64),
            "size" => transfer.output_size_bytes += 1,
            "input" => transfer.input_sha256 = "e".repeat(64),
            _ => {}
        }
        let fake = transfer_process(&start, result, (case != "missing").then_some(bytes), false);
        let error =
            execute_wsb_golden_probe(&start, &readiness, &layout, &fake, &TestLease::default())
                .unwrap_err();
        assert!(
            matches!(&error, RunnerError::Receipt(detail) if match case {
                "hash" | "size" | "utf8" | "nul" => detail.contains("bounded UTF-8 artifact"),
                "input" => detail.contains("not bound to the approved request"),
                "missing" => !detail.contains("media type"),
                _ => false,
            }),
            "{case}: {error:?}"
        );
        let terminal = layout.read_result().unwrap();
        assert_eq!(terminal.outcome, RunOutcome::Failed, "{case}");
        assert!(terminal.evidence_root.is_none(), "{case}");
        assert!(terminal.cleanup_complete, "{case}");
        assert_eq!(
            observe_wsb_session_status(&layout).unwrap().status,
            WsbSessionDisposition::Clean
        );
        assert!(!request_path(&start).exists());
    }
}

// Exercise native workspace identity and retained reporting without acquiring a
// provider or running an installer. Readiness and worker results are synthetic;
// the preparation builder, journal, artifact verifier and host export are real.
#[test]
fn protected_transfer_preparation_completion_report_and_export() {
    use aiw_windows_platform::HeldRunWorkspace;
    let (fixture, old_layout, mut start, mut readiness) =
        setup_msi_profile(Some(b"approved input"));
    start.provider.version = Some("0.8.107.0".into());
    readiness.provider_binary = Some(start.provider.clone());
    drop(old_layout);
    let project: Project = serde_yaml::from_slice(&fs::read(&start.project_path).unwrap()).unwrap();
    let workspace = HeldRunWorkspace::create(&fixture.0, "w1-run").unwrap();
    let stage = |leaf: &str, bytes: &[u8]| {
        let mut file = workspace.create_tools_file_new(leaf).unwrap().into_file();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let file = workspace.reopen_tools_file_readonly(leaf).unwrap();
        (identity(file.final_path()), file.identity().clone())
    };
    let (agent, _) = stage("aiw-guest-agent.exe", b"deterministic guest fixture");
    let msi = start.msi.as_mut().unwrap();
    let payload = fs::read(&msi.staged_payload.canonical_path).unwrap();
    (msi.staged_payload, msi.staged_identity) = stage("application.msi", &payload);
    let (staged_payload, staged_identity) = stage("document-input.txt", b"approved input");
    msi.staged_document = Some(WsbMsiDocument {
        staged_payload,
        staged_identity,
    });
    let prepared = build_wsb_msi_preparation(
        "w1-run",
        &project,
        &readiness,
        workspace.evidence(),
        &agent,
        "fixture-time",
        msi.clone(),
    )
    .unwrap();
    for (leaf, bytes) in [
        ("plan.json", serde_json::to_vec(&prepared.run_plan).unwrap()),
        (
            "wsb-plan.json",
            serde_json::to_vec(&prepared.wsb_plan).unwrap(),
        ),
        (
            "preparation.json",
            serde_json::to_vec(&prepared.receipt).unwrap(),
        ),
    ] {
        let mut file = workspace.create_root_file_new(leaf).unwrap().into_file();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
    }
    start.run_root = prepared.wsb_plan.workspace_root.clone();
    start.workspace = workspace.evidence().clone();
    start.workspace_identity_sha256 = prepared.receipt.workspace_identity_sha256.clone();
    start.wsb_plan = prepared.wsb_plan.clone();
    start.guest_agent = agent;
    let layout = RunLayout::new(workspace.root_path(), "w1-run").unwrap();
    let import = aiw_orchestrator::WsbPlanningImportReceipt {
        schema_version: aiw_orchestrator::WSB_MSI_PLANNING_IMPORT_RECEIPT_SCHEMA_VERSION.into(),
        run_id: "w1-run".into(),
        imported_at: "fixture-time".into(),
        status: aiw_orchestrator::WsbPlanningImportStatus::PendingApproval,
        project_revision_sha256: prepared.receipt.project_revision_sha256.clone(),
        workspace_root: start.workspace.root.final_path.clone(),
        workspace_identity_sha256: start.workspace_identity_sha256.clone(),
        preparation_receipt_sha256: canonical_hash(&prepared.receipt).unwrap(),
        run_plan_sha256: prepared.run_plan.hash().unwrap(),
        windows_sandbox_plan_sha256: canonical_hash(&prepared.wsb_plan).unwrap(),
        guest_agent_sha256: start.guest_agent.sha256.clone(),
        provider_sha256: start.provider.sha256.clone(),
        run_root: start.workspace.root.final_path.clone(),
        journal_sequence: 1,
        approval_present: false,
        provider_acquired: false,
        provider_mutated: false,
    };
    layout
        .create_or_verify_pending_wsb_import_bound(&workspace, &prepared.run_plan, &import)
        .unwrap();
    layout
        .write_approval(
            &ApprovalRecord::for_plan(&prepared.run_plan, "fixture", "fixture-time").unwrap(),
        )
        .unwrap();
    let output = "edited text: café\r\n".as_bytes();
    // Reproduce two attempts within the same Windows clock tick.
    let mut diagnostics = crate::create_provider_diagnostics_at(&workspace, "w1-run", 42).unwrap();
    diagnostics
        .write_all(b"{\"event\":\"test-observation\"}\n")
        .unwrap();
    diagnostics.sync_all().unwrap();
    drop(diagnostics);
    drop(crate::create_provider_diagnostics_at(&workspace, "w1-run", 42).unwrap());
    let traces: Vec<_> = std::fs::read_dir(layout.run_dir())
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("provider-diagnostics-")
        })
        .collect();
    assert_eq!(traces.len(), 2);
    assert!(
        traces
            .iter()
            .any(|entry| std::fs::read(entry.path()).unwrap()
                == b"{\"event\":\"test-observation\"}\n")
    );
    let result = transfer_result(&start, output);
    // Guest output need not carry the protected ACL of host control files.
    // Export must verify ordinary artifact bytes while retaining workspace holds.
    let fake = transfer_process(&start, result, Some(output.to_vec()), false);
    let execution = crate::execute_wsb_golden_probe(
        &start,
        &readiness,
        &layout,
        &fake,
        &TestLease::default(),
        &workspace,
    )
    .unwrap();
    let root = workspace.root_path().to_owned();
    drop(workspace);

    let report =
        report_windows_sandbox_msi_run(&root, "w1-run", &project, &start.guest_agent.sha256)
            .unwrap();
    let markdown = interactive_markdown(&report, "aiw.dev/wsb-msi-interactive-report/v0alpha2");
    assert!(markdown.contains("The bounded UTF-8 document transfer is verified."));
    assert!(markdown.contains(&format!(
        "Input 14 bytes (`{}`); output {} bytes (`{}`).",
        hex::encode(Sha256::digest(b"approved input")),
        output.len(),
        hex::encode(Sha256::digest(output))
    )));
    assert!(markdown.contains("explicit export of the receipt-bound artifact"));
    let WsbMsiRunReport::InteractiveSession(interactive) = report else {
        panic!("expected interactive report")
    };
    assert_eq!(interactive.receipt_sha256, execution.receipt_sha256);
    let before = layout.completed_snapshot().unwrap();
    let error = report_windows_sandbox_reviewed_msi_operator_session(
        &root,
        "w1-run",
        &project,
        &start.guest_agent.sha256,
    )
    .unwrap_err();
    assert!(matches!(error, RunnerError::Receipt(message)
        if message == "run does not use a reviewed MSI operator session"));
    assert_eq!(layout.completed_snapshot().unwrap(), before);
    assert!(
        report_windows_sandbox_msi(&root, "w1-run", &project, &start.guest_agent.sha256).is_err()
    );

    // Build the portable scratch recipe independently of the prepared transfer.
    let bundle = fixture.0.join("bundle");
    fs::create_dir(&bundle).unwrap();
    let bundled = compile_notepad_plus_plus_msi_scenario(&project, "install-launch-close").unwrap();
    let project_bytes =
        aiw_evidence::canonical_json_bytes(&serde_json::to_value(&project).unwrap()).unwrap();
    let manifest = crate::SandboxBundleManifest {
        schema_version: crate::SANDBOX_BUNDLE_MANIFEST_SCHEMA_VERSION.into(),
        profile: bundled.profile.clone(),
        runtime: "windowsSandbox".into(),
        data_contract: "ephemeralInteractiveScratch".into(),
        scenario_id: bundled.scenario_id.clone(),
        scenario_sha256: canonical_hash(&bundled).unwrap(),
        project_sha256: hex::encode(Sha256::digest(&project_bytes)),
        source_import_receipt_sha256: start.msi.as_ref().unwrap().import_receipt_sha256.clone(),
        source_download_metadata_policy: None,
        application_sha256: bundled.application_sha256.clone(),
        application_size_bytes: payload.len() as u64,
    };
    fs::write(bundle.join("project.aiw"), project_bytes).unwrap();
    fs::write(bundle.join("app.msi"), payload).unwrap();
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let manifest_hash = hex::encode(Sha256::digest(&manifest_bytes));
    fs::write(bundle.join("manifest.aiw"), manifest_bytes).unwrap();
    let imported = crate::SandboxBundleImport {
        verification: crate::SandboxBundleVerification {
            manifest_sha256: manifest_hash.clone(),
            manifest,
            project: project.clone(),
            scenario: bundled.clone(),
        },
        project: project.clone(),
        scenario: bundled,
        import_receipt: start.msi.as_ref().unwrap().import_receipt.clone(),
    };
    let bundle_report = crate::report_notepad_plus_plus_msi_bundle(
        &bundle,
        &manifest_hash,
        &imported,
        &root,
        "w1-run",
        &start.guest_agent.sha256,
    )
    .unwrap();
    assert!(matches!(
        bundle_report.report,
        WsbMsiRunReport::InteractiveSession(_)
    ));
    let mut changed_import = imported.clone();
    changed_import.import_receipt.intake_id = "foreign-intake".into();
    assert!(
        crate::report_notepad_plus_plus_msi_bundle(
            &bundle,
            &manifest_hash,
            &changed_import,
            &root,
            "w1-run",
            &start.guest_agent.sha256,
        )
        .is_err()
    );

    let destination = fixture.0.join("export.txt");
    let exported = export_windows_sandbox_msi_document(
        &root,
        "w1-run",
        &project,
        &start.guest_agent.sha256,
        &destination,
    )
    .unwrap();
    assert_eq!(fs::read(&destination).unwrap(), output);
    assert_eq!(exported.receipt_sha256, execution.receipt_sha256);
    assert_eq!(exported.output_sha256, hex::encode(Sha256::digest(output)));
    assert!(matches!(
        export_windows_sandbox_msi_document(
            &root,
            "w1-run",
            &project,
            &start.guest_agent.sha256,
            &destination
        ),
        Err(RunnerError::DocumentExportDestination(_))
    ));
    assert_eq!(fs::read(&destination).unwrap(), output);
    let inside = root.join("output/forbidden.txt");
    assert!(matches!(
        export_windows_sandbox_msi_document(
            &root,
            "w1-run",
            &project,
            &start.guest_agent.sha256,
            &inside
        ),
        Err(RunnerError::DocumentExportDestination(_))
    ));
    assert!(!inside.exists());
    let source = root.join("output/document-output.txt");
    let alias = fixture.0.join("output-alias.txt");
    fs::hard_link(&source, &alias).unwrap();
    let rejected_link = fixture.0.join("rejected-link.txt");
    assert!(
        export_windows_sandbox_msi_document(
            &root,
            "w1-run",
            &project,
            &start.guest_agent.sha256,
            &rejected_link,
        )
        .is_err()
    );
    assert!(!rejected_link.exists());
    fs::remove_file(alias).unwrap();
    fs::write(root.join("output/document-output.txt"), b"tampered output").unwrap();
    assert!(
        report_windows_sandbox_msi_run(&root, "w1-run", &project, &start.guest_agent.sha256)
            .is_err()
    );
    let rejected = fixture.0.join("rejected.txt");
    assert!(
        export_windows_sandbox_msi_document(
            &root,
            "w1-run",
            &project,
            &start.guest_agent.sha256,
            &rejected
        )
        .is_err()
    );
    assert!(!rejected.exists());
    // A refused destination must not conceal altered retained evidence.
    assert!(matches!(
        export_windows_sandbox_msi_document(
            &root,
            "w1-run",
            &project,
            &start.guest_agent.sha256,
            &destination
        ),
        Err(RunnerError::Receipt(_))
    ));
    assert_eq!(fs::read(&destination).unwrap(), output);
}

#[test]
fn transfer_execution_accepts_empty_and_maximum_utf8_documents() {
    for bytes in [vec![], vec![b'x'; MAX_INTERACTIVE_DOCUMENT_BYTES as usize]] {
        let (_root, layout, start, readiness) = setup_msi_profile(Some(b"input"));
        let result = transfer_result(&start, &bytes);
        let fake = transfer_process(&start, result.clone(), Some(bytes), false);
        let execution =
            execute_wsb_golden_probe(&start, &readiness, &layout, &fake, &TestLease::default())
                .unwrap();
        assert_eq!(execution.scenario, Some(result));
        assert!(execution.behavior.is_none());
        assert!(execution.standard_user_context.is_some());
        assert!(execution.cleanup_complete);
        assert_eq!(
            layout.read_result().unwrap().outcome,
            RunOutcome::InsufficientEvidence
        );
        assert_eq!(
            msi_execution_schema(&start.msi.unwrap().scenario),
            "aiw.dev/wsb-interactive-msi-execution/v0alpha2"
        );
    }
}

fn interactive_project() -> Project {
    serde_yaml::from_str(include_str!(
        "../../../../examples/notepad-plus-plus-interactive.aiw.yaml"
    ))
    .unwrap()
}

#[test]
fn bundle_allows_only_the_approved_document_specialization() {
    let project = interactive_project();
    let bundled = compile_notepad_plus_plus_msi_scenario(&project, "install-launch-close").unwrap();
    let prepared = compile_notepad_plus_plus_msi_scenario_with_document(
        &project,
        &bundled.scenario_id,
        &"a".repeat(64),
        7,
    )
    .unwrap();
    let verify = |candidate: &CompiledMsiScenario| {
        crate::sandbox_bundle::verify_prepared_scenario(&project, &bundled, candidate)
    };
    verify(&bundled).unwrap();
    verify(&prepared).unwrap();
    let mut historical = prepared.clone();
    historical.schema_version = "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha8".into();
    historical.profile =
        "aiw.dev/windows-sandbox/notepad-plus-plus-interactive-document/v0alpha1".into();
    historical.install_timeout_seconds = 120;
    historical.install_arguments.truncate(4);
    historical.validate().unwrap();
    verify(&historical).unwrap();
    historical.install_timeout_seconds = 300;
    assert!(verify(&historical).is_err());
    for field in [
        "lifetime",
        "application",
        "scenario",
        "command",
        "size",
        "profile",
    ] {
        let mut changed = prepared.clone();
        match field {
            "lifetime" => changed.interactive_session_seconds = Some(120),
            "application" => changed.application_sha256 = "b".repeat(64),
            "scenario" => changed.scenario_id = "other".into(),
            "command" => changed.launch_arguments.push("unexpected".into()),
            "size" => {
                changed
                    .interactive_document
                    .as_mut()
                    .unwrap()
                    .input_size_bytes = MAX_INTERACTIVE_DOCUMENT_BYTES + 1
            }
            "profile" => changed.profile = bundled.profile.clone(),
            _ => unreachable!(),
        }
        assert!(verify(&changed).is_err(), "{field}");
    }
    let mut different_project = project.clone();
    different_project.scenarios[0].steps[3] = aiw_schema::ScenarioStep::WaitForUserClose {
        timeout_seconds: 120,
    };
    assert!(
        crate::sandbox_bundle::verify_prepared_scenario(&different_project, &bundled, &prepared)
            .is_err()
    );

    let assessment: Project = serde_yaml::from_str(include_str!(
        "../../../../examples/notepad-plus-plus-msi.aiw.yaml"
    ))
    .unwrap();
    let assessment =
        compile_notepad_plus_plus_msi_scenario(&assessment, "install-launch-close").unwrap();
    assert!(
        crate::sandbox_bundle::verify_prepared_scenario(&project, &assessment, &prepared).is_err()
    );
}

#[test]
fn execution_schemas_preserve_assessment_versions_and_distinguish_transfer() {
    let project = interactive_project();
    let scratch = compile_notepad_plus_plus_msi_scenario(&project, "install-launch-close").unwrap();
    assert_eq!(
        msi_execution_schema(&scratch),
        "aiw.dev/wsb-interactive-msi-execution/v0alpha1"
    );
    let document = compile_notepad_plus_plus_msi_scenario_with_document(
        &project,
        &scratch.scenario_id,
        &"a".repeat(64),
        0,
    )
    .unwrap();
    assert_eq!(
        msi_execution_schema(&document),
        "aiw.dev/wsb-interactive-msi-execution/v0alpha2"
    );
    let project: Project = serde_yaml::from_str(include_str!(
        "../../../../examples/notepad-plus-plus-msi.aiw.yaml"
    ))
    .unwrap();
    let assessment =
        compile_notepad_plus_plus_msi_scenario(&project, "install-launch-close").unwrap();
    for version in 1..=6 {
        let mut historical = assessment.clone();
        historical.schema_version =
            format!("aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha{version}");
        historical.profile =
            format!("aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha{version}");
        historical.install_timeout_seconds = 120;
        if version < 3 {
            historical.document_exercise = None;
        } else if version == 3 {
            historical.document_exercise.as_mut().unwrap().document_path =
                aiw_provider_wsb::DOCUMENT_EXERCISE_PATH.into();
        }
        historical.validate().unwrap();
        assert_eq!(
            msi_execution_schema(&historical),
            format!("aiw.dev/wsb-imported-msi-execution/v0alpha{version}")
        );
    }
}
