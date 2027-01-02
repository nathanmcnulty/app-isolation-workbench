//! Authority regressions with synthetic identities and inert files.
use super::application_assessment::*;
use super::*;
use aiw_probe::{
    ApplicationFileEaAuthority, ApplicationFileImportReceipt, ApplicationInspectionKind,
    PortableContentEntry, PortableContentEntryKind, PortableContentManifest,
    PortableDirectoryAuthority, PortableDirectoryImportReceipt, PortableEntryAuthority,
    PortableImportEntry,
};
use aiw_provider_wsb::assessment::*;

fn fixture() -> (
    Project,
    WsbApplicationAssessment,
    aiw_probe::WindowsSandboxStaticIdentity,
) {
    let entries = vec![PortableContentEntry {
        relative_path: "tool.exe".into(),
        kind: PortableContentEntryKind::File,
        size_bytes: 3,
        sha256: Some(hex::encode(Sha256::digest(b"abc"))),
    }];
    let manifest = PortableContentManifest {
        schema_version: aiw_probe::PORTABLE_MANIFEST_SCHEMA.into(),
        root_path: r"C:\private\unlisted".into(),
        manifest_sha256: assessment_manifest_sha256(&entries),
        entries,
        total_size_bytes: 3,
    };
    let project:Project=serde_json::from_value(serde_json::json!({
        "schemaVersion":aiw_schema::PROJECT_SCHEMA_VERSION,"kind":aiw_schema::PROJECT_KIND,
        "metadata":{"name":"unknown-assessment-input","displayName":"Independent unlisted data","owner":"administrator"},
        "application":{"type":"portableDirectory","path":"external-data","contentManifestSha256":manifest.manifest_sha256,"architecture":"x64","entryPoints":[{"id":"main","path":"tool.exe"}]},
        "isolationIntent":{"runtimeBoundary":"windowsSandbox","network":"blocked","allowClipboard":false,"allowHostFileAccess":false,"allowHostRegistryAccess":false,"requireDescendantCoverage":false},
        "candidates":[{"id":"ordinary","type":"unpackagedBaseline","config":{"type":"baseline"}},{"id":"candidate","type":"classicAppContainer","config":{"type":"classicAppContainer","network":"blocked"}}],
        "scenarios":[{"id":"workflow","description":"Synthetic preparation authority only","steps":[{"type":"install"},{"type":"launch","entrypoint":"main","arguments":["input.json"]},{"type":"expectExitCode","value":0}]}],
        "assertions":{"requireEffectiveBackendMatch":true,"requireTargetTokenEvidence":true,"requireExpectedChildCoverage":false,"requireOfflineCanaryDenied":false,"failOnEvidenceTruncation":true}
    })).unwrap();
    let settings = AssessmentSettings {
        schema_version: ASSESSMENT_SETTINGS_SCHEMA.into(),
        scenario_id: "workflow".into(),
        candidate_id: "ordinary".into(),
        working_directory: "samples".into(),
        inputs: vec![AssessmentInput {
            id: "input".into(),
            path: "samples/input.json".into(),
            sha256: hex::encode(Sha256::digest(b"{}")),
            size_bytes: 2,
        }],
        assertions: vec![AssessmentAssertion {
            id: "stdout".into(),
            target: AssessmentAssertionTarget::Stdout { launch_step: 1 },
            expected_sha256: None,
            expected_size_bytes: Some(3),
        }],
        total_timeout_seconds: 60,
        process_timeout_seconds: 20,
        stdout_max_bytes: 4096,
        stderr_max_bytes: 4096,
        file_max_bytes: 8192,
    };
    let compiled = compile_assessment(&project, &settings, &manifest).unwrap();
    let id = super::tests::identity;
    let eas = ApplicationFileEaAuthority {
        entries: vec![],
        canonical_sha256: "0".repeat(64),
    };
    let receipt = PortableDirectoryImportReceipt {
        schema_version: aiw_probe::PORTABLE_DIRECTORY_IMPORT_RECEIPT_SCHEMA.into(),
        intake_id: APPLICATION_INTAKE_LEAF.into(),
        source_kind: ApplicationInspectionKind::PortableDirectory,
        source_manifest: manifest.clone(),
        source_authority: PortableDirectoryAuthority {
            schema_version: aiw_probe::PORTABLE_DIRECTORY_AUTHORITY_SCHEMA.into(),
            root_identity: id(r"C:\private\unlisted", 'd'),
            entries: vec![PortableEntryAuthority {
                relative_path: "tool.exe".into(),
                kind: PortableContentEntryKind::File,
                identity: id(r"C:\private\unlisted\tool.exe", 'e'),
                link_count: 1,
                only_unnamed_data_stream: true,
            }],
            manifest_sha256: manifest.manifest_sha256.clone(),
        },
        intake_root: id(r"C:\AIW\run-one\application-intake", '5'),
        intake_root_eas: eas.clone(),
        source_directory: id(r"C:\AIW\run-one\application-intake\source", '6'),
        source_directory_eas: eas.clone(),
        payload_directory: id(r"C:\AIW\run-one\application-intake\source\payload", '7'),
        payload_directory_eas: eas.clone(),
        entries: vec![PortableImportEntry {
            relative_path: "tool.exe".into(),
            kind: PortableContentEntryKind::File,
            identity: id(
                r"C:\AIW\run-one\application-intake\source\payload\tool.exe",
                '9',
            ),
            eas,
            size_bytes: 3,
            sha256: manifest.entries[0].sha256.clone(),
            link_count: 1,
            only_unnamed_data_stream: true,
        }],
        receipt: id(r"C:\AIW\run-one\application-intake\intake.json", '8'),
        entry_count: 1,
        total_size_bytes: 3,
        manifest_sha256: manifest.manifest_sha256.clone(),
    };
    let assessment = WsbApplicationAssessment {
        intake_receipt_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&receipt).unwrap())),
        intake_receipt: AssessmentIntakeReceipt::Portable(Box::new(receipt)),
        compiled,
        fixtures_directory: id(r"C:\AIW\run-one\fixtures", 'a'),
        fixture_directories: vec![id(r"C:\AIW\run-one\fixtures\samples", 'b')],
        inputs: vec![WsbAssessmentInput {
            id: "input".into(),
            path: "samples/input.json".into(),
            sha256: hex::encode(Sha256::digest(b"{}")),
            size_bytes: 2,
            source_identity: id(r"C:\private\input.json", 'f'),
            staged_identity: id(r"C:\AIW\run-one\fixtures\samples\input.json", 'c'),
        }],
    };
    let mut readiness = super::synthetic::readiness();
    readiness.os_version = Some(aiw_probe::WindowsVersionObservation {
        major: 10,
        minor: 0,
        build: 26100,
        revision: 2,
        observer_architecture: "x86_64".into(),
    });
    (
        project,
        assessment,
        super::synthetic::static_identity(&readiness),
    )
}

fn portable_intake(
    assessment: &mut WsbApplicationAssessment,
) -> &mut PortableDirectoryImportReceipt {
    let AssessmentIntakeReceipt::Portable(receipt) = &mut assessment.intake_receipt else {
        panic!("portable fixture required");
    };
    receipt
}
fn build(
    project: &Project,
    assessment: WsbApplicationAssessment,
    identity: &aiw_probe::WindowsSandboxStaticIdentity,
) -> Result<PreparedWsbArtifacts, WsbPreparationError> {
    build_wsb_application_assessment_preparation(
        "run-one",
        project,
        identity,
        &super::tests::workspace(),
        &super::tests::guest(),
        "now",
        assessment,
    )
}

#[cfg(windows)]
#[test]
fn complete_portable_preparation_receipt_round_trips_above_the_fixed_bound() {
    let (mut project, mut assessment, provider) = fixture();
    let intake = portable_intake(&mut assessment);
    let count = 1500_u32;
    for index in 0..count {
        let path = format!("vendor-{index:04}-{}.bin", "data".repeat(12));
        let mut content = intake.source_manifest.entries[0].clone();
        content.relative_path.clone_from(&path);
        intake.source_manifest.entries.push(content);
        let mut authority = intake.source_authority.entries[0].clone();
        authority.relative_path.clone_from(&path);
        authority.identity.final_path = format!("{}\\{path}", intake.source_manifest.root_path);
        authority.identity.file_id = format!("{:032x}", index + 100);
        intake.source_authority.entries.push(authority);
        let mut imported = intake.entries[0].clone();
        imported.relative_path = path.clone();
        imported.identity.final_path = format!("{}\\{path}", intake.payload_directory.final_path);
        imported.identity.file_id = format!("{:032x}", index + 10_000);
        intake.entries.push(imported);
    }
    let manifest = &mut intake.source_manifest;
    manifest.total_size_bytes *= u64::from(count + 1);
    manifest.manifest_sha256 = assessment_manifest_sha256(&manifest.entries);
    intake.source_authority.manifest_sha256 = manifest.manifest_sha256.clone();
    intake.manifest_sha256 = manifest.manifest_sha256.clone();
    intake.total_size_bytes = manifest.total_size_bytes;
    intake.entry_count = count + 1;
    let manifest = manifest.clone();
    let aiw_schema::ApplicationSource::PortableDirectory(source) = &mut project.application else {
        panic!("portable project required")
    };
    source
        .content_manifest_sha256
        .clone_from(&manifest.manifest_sha256);
    assessment.compiled =
        compile_assessment(&project, &assessment.compiled.settings, &manifest).unwrap();
    assessment.intake_receipt_sha256 = hex::encode(Sha256::digest(
        serde_json::to_vec(&assessment.intake_receipt).unwrap(),
    ));
    let artifacts = build(&project, assessment, &provider).unwrap();
    let encoded = serde_json::to_vec(&artifacts.receipt).unwrap();
    assert!((encoded.len() as u64) > MAX_FIXED_PREPARATION_ARTIFACT_BYTES);

    let temp = super::tests::TempDir::new("generic-receipt");
    // The initial path-based read supplies the expected receipt. Keep that
    // distinct handle open while changing the receipt named by the workspace.
    let initial_root = temp.0.join("initial");
    std::fs::create_dir(&initial_root).unwrap();
    std::fs::write(initial_root.join(RECEIPT_FILE), &encoded).unwrap();
    let (initial_file, receipt) = open_preparation_receipt(&initial_root).unwrap();
    let workspace = aiw_windows_platform::HeldRunWorkspace::create(&temp.0, "workspace").unwrap();
    drop(
        write_preparation_receipt_new(
            || workspace.create_root_file_new(RECEIPT_FILE),
            &artifacts.receipt,
        )
        .unwrap(),
    );
    let held_receipt = hold_matching_preparation_receipt(&workspace, &receipt).unwrap();
    assert_eq!(
        held_receipt.as_file().metadata().unwrap().len(),
        encoded.len() as u64 + 1
    );
    assert_eq!(receipt, artifacts.receipt);
    assert_eq!(
        canonical_hash(&receipt).unwrap(),
        canonical_hash(&artifacts.receipt).unwrap()
    );
    drop(held_receipt);

    let mut changed = receipt.clone();
    let assessment = changed.application_assessment.as_mut().unwrap();
    portable_intake(assessment).entries[1].sha256 = Some("f".repeat(64));
    std::fs::write(
        workspace.root_path().join(RECEIPT_FILE),
        serde_json::to_vec(&changed).unwrap(),
    )
    .unwrap();
    assert_eq!(read_preparation_receipt(&initial_file).unwrap(), receipt);
    assert!(matches!(
        hold_matching_preparation_receipt(&workspace, &receipt),
        Err(WsbPreparationError::Persistence(detail))
            if detail == "bound preparation receipt differs from the initial receipt"
    ));
    let (_file, receipt) = open_preparation_receipt(workspace.root_path()).unwrap();
    assert!(
        PreparedWsbArtifacts {
            receipt,
            ..artifacts
        }
        .validate()
        .is_err()
    );
}

#[cfg(windows)]
#[test]
fn oversized_generic_receipt_is_rejected_before_marker_creation() {
    let (project, assessment, provider) = fixture();
    let mut receipt = build(&project, assessment, &provider).unwrap().receipt;
    // Model excess serialized metadata without creating a large physical fixture.
    receipt.provider.canonical_path = "x".repeat(MAX_GENERIC_PREPARATION_RECEIPT_BYTES as usize);
    let temp = super::tests::TempDir::new("oversized-generic-receipt");
    let workspace = aiw_windows_platform::HeldRunWorkspace::create(&temp.0, "workspace").unwrap();
    let error =
        write_preparation_receipt_new(|| workspace.create_root_file_new(RECEIPT_FILE), &receipt)
            .unwrap_err();
    assert!(matches!(error, WsbPreparationError::Persistence(detail)
        if detail.contains("preparation.json") && detail.contains("20971520-byte bound")));
    assert!(!workspace.root_path().join(RECEIPT_FILE).exists());
}

fn exe_artifacts() -> PreparedWsbArtifacts {
    let (project, mut assessment, identity) = fixture();
    let mut project = serde_json::to_value(project).unwrap();
    let portable = portable_intake(&mut assessment);
    let entry = &portable.entries[0];
    let sha256 = entry.sha256.clone().unwrap();
    let size_bytes = entry.size_bytes;
    project["application"] = serde_json::json!({
        "type":"exe", "path":"tool.exe", "sha256":sha256, "architecture":"x64",
        "entryPoints":[{"id":"main","path":ASSESSMENT_EXE_LEAF,"arguments":["input.json"]}]
    });
    project["scenarios"][0]["steps"] = serde_json::json!([
        {"type":"launch","entrypoint":"main"}, {"type":"expectExitCode","value":0}
    ]);
    let project = serde_json::from_value(project).unwrap();
    let receipt = ApplicationFileImportReceipt {
        schema_version: aiw_probe::APPLICATION_FILE_IMPORT_RECEIPT_SCHEMA.into(),
        intake_id: portable.intake_id.clone(),
        source_kind: ApplicationInspectionKind::Exe,
        source: aiw_probe::ApplicationFileAuthority {
            schema_version: aiw_probe::APPLICATION_FILE_AUTHORITY_SCHEMA.into(),
            identity: portable.source_authority.entries[0].identity.clone(),
            size_bytes,
            sha256: sha256.clone(),
            only_unnamed_data_stream: true,
            link_count: 1,
            download_metadata: vec![],
        },
        download_metadata_archive: None,
        intake_root: portable.intake_root.clone(),
        intake_root_eas: portable.intake_root_eas.clone(),
        source_directory: portable.source_directory.clone(),
        source_directory_eas: portable.source_directory_eas.clone(),
        payload_relative_path: format!("source/{ASSESSMENT_EXE_LEAF}"),
        payload: super::tests::identity(
            r"C:\AIW\run-one\application-intake\source\payload.exe",
            '9',
        ),
        payload_eas: entry.eas.clone(),
        receipt: portable.receipt.clone(),
        size_bytes,
        sha256: sha256.clone(),
    };
    assessment.intake_receipt_sha256 =
        hex::encode(Sha256::digest(serde_json::to_vec(&receipt).unwrap()));
    assessment.intake_receipt = AssessmentIntakeReceipt::Exe(Box::new(receipt));
    assessment.compiled = compile_assessment(
        &project,
        &assessment.compiled.settings,
        &assessment_exe_manifest(&sha256, size_bytes),
    )
    .unwrap();
    build(&project, assessment, &identity).unwrap()
}

#[test]
fn standalone_exe_assessment_rejects_historical_preparation_schemas() {
    let current = exe_artifacts();
    current.validate_historical().unwrap();
    for schema in [
        HISTORICAL_APPLICATION_PREPARATION_V1,
        HISTORICAL_APPLICATION_PREPARATION_V2,
        HISTORICAL_APPLICATION_PREPARATION_V3,
    ] {
        let mut old = current.clone();
        old.receipt.schema_version = schema.into();
        old.run_plan = expected_application_run_plan_for_read(&old.receipt, true).unwrap();
        old.receipt.run_plan_sha256 = old.run_plan.hash().unwrap();
        assert!(
            matches!(
                old.validate_historical(),
                Err(WsbPreparationError::Contract(detail))
                    if detail == "historical preparation cannot bind a standalone EXE"
            ),
            "{schema}"
        );
    }
}

#[test]
fn standalone_exe_assessment_rejects_invalid_source_authority_with_matching_digest() {
    let artifacts = exe_artifacts();
    let assessment = artifacts.receipt.application_assessment.as_ref().unwrap();
    for (schema, unnamed, link_count) in [
        ("unknown", true, 1),
        (aiw_probe::APPLICATION_FILE_AUTHORITY_SCHEMA, false, 1),
        (aiw_probe::APPLICATION_FILE_AUTHORITY_SCHEMA, true, 2),
    ] {
        let mut bad = assessment.clone();
        let AssessmentIntakeReceipt::Exe(receipt) = &mut bad.intake_receipt else {
            unreachable!();
        };
        receipt.source.schema_version = schema.into();
        receipt.source.only_unnamed_data_stream = unnamed;
        receipt.source.link_count = link_count;
        bad.intake_receipt_sha256 = hex::encode(Sha256::digest(
            serde_json::to_vec(&bad.intake_receipt).unwrap(),
        ));
        assert!(bad.validate(&artifacts.receipt.workspace).is_err());
    }
}

#[test]
fn application_assessment_requires_matching_trust_delta_at_preparation_and_approval() {
    use crate::{RunnerError, WsbGoldenProbeStart, ensure_approval};
    use aiw_orchestrator::{ApprovalRecord, EXE_ASSESSMENT_TRUST_DELTA};

    let (project, assessment, identity) = fixture();
    for (artifacts, wrong_delta) in [
        (exe_artifacts(), APPLICATION_ASSESSMENT_TRUST_DELTA),
        (
            build(&project, assessment, &identity).unwrap(),
            EXE_ASSESSMENT_TRUST_DELTA,
        ),
    ] {
        let receipt = &artifacts.receipt;
        let start = WsbGoldenProbeStart {
            schema_version: "aiw.dev/wsb-application-assessment-start/v0alpha2".into(),
            run_root: receipt.workspace.root.final_path.clone(),
            project_path: r"C:\AIW\project.json".into(),
            wsb_plan: artifacts.wsb_plan.clone(),
            provider: receipt.provider.clone(),
            guest_agent: receipt.guest_agent.clone(),
            workspace: receipt.workspace.clone(),
            workspace_identity_sha256: receipt.workspace_identity_sha256.clone(),
            timeout_seconds: 60,
            msi: None,
            bambu: None,
            paired_controls: None,
            seven_zip: None,
            application_assessment: receipt.application_assessment.clone(),
            portable_operator_session: None,
            exe_install_capture: None,
        };
        let approval = ApprovalRecord::for_plan(&artifacts.run_plan, "operator", "now").unwrap();
        ensure_approval(&artifacts.run_plan, &approval, &start).unwrap();

        let mut wrong = artifacts;
        wrong.run_plan.trust_deltas[0] = wrong_delta.into();
        wrong.receipt.run_plan_sha256 = wrong.run_plan.hash().unwrap();
        assert!(wrong.validate().is_err());
        assert!(wrong.validate_historical().is_err());
        let approval = ApprovalRecord::for_plan(&wrong.run_plan, "operator", "now").unwrap();
        assert!(matches!(
            ensure_approval(&wrong.run_plan, &approval, &start),
            Err(RunnerError::ApprovalBinding)
        ));
    }
}

#[cfg(windows)]
#[test]
fn standalone_exe_prepares_reopens_and_refuses_approved_intake_drift() {
    use aiw_orchestrator::{ApprovalRecord, RunLayout};
    use aiw_schema::{
        ApplicationArchitecture, ApplicationSource, EntryPoint, FileApplicationSource, ScenarioStep,
    };
    use std::fs;

    struct StaticOnly(aiw_probe::WindowsSandboxStaticIdentity);
    impl PreparationProviderInspector for StaticOnly {
        fn static_identity(&self) -> Result<aiw_probe::WindowsSandboxStaticIdentity, String> {
            Ok(self.0.clone())
        }

        fn runtime_readiness(&self) -> aiw_probe::WindowsSandboxReadiness {
            panic!("standalone EXE preparation and retained reads need no runtime probe")
        }
    }

    let temp = super::tests::TempDir::new("assessment-exe");
    let source = temp.0.join("control.EXE");
    let agent = temp.0.join("agent.exe");
    let input = temp.0.join("input.json");
    let payload_bytes = b"inert standalone execution fixture";
    let agent_bytes = b"inert enrolled guest-agent fixture";
    fs::write(&source, payload_bytes).unwrap();
    fs::write(&agent, agent_bytes).unwrap();
    fs::write(&input, b"{}").unwrap();
    let hash = hex::encode(Sha256::digest(payload_bytes));
    let agent_hash = hex::encode(Sha256::digest(agent_bytes));
    let (mut project, assessment, identity) = fixture();
    project.application = ApplicationSource::Exe(FileApplicationSource {
        path: "control.exe".into(),
        sha256: hash.clone(),
        expected_signer: None,
        silent_arguments: vec![],
        entry_points: vec![EntryPoint {
            id: "main".into(),
            path: ASSESSMENT_EXE_LEAF.into(),
            arguments: vec!["input.json".into()],
        }],
        architecture: ApplicationArchitecture::X64,
        may_reboot: false,
        update_uninstall: None,
    });
    project.scenarios[0].steps = vec![
        ScenarioStep::Launch {
            entrypoint: "main".into(),
            arguments: vec![],
        },
        ScenarioStep::ExpectExitCode { value: 0 },
    ];
    let inspector = StaticOnly(identity);
    let inputs = std::collections::BTreeMap::from([("input".into(), input)]);
    let prepare = |source: ApplicationAssessmentPreparationSource<'_>| {
        prepare_assessment_with_inspector(
            &temp.0,
            "run-one",
            &project,
            &agent,
            &agent_hash,
            "now",
            ApplicationAssessmentPreparationInput {
                source,
                settings: &assessment.compiled.settings,
                inputs: &inputs,
            },
            &inspector,
        )
    };
    fs::write(&source, b"changed bytes").unwrap();
    assert!(matches!(
        prepare(ApplicationAssessmentPreparationSource::Path(&source)),
        Err(WsbPreparationError::Contract(_))
    ));
    assert!(!temp.0.join("run-one").exists());
    fs::write(&source, payload_bytes).unwrap();
    let wrong_extension = temp.0.join("control.exebak");
    fs::write(&wrong_extension, payload_bytes).unwrap();
    assert!(matches!(
        prepare(ApplicationAssessmentPreparationSource::Path(&wrong_extension)),
        Err(WsbPreparationError::Contract(detail))
            if detail == "canonical standalone source must have an .exe extension"
    ));
    assert!(!temp.0.join("run-one").exists());
    // The caller can transfer custody of the reviewed object without supplying a
    // path for a second open of that input.
    let held =
        aiw_windows_platform::HeldApplicationFile::open_bounded(&source, ASSESSMENT_EXE_MAX_BYTES)
            .unwrap();
    let artifacts = prepare(ApplicationAssessmentPreparationSource::HeldExe(Box::new(
        held,
    )))
    .unwrap();
    assert!(artifacts.receipt.approval_required);
    assert!(!artifacts.receipt.provider_acquired && !artifacts.receipt.provider_mutated);
    let receipt = artifacts.receipt.application_assessment.as_ref().unwrap();
    let AssessmentIntakeReceipt::Exe(exe) = &receipt.intake_receipt else {
        panic!("standalone EXE must retain its file receipt");
    };
    assert_eq!(exe.sha256, hash);
    aiw_windows_platform::verify_application_file_import(exe).unwrap();
    assert_eq!(
        artifacts.wsb_plan.mappings[1].sandbox_folder,
        r"C:\AIW\Input\App"
    );
    assert_eq!(
        normalized_windows_path(&artifacts.wsb_plan.mappings[1].host_folder),
        normalized_windows_path(&exe.source_directory.final_path)
    );
    let workspace = temp.0.join("run-one");
    import_preparation_with_inspector(
        &workspace,
        &project,
        &agent_hash,
        "now",
        ProviderInspectionMode::LegacyByProfile,
        &inspector,
    )
    .unwrap();
    let layout = RunLayout::new(&workspace, "run-one").unwrap();
    assert!(!layout.approval_path().exists());
    let read_report = || {
        crate::report_windows_sandbox_application_assessment(
            &workspace,
            "run-one",
            &project,
            &agent_hash,
        )
    };
    let report = read_report().unwrap();
    assert_eq!(report.evidence_status, "notRun");
    assert!(report.gaps.iter().any(|gap| gap.contains("descendants")));
    assert!(
        report
            .gaps
            .iter()
            .any(|gap| gap.contains("effective isolation"))
    );
    assert_eq!(
        serde_json::to_value(&report).unwrap(),
        serde_json::to_value(read_report().unwrap()).unwrap()
    );
    assert!(!layout.approval_path().exists());
    let approval = ApprovalRecord::for_plan(&artifacts.run_plan, "operator", "now").unwrap();
    layout.write_approval(&approval).unwrap();
    let held =
        aiw_windows_platform::HeldRunWorkspace::reopen_bound(&artifacts.receipt.workspace).unwrap();
    let lease = open_application_files(&held, &artifacts.receipt).unwrap();
    assert!(fs::write(&exe.payload.final_path, b"blocked while held").is_err());
    drop(lease);

    let mut changed = artifacts.clone();
    let changed_intake = changed.receipt.application_assessment.as_mut().unwrap();
    let AssessmentIntakeReceipt::Exe(modified) = &mut changed_intake.intake_receipt else {
        unreachable!();
    };
    modified.source.identity.file_id = "0".repeat(32);
    changed_intake.intake_receipt_sha256 = hex::encode(Sha256::digest(
        serde_json::to_vec(&changed_intake.intake_receipt).unwrap(),
    ));
    let changed_plan = expected_application_run_plan(&changed.receipt).unwrap();
    assert_ne!(approval.plan_hash, changed_plan.hash().unwrap());

    for path in [&exe.payload.final_path, &exe.receipt.final_path] {
        let original = fs::read(path).unwrap();
        fs::write(path, b"changed protected bytes").unwrap();
        assert!(open_application_files(&held, &artifacts.receipt).is_err());
        assert!(read_report().is_err());
        fs::write(path, original).unwrap();
        drop(open_application_files(&held, &artifacts.receipt).unwrap());
    }
}

#[test]
fn static_package_selects_required_protocol_without_claiming_runtime_observation() {
    let (project, assessment, identity) = fixture();
    let original = build(&project, assessment.clone(), &identity).unwrap();
    assert_eq!(original.receipt.provider_protocol.cli_version, "0.8.107.0");

    let mut serviced = identity.clone();
    serviced.package.version = "0.8.114.0".into();
    serviced.package.full_name = "MicrosoftWindows.WindowsSandbox_0.8.114.0_x64".into();
    let current = build(&project, assessment.clone(), &serviced).unwrap();
    let required = aiw_probe::WindowsSandboxCliAdapter::V0_8_114_0.protocol();
    assert_eq!(current.receipt.provider_protocol, required);
    assert!(current.receipt.provider.version.is_none());
    assert!(current.receipt.provider_protocol_observation.is_some());
    assert!(!current.receipt.provider_acquired && !current.receipt.provider_mutated);
    let PlannedAction::ExecuteWindowsSandboxApplicationAssessment {
        provider_protocol, ..
    } = &current.run_plan.actions[2]
    else {
        panic!("current generic action required");
    };
    assert_eq!(provider_protocol.as_ref(), Some(&required));
    assert_ne!(
        original.run_plan.hash().unwrap(),
        current.run_plan.hash().unwrap()
    );

    serviced.package.version = "0.8.115.0".into();
    serviced.package.full_name = "MicrosoftWindows.WindowsSandbox_0.8.115.0_x64".into();
    let newer = build(&project, assessment.clone(), &serviced).unwrap();
    assert_eq!(newer.receipt.provider_protocol.cli_version, "0.8.115.0");
    assert_eq!(
        newer.run_plan.windows_sandbox_protocol(),
        Some(&newer.receipt.provider_protocol)
    );
    assert!(newer.receipt.provider.version.is_none());
    assert_ne!(
        newer.run_plan.hash().unwrap(),
        current.run_plan.hash().unwrap()
    );

    serviced.package.version = "0.8.106.65535".into();
    serviced.package.full_name = "MicrosoftWindows.WindowsSandbox_0.8.106.65535_x64".into();
    assert!(matches!(
        build(&project, assessment, &serviced),
        Err(WsbPreparationError::Readiness(_))
    ));
}

#[test]
fn historical_preparations_keep_their_original_plan_without_channel_authority() {
    let (project, assessment, identity) = fixture();
    let current = build(&project, assessment, &identity).unwrap();
    assert_eq!(
        current.run_plan.schema,
        aiw_orchestrator::APPLICATION_ASSESSMENT_RUN_PLAN_SCHEMA
    );
    let wire = serde_json::to_value(&current.run_plan).unwrap();
    assert_eq!(
        wire["actions"][2]["evidenceChannel"],
        aiw_probe::APPLICATION_ASSESSMENT_CHANNEL_PROTOCOL
    );
    for (schema, plan_schema) in [
        (
            HISTORICAL_APPLICATION_PREPARATION_V1,
            aiw_orchestrator::HISTORICAL_APPLICATION_ASSESSMENT_PLAN_V1,
        ),
        (
            HISTORICAL_APPLICATION_PREPARATION_V2,
            aiw_orchestrator::HISTORICAL_APPLICATION_ASSESSMENT_PLAN_V2,
        ),
        (
            HISTORICAL_APPLICATION_PREPARATION_V3,
            aiw_orchestrator::HISTORICAL_APPLICATION_ASSESSMENT_PLAN_V3,
        ),
    ] {
        let mut historical = current.clone();
        historical.receipt.schema_version = schema.into();
        historical.run_plan =
            expected_application_run_plan_for_read(&historical.receipt, true).unwrap();
        historical.receipt.run_plan_sha256 = historical.run_plan.hash().unwrap();
        historical.validate_historical().unwrap();
        assert!(historical.validate().is_err());
        assert_eq!(historical.run_plan.schema, plan_schema);
        assert_eq!(
            historical.run_plan.trust_deltas[0],
            if schema == HISTORICAL_APPLICATION_PREPARATION_V3 {
                HISTORICAL_APPLICATION_V3_TRUST_DELTA
            } else {
                HISTORICAL_APPLICATION_TRUST_DELTA
            }
        );
        let old = serde_json::to_value(&historical.run_plan).unwrap();
        assert_eq!(
            old["actions"][2].get("evidenceChannel").is_none(),
            schema != HISTORICAL_APPLICATION_PREPARATION_V3
        );
        assert_eq!(
            old["actions"][2].get("providerProtocol").is_none(),
            schema == HISTORICAL_APPLICATION_PREPARATION_V1
        );
        assert_ne!(
            historical.run_plan.hash().unwrap(),
            current.run_plan.hash().unwrap()
        );
    }
}

#[test]
fn data_only_portable_packaging_sources_cannot_prepare_or_replace_an_assessment() {
    use aiw_schema::{
        ApplicationArchitecture::{X64, X86},
        ApplicationSource, ScenarioStep,
    };
    let (project, assessment, identity) = fixture();
    let valid = build(&project, assessment.clone(), &identity).unwrap();
    for architecture in [X64, X86] {
        let mut data_project = project.clone();
        let ApplicationSource::PortableDirectory(source) = &mut data_project.application else {
            unreachable!()
        };
        source.architecture = architecture;
        data_project.candidates.truncate(1);
        data_project.scenarios[0].steps = vec![
            ScenarioStep::Install,
            ScenarioStep::Launch {
                entrypoint: "main".into(),
                arguments: vec![],
            },
        ];
        let mut packaged = assessment.clone();
        let manifest = portable_intake(&mut packaged).source_manifest.clone();
        let mut settings = packaged.compiled.settings.clone();
        settings.working_directory = ".".into();
        settings.inputs.clear();
        settings.assertions.clear();
        packaged.compiled =
            compile_portable_packaging_source(&data_project, &settings, &manifest).unwrap();
        assert!(packaged.validate_project(&data_project).is_err());
        assert!(build(&data_project, packaged.clone(), &identity).is_err());
        let mut existing = valid.clone();
        existing
            .receipt
            .application_assessment
            .as_mut()
            .unwrap()
            .compiled = packaged.compiled;
        assert!(existing.validate().is_err());
    }
}

#[test]
fn unlisted_portable_plan_is_closed_offline_and_does_not_approve_or_dispatch() {
    let (mut project, assessment, identity) = fixture();
    let first = build(&project, assessment.clone(), &identity).unwrap();
    first.validate().unwrap();
    assert!(first.receipt.approval_required);
    assert!(!first.receipt.provider_acquired);
    assert!(!first.receipt.provider_mutated);
    assert_eq!(first.wsb_plan.mappings.len(), 4);
    let xml = aiw_provider_wsb::render_config(&first.wsb_plan)
        .unwrap()
        .xml;
    assert!(xml.contains("<Networking>Disable</Networking>"));
    assert!(xml.contains("assessment-request.json"));
    project.metadata.display_name = "Another arbitrary descriptive label".into();
    let renamed = build(&project, assessment, &identity).unwrap();
    assert_eq!(
        first
            .receipt
            .application_assessment
            .as_ref()
            .unwrap()
            .compiled,
        renamed
            .receipt
            .application_assessment
            .as_ref()
            .unwrap()
            .compiled
    );
}

#[test]
fn hashes_do_not_authorize_rebinding_intake_or_fixture_roots() {
    let (project, assessment, identity) = fixture();
    let mut wrong = assessment.clone();
    portable_intake(&mut wrong).payload_directory.final_path = r"C:\foreign\payload".into();
    wrong.intake_receipt_sha256 = hex::encode(Sha256::digest(
        serde_json::to_vec(&wrong.intake_receipt).unwrap(),
    ));
    assert!(build(&project, wrong, &identity).is_err());
    let mut wrong = assessment.clone();
    wrong.inputs[0].staged_identity.final_path = r"C:\foreign\input.json".into();
    assert!(build(&project, wrong, &identity).is_err());
    let mut wrong = assessment.clone();
    wrong.fixture_directories.clear();
    assert!(build(&project, wrong, &identity).is_err());
    let mut wrong = assessment;
    wrong.inputs[0].sha256 = "f".repeat(64);
    assert!(build(&project, wrong, &identity).is_err());
}

#[test]
fn source_workflow_and_policy_changes_require_a_new_exact_plan() {
    let (project, assessment, identity) = fixture();
    let prepared = build(&project, assessment.clone(), &identity).unwrap();
    let approval =
        aiw_orchestrator::ApprovalRecord::for_plan(&prepared.run_plan, "operator", "now").unwrap();
    let mut changed = assessment.clone();
    changed.compiled.settings.process_timeout_seconds += 1;
    assert!(build(&project, changed, &identity).is_err());
    let mut changed = assessment.clone();
    portable_intake(&mut changed).source_manifest.entries[0].sha256 = Some("f".repeat(64));
    changed.intake_receipt_sha256 = hex::encode(Sha256::digest(
        serde_json::to_vec(&changed.intake_receipt).unwrap(),
    ));
    assert!(build(&project, changed, &identity).is_err());
    let mut candidate = assessment.clone();
    candidate.compiled.settings.candidate_id = "candidate".into();
    let manifest = portable_intake(&mut candidate).source_manifest.clone();
    candidate.compiled =
        compile_assessment(&project, &candidate.compiled.settings, &manifest).unwrap();
    let candidate = build(&project, candidate, &identity).unwrap();
    assert_ne!(approval.plan_hash, candidate.run_plan.hash().unwrap());
    assert_eq!(
        prepared
            .receipt
            .application_assessment
            .as_ref()
            .unwrap()
            .compiled
            .semantic_sha256,
        candidate
            .receipt
            .application_assessment
            .as_ref()
            .unwrap()
            .compiled
            .semantic_sha256
    );
    let mut stale = prepared.clone();
    stale.receipt.application_assessment = candidate.receipt.application_assessment;
    assert!(stale.validate().is_err());
}

#[test]
fn mappings_and_legacy_profiles_cannot_borrow_generic_preparation_authority() {
    let (project, assessment, identity) = fixture();
    let prepared = build(&project, assessment, &identity).unwrap();
    for index in 0..prepared.wsb_plan.mappings.len() {
        let mut wrong = prepared.clone();
        wrong.wsb_plan.mappings[index].sandbox_folder = r"C:\outside".into();
        wrong.receipt.wsb_plan_sha256 = canonical_hash(&wrong.wsb_plan).unwrap();
        assert!(wrong.validate().is_err());
    }
    let mut wrong = prepared.clone();
    wrong.receipt.msi = Some(super::tests::fake_msi_application());
    assert!(wrong.validate().is_err());
    let mut wrong = prepared;
    wrong.receipt.schema_version = WSB_PREPARATION_RECEIPT_SCHEMA_VERSION.into();
    assert!(wrong.validate().is_err());
}

fn large_request() -> super::super::ExecutionGuestRequest {
    let (mut project, mut assessment, _) = fixture();
    for _ in 0..6 {
        project.scenarios[0].steps.extend([
            aiw_schema::ScenarioStep::Launch {
                entrypoint: "main".into(),
                arguments: vec!["x".repeat(4_000); 3],
            },
            aiw_schema::ScenarioStep::ExpectExitCode { value: 0 },
        ]);
    }
    let manifest = portable_intake(&mut assessment).source_manifest.clone();
    let compiled = compile_assessment(&project, &assessment.compiled.settings, &manifest).unwrap();
    let request = aiw_provider_wsb::assessment_request::ApplicationAssessmentGuestRequest::new(
        "request-size-run".into(),
        "89a0192b-477c-4fa6-9d75-5a63e6685bd7".into(),
        "1".repeat(64),
        "2".repeat(64),
        project_revision_hash(&project).unwrap(),
        compiled,
    )
    .unwrap();
    super::super::ExecutionGuestRequest::ApplicationAssessment(Box::new(request))
}

fn request_test_directory() -> std::path::PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "aiw-generic-request-bound-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    directory
}

#[test]
fn generic_request_above_legacy_bound_is_published_read_and_cleaned_without_execution() {
    use super::super::{
        prepare_request_artifact, read_execution_request, remove_owned_request,
        request_pending_path, validate_staging_file,
    };
    let expected = large_request();
    let bytes = serde_json::to_vec(&expected).unwrap();
    assert!(bytes.len() > 64 * 1024 && bytes.len() < 2 * 1024 * 1024);
    let directory = request_test_directory();
    let path = directory.join("assessment-request.json");
    let pending = request_pending_path(&path).unwrap();
    std::fs::write(&pending, vec![b'x'; 70_000]).unwrap();
    validate_staging_file(&pending).unwrap();
    prepare_request_artifact(&path, &expected).unwrap();
    assert!(!pending.exists());
    assert_eq!(read_execution_request(&path).unwrap(), expected);
    // Recovery/retry uses the same bounded typed reader, not a legacy 64KiB path.
    prepare_request_artifact(&path, &expected).unwrap();
    assert_eq!(read_execution_request(&path).unwrap(), expected);
    remove_owned_request(&path, &expected).unwrap();
    assert!(!path.exists() && !pending.exists());
    std::fs::remove_dir(&directory).unwrap();
}

#[test]
fn generic_request_cannot_expand_legacy_names_or_pending_file_limits() {
    use super::super::{
        prepare_request_artifact, read_execution_request, request_pending_path,
        validate_staging_file,
    };
    let expected = large_request();
    let directory = request_test_directory();
    let legacy = directory.join("request.json");
    assert!(prepare_request_artifact(&legacy, &expected).is_err());
    assert!(!legacy.exists());
    let pending = request_pending_path(&legacy).unwrap();
    std::fs::write(&pending, vec![b'x'; 70_000]).unwrap();
    assert!(validate_staging_file(&pending).is_err());
    std::fs::write(&legacy, serde_json::to_vec(&expected).unwrap()).unwrap();
    assert!(read_execution_request(&legacy).is_err());
    std::fs::remove_file(&legacy).unwrap();
    std::fs::remove_file(&pending).unwrap();
    std::fs::remove_dir(&directory).unwrap();
}

#[test]
fn exe_installer_capture_preparation_is_distinct_and_rejects_review_drift() {
    use super::exe_install_capture::*;
    use aiw_provider_wsb::exe_install_capture::{
        ExeInstallCaptureScope, InstalledExeCandidate, InstalledExeOperatorContract,
        compile_exe_install_capture, compile_exe_install_capture_operation,
        compile_exe_install_capture_with_scope,
    };
    let mut artifacts = exe_artifacts();
    let intake = artifacts.receipt.application_assessment.take().unwrap();
    let AssessmentIntakeReceipt::Exe(receipt) = &intake.intake_receipt else {
        panic!("expected EXE intake fixture");
    };
    let project: Project = serde_json::from_value(serde_json::json!({
        "schemaVersion":aiw_schema::PROJECT_SCHEMA_VERSION,"kind":aiw_schema::PROJECT_KIND,
        "metadata":{"name":"exe-capture","displayName":"Reviewed installer capture","owner":"test"},
        "application":{"type":"exe","path":"payload.exe","sha256":receipt.sha256,"architecture":"x64","silentArguments":["/literal","argument with spaces"]},
        "isolationIntent":{"runtimeBoundary":"windowsSandbox","network":"blocked","requireDescendantCoverage":false},
        "executionProviders":[{"type":"windowsSandbox","id":"sandbox","version":artifacts.receipt.provider_protocol.cli_version,"executableSha256":artifacts.receipt.provider.sha256}],
        "candidates":[{"type":"isolationSession","id":"sandbox","config":{"type":"windowsSandbox","providerId":"sandbox","network":"blocked"}}],
        "scenarios":[{"id":"capture","description":"Reviewed install only","required":true,"steps":[{"type":"install"}]}]
    })).unwrap();
    let size = receipt.size_bytes;
    let compiled =
        compile_exe_install_capture(&project, "capture", size, r"Vendor\Product", 300).unwrap();
    let manifest = assessment_exe_manifest(&receipt.sha256, size);
    assert!(
        aiw_provider_wsb::operator_session::compile_operator_session(
            &project, "capture", &manifest
        )
        .is_err()
    );
    let root = &artifacts.receipt.workspace.root.final_path;
    let staged = super::exe_capture_intake::WsbExeCaptureStagedPayload {
        directory: super::tests::identity(&format!(r"{root}\installer-app"), 'd'),
        file: super::tests::identity(&format!(r"{root}\installer-app\payload.exe"), 'e'),
    };
    let capture = WsbExeInstallCapture {
        scenario_id: "capture".into(),
        compiled,
        intake_receipt: intake.intake_receipt,
        intake_receipt_sha256: intake.intake_receipt_sha256,
        staged,
    };
    artifacts.receipt.schema_version = EXE_INSTALL_CAPTURE_PREPARATION_SCHEMA.into();
    artifacts.receipt.project_id = project.metadata.name.clone();
    artifacts.receipt.project_revision_sha256 = project_revision_hash(&project).unwrap();
    artifacts.wsb_plan = fixed_exe_install_capture_wsb_plan(&artifacts.receipt.workspace, &capture);
    artifacts.receipt.wsb_plan_sha256 = canonical_hash(&artifacts.wsb_plan).unwrap();
    artifacts.receipt.exe_install_capture = Some(capture.clone());
    artifacts.run_plan = expected_exe_install_capture_run_plan(&artifacts.receipt).unwrap();
    artifacts.receipt.run_plan_sha256 = artifacts.run_plan.hash().unwrap();
    artifacts.validate().unwrap();
    capture.validate_project(&project).unwrap();
    assert_eq!(
        artifacts.run_plan.schema,
        aiw_orchestrator::EXE_INSTALL_CAPTURE_RUN_PLAN_SCHEMA
    );
    let machine_capture_hash = capture.capture_sha256().unwrap();
    let machine_plan_hash = artifacts.run_plan.hash().unwrap();
    let task = "Open and close installed executable";
    let operator_project =
        crate::exe_install_capture_report::installed_exe_operator_project(&project, task).unwrap();
    let operator_contract = InstalledExeOperatorContract {
        source_run_id: "previous-capture".into(),
        source_receipt_sha256: "a".repeat(64),
        source_evidence_root_hash: "b".repeat(64),
        source_guest_agent_sha256: "d".repeat(64),
        selected: InstalledExeCandidate {
            relative_path: "bin/tool.exe".into(),
            sha256: "c".repeat(64),
            size_bytes: 1024,
            architecture: aiw_schema::ApplicationArchitecture::X64,
        },
        task: task.into(),
        arguments: vec!["--literal".into()],
        window_wait_seconds: 30,
        operator_session_seconds: 120,
    };
    let mut installed = artifacts.clone();
    let operation = installed.receipt.exe_install_capture.as_mut().unwrap();
    operation.compiled = compile_exe_install_capture_operation(
        &operator_project,
        "capture",
        size,
        r"Vendor\Product",
        300,
        ExeInstallCaptureScope::MachineProgramFiles,
        Some(operator_contract),
    )
    .unwrap();
    assert_ne!(operation.capture_sha256().unwrap(), machine_capture_hash);
    assert!(
        installed.validate().is_err(),
        "new operator authority cannot reuse prior install-only approval"
    );
    let operation = installed.receipt.exe_install_capture.as_ref().unwrap();
    installed.receipt.schema_version = operation.preparation_schema().into();
    installed.receipt.project_revision_sha256 = project_revision_hash(&operator_project).unwrap();
    installed.run_plan = expected_exe_install_capture_run_plan(&installed.receipt).unwrap();
    installed.receipt.run_plan_sha256 = installed.run_plan.hash().unwrap();
    installed.validate().unwrap();
    installed
        .receipt
        .exe_install_capture
        .as_ref()
        .unwrap()
        .validate_project(&operator_project)
        .unwrap();
    assert_eq!(installed.wsb_plan, artifacts.wsb_plan);
    assert_ne!(installed.run_plan.hash().unwrap(), machine_plan_hash);
    assert_eq!(
        installed.run_plan.schema,
        aiw_orchestrator::INSTALLED_EXE_OPERATOR_RUN_PLAN_SCHEMA
    );
    let mut discovery = artifacts.clone();
    discovery
        .receipt
        .exe_install_capture
        .as_mut()
        .unwrap()
        .compiled = aiw_provider_wsb::exe_install_capture::compile_exe_install_location_discovery(
        &project, "capture", size, 300,
    )
    .unwrap();
    assert!(
        discovery.validate().is_err(),
        "discovery cannot reuse capture approval"
    );
    discovery.receipt.schema_version = discovery
        .receipt
        .exe_install_capture
        .as_ref()
        .unwrap()
        .preparation_schema()
        .into();
    discovery.run_plan = expected_exe_install_capture_run_plan(&discovery.receipt).unwrap();
    discovery.receipt.run_plan_sha256 = discovery.run_plan.hash().unwrap();
    discovery.validate().unwrap();
    assert_eq!(
        discovery.run_plan.schema,
        aiw_orchestrator::EXE_INSTALL_LOCATION_DISCOVERY_RUN_PLAN_SCHEMA
    );
    assert_eq!(
        serde_json::to_value(&discovery.run_plan).unwrap()["actions"][2]["locationDiscovery"],
        true
    );
    assert_ne!(discovery.run_plan.hash().unwrap(), machine_plan_hash);
    assert_eq!(discovery.wsb_plan, artifacts.wsb_plan);
    assert!(
        crate::exe_install_capture_report::installed_exe_operator_project_with_scope(
            &project,
            task,
            ExeInstallCaptureScope::MachineProgramFilesDiscovery
        )
        .is_err()
    );
    let mut user = artifacts.clone();
    let current = user.receipt.exe_install_capture.as_mut().unwrap();
    current.compiled = compile_exe_install_capture_with_scope(
        &project,
        "capture",
        size,
        r"Vendor\Product",
        300,
        ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms,
    )
    .unwrap();
    assert_ne!(current.capture_sha256().unwrap(), machine_capture_hash);
    assert_ne!(
        current.compiled.semantic_sha256,
        capture.compiled.semantic_sha256
    );
    assert!(
        user.validate().is_err(),
        "scope change cannot reuse machine receipt or approval"
    );
    let current = user.receipt.exe_install_capture.as_ref().unwrap();
    user.receipt.schema_version = current.preparation_schema().into();
    user.run_plan = expected_exe_install_capture_run_plan(&user.receipt).unwrap();
    user.receipt.run_plan_sha256 = user.run_plan.hash().unwrap();
    user.validate().unwrap();
    user.receipt
        .exe_install_capture
        .as_ref()
        .unwrap()
        .validate_project(&project)
        .unwrap();
    assert_eq!(
        user.run_plan.schema,
        aiw_orchestrator::CURRENT_USER_EXE_INSTALL_CAPTURE_RUN_PLAN_SCHEMA
    );
    assert_eq!(
        user.wsb_plan, artifacts.wsb_plan,
        "same protected guest mapping; scope is the reviewed runtime contract"
    );
    assert_ne!(user.run_plan.hash().unwrap(), machine_plan_hash);
    assert!(
        crate::exe_install_capture_report::installed_exe_operator_project_with_scope(
            &project,
            task,
            ExeInstallCaptureScope::MachineProgramFilesX86,
        )
        .is_ok()
    );
    let mut x86 = artifacts.clone();
    let mut x86_project = project.clone();
    let aiw_schema::ApplicationSource::Exe(source) = &mut x86_project.application else {
        unreachable!()
    };
    source.architecture = aiw_schema::ApplicationArchitecture::X86;
    let scoped = x86.receipt.exe_install_capture.as_mut().unwrap();
    scoped.compiled = compile_exe_install_capture_with_scope(
        &x86_project,
        "capture",
        size,
        r"Vendor\Product",
        300,
        ExeInstallCaptureScope::MachineProgramFilesX86,
    )
    .unwrap();
    let scoped_hash = scoped.capture_sha256().unwrap();
    assert_ne!(scoped_hash, machine_capture_hash);
    assert!(
        x86.validate().is_err(),
        "x86 scope cannot reuse machine receipt"
    );
    let scoped = x86.receipt.exe_install_capture.as_ref().unwrap();
    x86.receipt.schema_version = scoped.preparation_schema().into();
    x86.receipt.project_revision_sha256 = project_revision_hash(&x86_project).unwrap();
    x86.run_plan = expected_exe_install_capture_run_plan(&x86.receipt).unwrap();
    x86.receipt.run_plan_sha256 = x86.run_plan.hash().unwrap();
    x86.validate().unwrap();
    assert_eq!(
        x86.run_plan.schema,
        aiw_orchestrator::MACHINE_X86_EXE_INSTALL_CAPTURE_RUN_PLAN_SCHEMA
    );
    assert_ne!(x86.run_plan.hash().unwrap(), machine_plan_hash);
    assert_eq!(x86.wsb_plan, artifacts.wsb_plan);
    let scoped = x86.receipt.exe_install_capture.as_ref().unwrap();
    scoped.validate_project(&x86_project).unwrap();
    assert!(scoped.validate_project(&project).is_err());
    let mixed_installed_project =
        crate::exe_install_capture_report::installed_exe_operator_project_with_scope(
            &x86_project,
            task,
            ExeInstallCaptureScope::MachineProgramFilesX86,
        )
        .unwrap();
    let mut mixed_installed = x86.clone();
    let mut mixed_contract = installed
        .receipt
        .exe_install_capture
        .as_ref()
        .unwrap()
        .compiled
        .operator
        .clone()
        .unwrap();
    mixed_contract.selected.architecture = aiw_schema::ApplicationArchitecture::X86;
    mixed_installed
        .receipt
        .exe_install_capture
        .as_mut()
        .unwrap()
        .compiled = compile_exe_install_capture_operation(
        &mixed_installed_project,
        "capture",
        size,
        r"Vendor\Product",
        300,
        ExeInstallCaptureScope::MachineProgramFilesX86,
        Some(mixed_contract),
    )
    .unwrap();
    assert!(
        mixed_installed.validate().is_err(),
        "capture-only V5 approval cannot launch installed app"
    );
    mixed_installed.receipt.schema_version = mixed_installed
        .receipt
        .exe_install_capture
        .as_ref()
        .unwrap()
        .preparation_schema()
        .into();
    mixed_installed.receipt.project_revision_sha256 =
        project_revision_hash(&mixed_installed_project).unwrap();
    mixed_installed.run_plan =
        expected_exe_install_capture_run_plan(&mixed_installed.receipt).unwrap();
    mixed_installed.receipt.run_plan_sha256 = mixed_installed.run_plan.hash().unwrap();
    mixed_installed.validate().unwrap();
    assert_eq!(
        mixed_installed.run_plan.schema,
        aiw_orchestrator::MACHINE_MIXED_INSTALLED_EXE_OPERATOR_RUN_PLAN_SCHEMA
    );
    assert_ne!(
        mixed_installed.run_plan.hash().unwrap(),
        x86.run_plan.hash().unwrap()
    );
    assert_eq!(mixed_installed.wsb_plan, x86.wsb_plan);
    let action = serde_json::to_value(&mixed_installed.run_plan).unwrap();
    assert_eq!(action["actions"][2]["machineX86"], true);
    assert_eq!(action["actions"][2]["installedOperator"], true);
    assert!(action["actions"][2].get("locationDiscovery").is_none());
    let mut user_mixed = x86.clone();
    let scoped = user_mixed.receipt.exe_install_capture.as_mut().unwrap();
    scoped.compiled = compile_exe_install_capture_with_scope(
        &x86_project,
        "capture",
        size,
        r"Vendor\Product",
        300,
        ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe,
    )
    .unwrap();
    assert_ne!(scoped.capture_sha256().unwrap(), scoped_hash);
    assert!(
        user_mixed.validate().is_err(),
        "user scope cannot reuse machine V5 approval"
    );
    user_mixed.run_plan = expected_exe_install_capture_run_plan(&user_mixed.receipt).unwrap();
    user_mixed.receipt.run_plan_sha256 = user_mixed.run_plan.hash().unwrap();
    user_mixed.validate().unwrap();
    assert_eq!(user_mixed.run_plan.schema, x86.run_plan.schema);
    assert_ne!(
        user_mixed.run_plan.hash().unwrap(),
        x86.run_plan.hash().unwrap()
    );
    let action = serde_json::to_value(&user_mixed.run_plan).unwrap();
    assert_eq!(action["actions"][2]["currentUserMixedPe"], true);
    assert_eq!(action["actions"][2]["currentUser"], true);
    assert!(action["actions"][2].get("machineX86").is_none());
    let mixed_user_project =
        crate::exe_install_capture_report::installed_exe_operator_project_with_scope(
            &x86_project,
            task,
            ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe,
        )
        .unwrap();
    let mut mixed_user_operator = user_mixed.clone();
    let operation = mixed_user_operator
        .receipt
        .exe_install_capture
        .as_mut()
        .unwrap();
    operation.compiled = compile_exe_install_capture_operation(
        &mixed_user_project,
        "capture",
        size,
        r"Vendor\Product",
        300,
        ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe,
        mixed_installed
            .receipt
            .exe_install_capture
            .as_ref()
            .unwrap()
            .compiled
            .operator
            .clone(),
    )
    .unwrap();
    assert!(
        mixed_user_operator.validate().is_err(),
        "capture-only approval cannot authorize installed use"
    );
    mixed_user_operator.receipt.schema_version = mixed_user_operator
        .receipt
        .exe_install_capture
        .as_ref()
        .unwrap()
        .preparation_schema()
        .into();
    mixed_user_operator.receipt.project_revision_sha256 =
        project_revision_hash(&mixed_user_project).unwrap();
    mixed_user_operator.run_plan =
        expected_exe_install_capture_run_plan(&mixed_user_operator.receipt).unwrap();
    mixed_user_operator.receipt.run_plan_sha256 = mixed_user_operator.run_plan.hash().unwrap();
    mixed_user_operator.validate().unwrap();
    let operation = mixed_user_operator
        .receipt
        .exe_install_capture
        .as_ref()
        .unwrap();
    operation.validate_project(&mixed_user_project).unwrap();
    assert_eq!(
        operation.preparation_schema(),
        CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_PREPARATION_SCHEMA
    );
    assert_eq!(
        operation.import_schema(),
        aiw_orchestrator::WSB_CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_IMPORT_SCHEMA
    );
    assert_eq!(
        operation.start_schema(),
        "aiw.dev/wsb-exe-install-capture-start/v8"
    );
    assert_eq!(
        mixed_user_operator.run_plan.schema,
        aiw_orchestrator::CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_RUN_PLAN_SCHEMA
    );
    assert_ne!(
        mixed_user_operator.run_plan.hash().unwrap(),
        user_mixed.run_plan.hash().unwrap()
    );
    assert_ne!(
        mixed_user_operator.run_plan.hash().unwrap(),
        mixed_installed.run_plan.hash().unwrap()
    );
    let user_operator_project =
        crate::exe_install_capture_report::installed_exe_operator_project_with_scope(
            &project,
            task,
            ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms,
        )
        .unwrap();
    let mut user_operator = user.clone();
    let operation = user_operator.receipt.exe_install_capture.as_mut().unwrap();
    operation.compiled = compile_exe_install_capture_operation(
        &user_operator_project,
        "capture",
        size,
        r"Vendor\Product",
        300,
        ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms,
        installed
            .receipt
            .exe_install_capture
            .as_ref()
            .unwrap()
            .compiled
            .operator
            .clone(),
    )
    .unwrap();
    assert!(
        user_operator.validate().is_err(),
        "current-user install-only plan cannot authorize the later installed app test"
    );
    let operation = user_operator.receipt.exe_install_capture.as_ref().unwrap();
    user_operator.receipt.schema_version = operation.preparation_schema().into();
    user_operator.receipt.project_revision_sha256 =
        project_revision_hash(&user_operator_project).unwrap();
    user_operator.run_plan = expected_exe_install_capture_run_plan(&user_operator.receipt).unwrap();
    user_operator.receipt.run_plan_sha256 = user_operator.run_plan.hash().unwrap();
    user_operator.validate().unwrap();
    let operation = user_operator.receipt.exe_install_capture.as_ref().unwrap();
    operation.validate_project(&user_operator_project).unwrap();
    assert_eq!(
        operation.preparation_schema(),
        CURRENT_USER_INSTALLED_EXE_OPERATOR_PREPARATION_SCHEMA
    );
    assert_eq!(
        operation.import_schema(),
        aiw_orchestrator::WSB_CURRENT_USER_INSTALLED_EXE_OPERATOR_IMPORT_SCHEMA
    );
    assert_eq!(
        operation.start_schema(),
        "aiw.dev/wsb-exe-install-capture-start/v4"
    );
    assert_eq!(
        user_operator.run_plan.schema,
        aiw_orchestrator::CURRENT_USER_INSTALLED_EXE_OPERATOR_RUN_PLAN_SCHEMA
    );
    assert_eq!(user_operator.wsb_plan, installed.wsb_plan);
    assert_ne!(
        user_operator.run_plan.hash().unwrap(),
        installed.run_plan.hash().unwrap()
    );
    assert_ne!(
        user_operator.run_plan.hash().unwrap(),
        user.run_plan.hash().unwrap()
    );
    for (root, timeout) in [(r"Vendor\Other", 300), (r"Vendor\Product", 301)] {
        let mut drift = artifacts.clone();
        drift.receipt.exe_install_capture.as_mut().unwrap().compiled =
            compile_exe_install_capture(&project, "capture", size, root, timeout).unwrap();
        assert!(drift.validate().is_err());
    }
    let mut changed = serde_json::to_value(&project).unwrap();
    changed["application"]["silentArguments"] = serde_json::json!(["/other"]);
    assert!(
        capture
            .validate_project(&serde_json::from_value(changed).unwrap())
            .is_err()
    );
    let mut wrong_mapped = artifacts.clone();
    wrong_mapped.wsb_plan.mappings[1].host_folder =
        provider_path(&capture.intake_receipt.mapped_directory().final_path);
    assert!(wrong_mapped.validate().is_err());
    let mut staged_drift = artifacts.clone();
    staged_drift
        .receipt
        .exe_install_capture
        .as_mut()
        .unwrap()
        .staged
        .file
        .file_id = "f".repeat(32);
    assert!(staged_drift.validate().is_err());
    let mut wrong_source = artifacts.clone();
    let changed = wrong_source.receipt.exe_install_capture.as_mut().unwrap();
    let AssessmentIntakeReceipt::Exe(receipt) = &mut changed.intake_receipt else {
        unreachable!()
    };
    receipt.sha256 = "f".repeat(64);
    receipt.source.sha256 = receipt.sha256.clone();
    changed.intake_receipt_sha256 = hex::encode(Sha256::digest(
        serde_json::to_vec(&changed.intake_receipt).unwrap(),
    ));
    assert!(wrong_source.validate().is_err());
}

#[test]
fn portable_operator_preparation_is_distinct_and_rejects_review_drift() {
    use super::portable_operator::*;
    let (project, assessment, identity) = fixture();
    let mut artifacts = build(&project, assessment.clone(), &identity).unwrap();
    let mut value = serde_json::to_value(project).unwrap();
    value["candidates"].as_array_mut().unwrap().truncate(1);
    value["scenarios"][0]["steps"] = serde_json::json!([
        {"type":"install"},
        {"type":"launch","entrypoint":"main","arguments":[]},
        {"type":"waitForProcess","image":"tool.exe","timeoutSeconds":30},
        {"type":"waitForUserClose","timeoutSeconds":120},
        {"type":"expectExitCode","value":0}
    ]);
    let project: Project = serde_json::from_value(value).unwrap();
    let AssessmentIntakeReceipt::Portable(portable) = &assessment.intake_receipt else {
        panic!("portable fixture");
    };
    let compiled = aiw_provider_wsb::operator_session::compile_operator_session(
        &project,
        "workflow",
        &portable.source_manifest,
    )
    .unwrap();
    let session = WsbPortableOperatorSession {
        scenario_id: "workflow".into(),
        compiled,
        intake_receipt: assessment.intake_receipt,
        intake_receipt_sha256: assessment.intake_receipt_sha256,
        staged_artifact_input: None,
    };
    artifacts.receipt.application_assessment = None;
    artifacts.receipt.portable_operator_session = Some(session.clone());
    artifacts.receipt.schema_version = PORTABLE_OPERATOR_PREPARATION_SCHEMA.into();
    artifacts.receipt.project_revision_sha256 = project_revision_hash(&project).unwrap();
    artifacts.wsb_plan = fixed_operator_wsb_plan(&artifacts.receipt.workspace, &session);
    artifacts.receipt.wsb_plan_sha256 = canonical_hash(&artifacts.wsb_plan).unwrap();
    artifacts.run_plan = expected_operator_run_plan(&artifacts.receipt).unwrap();
    artifacts.receipt.run_plan_sha256 = artifacts.run_plan.hash().unwrap();
    artifacts.validate().unwrap();
    session.validate_project(&project).unwrap();
    assert_eq!(
        artifacts.run_plan.schema,
        aiw_orchestrator::PORTABLE_OPERATOR_RUN_PLAN_SCHEMA
    );
    assert!(
        serde_json::to_value(&artifacts.run_plan.actions[2])
            .unwrap()
            .get("classicAppContainer")
            .is_none()
    );
    assert!(
        serde_json::to_value(&artifacts.run_plan.actions[2])
            .unwrap()
            .get("measuredFileCheck")
            .is_none()
    );
    assert!(
        serde_json::to_value(&session)
            .unwrap()
            .get("stagedArtifactInput")
            .is_none()
    );
    assert!(
        serde_json::to_value(&session.compiled)
            .unwrap()
            .get("mode")
            .is_none()
    );
    assert_eq!(artifacts.wsb_plan.mappings.len(), 3);
    assert_eq!(
        artifacts.wsb_plan.mappings[1].sandbox_folder,
        r"C:\AIW\Input\App"
    );
    assert!(artifacts.receipt.msi.is_none());
    let mut wrong_scenario = artifacts.clone();
    wrong_scenario
        .receipt
        .portable_operator_session
        .as_mut()
        .unwrap()
        .scenario_id = "other-reviewed-scenario".into();
    assert!(wrong_scenario.validate().is_err());
    let mut wrong = artifacts.clone();
    wrong.wsb_plan.mappings[1].sandbox_folder = r"C:\AIW\Input\Other".into();
    wrong.receipt.wsb_plan_sha256 = canonical_hash(&wrong.wsb_plan).unwrap();
    assert!(wrong.validate().is_err());
    let mut wrong = artifacts.clone();
    wrong
        .receipt
        .portable_operator_session
        .as_mut()
        .unwrap()
        .intake_receipt_sha256 = "f".repeat(64);
    assert!(wrong.validate().is_err());
    let mut wrong = artifacts.clone();
    wrong.run_plan.trust_deltas[0] = aiw_orchestrator::APPLICATION_ASSESSMENT_TRUST_DELTA.into();
    assert!(wrong.run_plan.ensure_current().is_err());

    // Repeat the exact measured source/task in the other requested boundary.
    // No application name, recipe, user-entered path or prior approval is used.
    use crate::portable_operator_report::{
        opposite_operator_project, same_operator_comparison_contract,
    };
    let opposite = opposite_operator_project(&project, session.compiled.mode).unwrap();
    assert_eq!(opposite.application, project.application);
    assert_eq!(opposite.scenarios, project.scenarios);
    assert_eq!(
        opposite_operator_project(&opposite, AssessmentMode::ClassicAppContainer).unwrap(),
        project
    );
    let AssessmentIntakeReceipt::Portable(portable) = &session.intake_receipt else {
        panic!("portable fixture");
    };
    let mut restricted_session = session.clone();
    restricted_session.compiled = aiw_provider_wsb::operator_session::compile_operator_session(
        &opposite,
        &session.scenario_id,
        &portable.source_manifest,
    )
    .unwrap();
    assert!(restricted_session.compiled.is_restricted());
    assert_ne!(
        restricted_session.compiled.semantic_sha256,
        session.compiled.semantic_sha256
    );
    assert_eq!(
        restricted_session.compiled.arguments,
        session.compiled.arguments
    );
    assert_eq!(restricted_session.compiled.path, session.compiled.path);
    assert_eq!(
        restricted_session.compiled.portable_manifest_sha256,
        session.compiled.portable_manifest_sha256
    );
    let other = &restricted_session.compiled;
    assert!(same_operator_comparison_contract(
        other, other, "task", "task", "agent", "agent"
    ));
    assert!(!same_operator_comparison_contract(
        other,
        &session.compiled,
        "task",
        "task",
        "agent",
        "agent"
    ));
    assert!(!same_operator_comparison_contract(
        other,
        other,
        "task",
        "changed task",
        "agent",
        "agent"
    ));
    assert!(!same_operator_comparison_contract(
        other, other, "task", "task", "agent", "other"
    ));
    for changed in [
        {
            let mut v = other.clone();
            v.arguments.push("different".into());
            v
        },
        {
            let mut v = other.clone();
            v.window_wait_seconds += 1;
            v
        },
        {
            let mut v = other.clone();
            v.operator_session_seconds += 1;
            v
        },
        {
            let mut v = other.clone();
            v.path = "other.exe".into();
            v
        },
        {
            let mut v = other.clone();
            v.portable_manifest_sha256 = "f".repeat(64);
            v
        },
    ] {
        assert!(!same_operator_comparison_contract(
            other, &changed, "task", "task", "agent", "agent"
        ));
    }
    let mut restricted = artifacts.clone();
    restricted.receipt.portable_operator_session = Some(restricted_session.clone());
    restricted.receipt.project_revision_sha256 = project_revision_hash(&opposite).unwrap();
    restricted.run_plan = expected_operator_run_plan(&restricted.receipt).unwrap();
    restricted.receipt.run_plan_sha256 = restricted.run_plan.hash().unwrap();
    restricted.validate().unwrap();
    restricted_session.validate_project(&opposite).unwrap();
    assert_eq!(
        serde_json::to_value(&restricted.run_plan.actions[2]).unwrap()["classicAppContainer"],
        true
    );
    assert_eq!(
        restricted.run_plan.trust_deltas[0],
        aiw_orchestrator::RESTRICTED_PORTABLE_OPERATOR_TRUST_DELTA
    );
    let mut old_scope = restricted.run_plan.clone();
    old_scope.trust_deltas[0] = aiw_orchestrator::PORTABLE_OPERATOR_TRUST_DELTA.into();
    assert!(old_scope.ensure_current().is_err());
    let mut both_modes = restricted.run_plan.clone();
    both_modes
        .trust_deltas
        .push(aiw_orchestrator::PORTABLE_OPERATOR_TRUST_DELTA.into());
    assert!(both_modes.ensure_current().is_err());
    let mut wrong_mode = restricted.clone();
    if let PlannedAction::ExecuteWindowsSandboxPortableOperatorSession {
        classic_app_container,
        ..
    } = &mut wrong_mode.run_plan.actions[2]
    {
        *classic_app_container = false;
    } else {
        panic!("operator plan")
    }
    assert!(wrong_mode.validate().is_err());

    // Optional measured artifact is the same typed contract in both modes.
    // Staged native input identity is bound into the approved session hash;
    // prior no-artifact plan and receipt retain their exact wire shape.
    let input = aiw_schema::OperatorArtifactFile {
        leaf: "input.bin".into(),
        sha256: "a".repeat(64),
        size_bytes: 3,
    };
    let artifact = aiw_schema::OperatorArtifactContract {
        input: Some(input.clone()),
        output: aiw_schema::OperatorArtifactFile {
            leaf: "output.bin".into(),
            sha256: hex::encode(Sha256::digest(b"done")),
            size_bytes: 4,
        },
    };
    let mut file_project = project.clone();
    let steps = &mut file_project.scenarios[0].steps;
    steps.insert(
        steps.len() - 1,
        aiw_schema::ScenarioStep::VerifyOperatorArtifact {
            contract: artifact.clone(),
        },
    );
    let mut file_session = session.clone();
    file_session.compiled = aiw_provider_wsb::operator_session::compile_operator_session(
        &file_project,
        &session.scenario_id,
        &portable.source_manifest,
    )
    .unwrap();
    assert_eq!(
        file_session.compiled.operator_artifact.as_ref(),
        Some(&artifact)
    );
    assert!(file_session.validate(&artifacts.receipt.workspace).is_err());
    let path = format!(
        "{}\\{}",
        artifacts.receipt.workspace.tools.final_path,
        aiw_provider_wsb::OPERATOR_ARTIFACT_INPUT_FILE
    );
    let mut identity = super::tests::identity(&path, '9');
    identity.volume_serial_number = artifacts
        .receipt
        .workspace
        .tools
        .volume_serial_number
        .clone();
    file_session.staged_artifact_input = Some(WsbStagedAuxiliaryInput {
        staged_payload: BinaryIdentity {
            canonical_path: path,
            sha256: input.sha256.clone(),
            size_bytes: input.size_bytes,
            version: None,
            signature_status: ReadinessState::Unknown,
        },
        staged_identity: identity,
    });
    file_session.validate(&artifacts.receipt.workspace).unwrap();
    file_session.validate_project(&file_project).unwrap();
    let mut rebound = file_session.clone();
    rebound
        .staged_artifact_input
        .as_mut()
        .unwrap()
        .staged_identity
        .file_id = "a".repeat(32);
    assert_ne!(
        file_session.session_sha256().unwrap(),
        rebound.session_sha256().unwrap()
    );
    let mut wrong_input = file_session.clone();
    wrong_input
        .staged_artifact_input
        .as_mut()
        .unwrap()
        .staged_payload
        .sha256 = "f".repeat(64);
    assert!(wrong_input.validate(&artifacts.receipt.workspace).is_err());
    let mut unexpected = session.clone();
    unexpected.staged_artifact_input = file_session.staged_artifact_input.clone();
    assert!(unexpected.validate(&artifacts.receipt.workspace).is_err());
    let mut file_artifacts = artifacts.clone();
    file_artifacts.receipt.portable_operator_session = Some(file_session.clone());
    file_artifacts.receipt.project_revision_sha256 = project_revision_hash(&file_project).unwrap();
    file_artifacts.run_plan = expected_operator_run_plan(&file_artifacts.receipt).unwrap();
    file_artifacts.receipt.run_plan_sha256 = file_artifacts.run_plan.hash().unwrap();
    file_artifacts.validate().unwrap();
    assert_eq!(
        serde_json::to_value(&file_artifacts.run_plan.actions[2]).unwrap()["measuredFileCheck"],
        true
    );
    assert!(
        file_artifacts
            .run_plan
            .trust_deltas
            .iter()
            .any(|delta| delta == aiw_orchestrator::PORTABLE_OPERATOR_ARTIFACT_TRUST_DELTA)
    );
    let mut no_scope = file_artifacts.run_plan.clone();
    no_scope
        .trust_deltas
        .retain(|delta| delta != aiw_orchestrator::PORTABLE_OPERATOR_ARTIFACT_TRUST_DELTA);
    assert!(no_scope.ensure_current().is_err());
    let alternate = opposite_operator_project(&file_project, AssessmentMode::Ordinary).unwrap();
    let expected_other = aiw_provider_wsb::operator_session::compile_operator_session(
        &alternate,
        &session.scenario_id,
        &portable.source_manifest,
    )
    .unwrap();
    let mut changed_contract = expected_other.clone();
    changed_contract
        .operator_artifact
        .as_mut()
        .unwrap()
        .output
        .sha256 = "f".repeat(64);
    assert!(!same_operator_comparison_contract(
        &expected_other,
        &changed_contract,
        "task",
        "task",
        "agent",
        "agent"
    ));
    #[cfg(windows)]
    {
        let root = super::tests::TempDir::new("portable-operator-artifact-completion");
        crate::portable_operator_report::comparison_tests::assert_artifact_receipt_controls(
            &root.0,
            &file_session.compiled,
        );
    }
}
