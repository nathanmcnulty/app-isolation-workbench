#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use aiw_evidence::canonical_json_bytes;
use aiw_orchestrator::{
    ApprovalRecord, PlannedAction, RunLayout, RunLifecycleKind, RunOutcome, RunPlan, RunResult,
    WSB_PLANNING_IMPORT_RECEIPT_SCHEMA_VERSION, WsbPlanningImportReceipt, WsbPlanningImportStatus,
    project_revision_hash,
};
use aiw_schema::Project;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "aiw-cli-integration-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn aiw() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aiw"))
}

fn discard_prepared_command(
    cli: &Path,
    root: &Path,
    run_id: &str,
    project: &Path,
    pin: &str,
) -> Command {
    let mut command = Command::new(cli);
    command
        .args(["admin", "discard-prepared-wsb", "--root"])
        .arg(root)
        .args(["--run-id", run_id, "--project"])
        .arg(project)
        .args([
            "--guest-agent-sha256",
            pin,
            "--requested-by",
            "fixture-operator",
            "--requested-at",
            "2026-11-28T12:02:00Z",
            "--completed-at",
            "2026-11-28T12:03:00Z",
        ]);
    command
}

#[test]
fn prepared_discard_rejects_untyped_authority_and_leaves_an_unrelated_directory_untouched() {
    let temp = TempDir::new();
    let project = temp.path().join("project.yaml");
    fs::write(
        &project,
        include_bytes!("../../../examples/minimal.aiw.yaml"),
    )
    .unwrap();
    let root = temp.path().join("unrelated");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("keep.txt"), b"unrelated").unwrap();
    let pin = "a".repeat(64);
    for option in ["--force", "--provider", "--delete-list"] {
        let output = discard_prepared_command(&aiw(), &root, "run-one", &project, &pin)
            .arg(option)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["code"], "AIW_CLI_ARGUMENT_INVALID");
    }
    let output = discard_prepared_command(&aiw(), &root, "run-one", &project, &pin)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    let code = if cfg!(windows) {
        "AIW_WSB_PREPARED_DISCARD_REFUSED"
    } else {
        "AIW_WINDOWS_REQUIRED"
    };
    assert_eq!(error["code"], code);
    assert_eq!(fs::read(root.join("keep.txt")).unwrap(), b"unrelated");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);
}

#[cfg(windows)]
#[test]
#[ignore = "requires a supported Windows Sandbox provider with an empty session list on a disposable worker"]
fn native_admin_discard_prepared_wsb() {
    let temp = TempDir::new();
    let project = temp.path().join("project.yaml");
    fs::write(
        &project,
        include_bytes!("../../../examples/minimal.aiw.yaml"),
    )
    .unwrap();
    let parent = aiw_windows_platform::CreatedWorkspaceDirectory::create_protected(
        &temp.path().canonicalize().unwrap(),
        "authority",
    )
    .unwrap();
    let parent_path = parent.final_path().to_owned();
    drop(parent);
    // The opt-in proof can run on a disposable worker with relocated binaries.
    let cli = std::env::var_os("AIW_NATIVE_DISCARD_CLI").map_or_else(aiw, PathBuf::from);
    let cli = cli.canonicalize().unwrap();
    let agent = &cli;
    let pin = hex::encode(Sha256::digest(fs::read(agent).unwrap()));
    let run_id = "admin-discard-control";

    let prepare = Command::new(&cli)
        .args(["run", "prepare-wsb", "--run-id", run_id, "--project"])
        .arg(&project)
        .arg("--guest-agent")
        .arg(agent)
        .args(["--guest-agent-sha256", &pin, "--workspace-parent"])
        .arg(&parent_path)
        .args(["--created-at", "2026-11-28T12:00:00Z"])
        .output()
        .unwrap();
    assert!(
        prepare.status.success(),
        "{}",
        String::from_utf8_lossy(&prepare.stderr)
    );
    let prepared: Value = serde_json::from_slice(&prepare.stdout).unwrap();
    let root = PathBuf::from(prepared["workspaceRoot"].as_str().unwrap());
    assert_eq!(prepared["runId"], run_id);
    let import = Command::new(&cli)
        .args(["run", "import-prepared-wsb", "--workspace"])
        .arg(&root)
        .arg("--project")
        .arg(&project)
        .args([
            "--guest-agent-sha256",
            &pin,
            "--imported-at",
            "2026-11-28T12:01:00Z",
        ])
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );

    let sibling = parent_path.join("keep.txt");
    fs::write(&sibling, b"unrelated").unwrap();
    let wrong_pin = discard_prepared_command(&cli, &root, run_id, &project, &"0".repeat(64))
        .output()
        .unwrap();
    assert!(!wrong_pin.status.success());
    let occupied_output = root.join("output").join("keep.txt");
    fs::write(&occupied_output, b"output").unwrap();
    let refused = discard_prepared_command(&cli, &root, run_id, &project, &pin)
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert_eq!(fs::read(&occupied_output).unwrap(), b"output");
    assert!(
        !root
            .join("runs")
            .join(run_id)
            .join("wsb-revocation.json")
            .exists()
    );
    fs::remove_file(&occupied_output).unwrap();

    let first = discard_prepared_command(&cli, &root, run_id, &project, &pin)
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let result: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(result["runId"], run_id);
    assert_eq!(result["disposedObjectCount"], 19);
    let receipt = fs::read(result["terminalReceiptPath"].as_str().unwrap()).unwrap();
    assert_eq!(
        result["terminalReceiptSha256"],
        hex::encode(Sha256::digest(&receipt))
    );
    eprintln!("verified CLI terminal result: {result}");
    let receipt: Value = serde_json::from_slice(&receipt).unwrap();
    assert!(
        !Path::new(
            receipt["physicalDisposition"]["tombstonePath"]
                .as_str()
                .unwrap()
        )
        .exists()
    );
    assert!(!root.exists());
    assert_eq!(fs::read(sibling).unwrap(), b"unrelated");

    let repeat = discard_prepared_command(&cli, &root, run_id, &project, &pin)
        .output()
        .unwrap();
    assert!(
        repeat.status.success(),
        "{}",
        String::from_utf8_lossy(&repeat.stderr)
    );
    assert_eq!(repeat.stdout, first.stdout);
    let wrong_pin = discard_prepared_command(&cli, &root, run_id, &project, &"0".repeat(64))
        .output()
        .unwrap();
    assert!(!wrong_pin.status.success());
    assert!(!root.exists());
}

#[test]
fn replay_provenance_is_opt_in_on_the_existing_assessment_report_command() {
    let output = Command::new(aiw())
        .args(["application", "report-assessment", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("--include-replay-provenance"));
    let usage = help
        .lines()
        .find(|line| line.starts_with("Usage:"))
        .unwrap();
    assert!(!usage.contains("--include-replay-provenance"));
}

#[test]
#[cfg(windows)]
fn malformed_replay_manifest_reports_a_parse_location_without_writes() {
    let temp = TempDir::new();
    let root =
        aiw_windows_platform::CreatedWorkspaceDirectory::create_protected(temp.path(), "package")
            .unwrap();
    let package = root.final_path().to_path_buf();
    let manifest = package.join("package.json");
    let bytes = b"{\n  \"schemaVersion\" = \"synthetic-data\"\n}";
    let mut file = root.create_file_new("package.json").unwrap();
    file.as_file_mut().write_all(bytes).unwrap();
    file.as_file_mut().sync_all().unwrap();
    drop(file);
    drop(root);

    let output = Command::new(aiw())
        .args(["application", "verify-assessment-package", "--package"])
        .arg(&package)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "AIW_REPLAY_MANIFEST_PARSE_FAILED");
    assert_eq!(error["stage"], "replayManifest");
    assert_eq!(error["retryable"], false);
    let detail = error["detail"].as_str().unwrap();
    assert!(detail.contains("package.json: invalid JSON syntax at line 2, column "));
    assert!(!detail.contains("synthetic-data"));
    assert_eq!(fs::read(&manifest).unwrap(), bytes);
    assert_eq!(fs::read_dir(&package).unwrap().count(), 1);
}

#[test]
#[cfg(windows)]
fn standalone_exe_source_refusals_are_visible_in_plan_and_prepare() {
    let temp = TempDir::new();
    let project = temp.path().join("project.json");
    let settings = temp.path().join("settings.json");
    let inputs = temp.path().join("inputs.json");
    let agent = temp.path().join("agent.exe");
    let evidence = temp.path().join("evidence");
    let wrong_extension = temp.path().join("private-source.exebak");
    let download = temp.path().join("private-download.exe");
    let payload = b"inert standalone EXE source fixture";
    let agent_payload = b"inert first-party agent fixture";
    for path in [&wrong_extension, &download] {
        fs::write(path, payload).unwrap();
    }
    fs::write(
        format!("{}:Zone.Identifier", download.display()),
        b"[ZoneTransfer]\r\nZoneId=3\r\n",
    )
    .unwrap();
    fs::write(&agent, agent_payload).unwrap();
    fs::write(&inputs, b"{}").unwrap();
    fs::create_dir(&evidence).unwrap();
    fs::write(
        &project,
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": aiw_schema::PROJECT_SCHEMA_VERSION, "kind": aiw_schema::PROJECT_KIND,
            "metadata": {"name": "synthetic-exe", "displayName": "Inert EXE control", "owner": "local"},
            "application": {"type": "exe", "path": "control.exe",
                "sha256": hex::encode(Sha256::digest(payload)), "architecture": "x64",
                "entryPoints": [{"id": "main", "path": "payload.exe"}]},
            "isolationIntent": {"runtimeBoundary": "windowsSandbox", "network": "blocked",
                "allowClipboard": false, "allowHostFileAccess": false, "allowHostRegistryAccess": false,
                "requireDescendantCoverage": false},
            "candidates": [{"id": "ordinary", "type": "unpackagedBaseline", "config": {"type": "baseline"}}],
            "scenarios": [{"id": "workflow", "description": "Inert source refusal",
                "steps": [{"type": "launch", "entrypoint": "main"}, {"type": "expectExitCode", "value": 0}]}],
            "assertions": {"requireEffectiveBackendMatch": true, "requireTargetTokenEvidence": true,
                "requireExpectedChildCoverage": false, "requireOfflineCanaryDenied": false,
                "failOnEvidenceTruncation": true}
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &settings,
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": aiw_provider_wsb::assessment::ASSESSMENT_SETTINGS_SCHEMA,
            "scenarioId": "workflow", "candidateId": "ordinary", "workingDirectory": ".",
            "inputs": [], "assertions": [{"id": "stderr", "target": {"type": "stderr", "launchStep": 1},
                "expectedSizeBytes": 0}],
            "totalTimeoutSeconds": 60, "processTimeoutSeconds": 20,
            "stdoutMaxBytes": 4096, "stderrMaxBytes": 4096, "fileMaxBytes": 8192
        }))
        .unwrap(),
    )
    .unwrap();

    for (source, expected) in [
        (&wrong_extension, "must have an .exe extension"),
        (
            &download,
            "application import --kind exe --archive-download-metadata",
        ),
    ] {
        let assessment = |command| {
            let mut cli = Command::new(aiw());
            cli.args(["application", command, "--project"])
                .arg(&project)
                .arg("--settings")
                .arg(&settings)
                .arg("--source")
                .arg(source);
            cli
        };
        let plan = assessment("plan-assessment").output().unwrap();
        assert!(plan.status.success(), "{plan:?}");
        assert!(plan.stderr.is_empty());
        let out = String::from_utf8(plan.stdout).unwrap();
        let preview: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(preview["compiled"], Value::Null);
        assert_eq!(preview["sourceManifest"], Value::Null);
        assert_eq!(preview["providerCalls"], 0);
        assert_eq!(preview["applicationExecutions"], 0);
        let blockers = preview["blockers"].as_array().unwrap();
        assert_eq!(blockers.len(), 1);
        assert_eq!(blockers[0]["code"], "unsupportedSource");
        let guidance = blockers[0]["message"].as_str().unwrap();
        assert!(guidance.contains(expected), "{guidance}");

        let prepare = assessment("prepare-assessment")
            .arg("--inputs")
            .arg(&inputs)
            .arg("--guest-agent")
            .arg(&agent)
            .arg("--guest-agent-sha256")
            .arg(hex::encode(Sha256::digest(agent_payload)))
            .arg("--evidence-parent")
            .arg(&evidence)
            .args(["--operator", "local"])
            .output()
            .unwrap();
        assert_eq!(prepare.status.code(), Some(1), "{prepare:?}");
        assert!(prepare.stdout.is_empty());
        let err = String::from_utf8(prepare.stderr).unwrap();
        let refusal: Value = serde_json::from_str(&err).unwrap();
        assert_eq!(refusal["code"], "AIW_ASSESSMENT_EXE_SOURCE_REFUSED");
        assert_eq!(refusal["stage"], "assessmentSource");
        assert_eq!(refusal["runId"], Value::Null);
        assert_eq!(refusal["retryable"], false);
        assert_eq!(refusal["remediation"], guidance);
        let leaf = source.file_name().unwrap().to_str().unwrap();
        assert!(!out.contains(leaf));
        assert!(!err.contains(leaf));
        assert_eq!(fs::read_dir(&evidence).unwrap().count(), 0);
    }
}

#[cfg(windows)]
fn synthetic_replay_package(
    temp: &TempDir,
    leaf: &str,
    revised: bool,
    argument: &str,
    candidate_id: &str,
) -> PathBuf {
    use aiw_provider_wsb::assessment::{ASSESSMENT_SETTINGS_SCHEMA, AssessmentSettings};
    use aiw_windows_platform::HeldPortableDirectory;

    let source = temp.path().join(format!("{leaf}-source"));
    fs::create_dir(&source).unwrap();
    let payload: &[u8] = if revised {
        b"inert revised bytes"
    } else {
        b"inert fixture bytes"
    };
    fs::write(source.join("fixture.exe"), payload).unwrap();
    let input = temp.path().join(format!("{leaf}-input.bin"));
    let input_bytes: &[u8] = if revised {
        b"inert other bytes"
    } else {
        b"inert input bytes"
    };
    fs::write(&input, input_bytes).unwrap();
    let held = HeldPortableDirectory::open(&source).unwrap();
    let project: Project = serde_json::from_value(serde_json::json!({
        "schemaVersion": aiw_schema::PROJECT_SCHEMA_VERSION, "kind": aiw_schema::PROJECT_KIND,
        "metadata": {"name":"synthetic", "displayName":"Synthetic fixture", "owner":"local"},
        "application": {"type":"portableDirectory", "path":"external",
            "contentManifestSha256":held.manifest().manifest_sha256,"architecture":"x64",
            "entryPoints":[{"id":"main", "path":"fixture.exe"}]},
        "isolationIntent":{"runtimeBoundary":"windowsSandbox", "network":"blocked",
            "allowClipboard":false, "allowHostFileAccess":false, "allowHostRegistryAccess":false,
            "requireDescendantCoverage":false},
        "candidates":[
            {"id":"ordinary","type":"unpackagedBaseline","config":{"type":"baseline"}},
            {"id":"candidate","type":"classicAppContainer","config":{"type":"classicAppContainer","network":"blocked"}}
        ],
        "scenarios":[{"id":"workflow","description":"Inert fixture",
            "steps":[{"type":"install"},
                     {"type":"launch","entrypoint":"main","arguments":[argument]},
                     {"type":"expectExitCode","value":0}]}],
        "assertions":{"requireEffectiveBackendMatch":true, "requireTargetTokenEvidence":true,
            "requireExpectedChildCoverage":false, "requireOfflineCanaryDenied":false,
            "failOnEvidenceTruncation":true}
    }))
    .unwrap();
    drop(held);
    let settings: AssessmentSettings = serde_json::from_value(serde_json::json!({
        "schemaVersion": ASSESSMENT_SETTINGS_SCHEMA, "scenarioId":"workflow",
        "candidateId":candidate_id, "workingDirectory":".",
        "inputs":[{"id":"data","path":"fixture-input.bin","sizeBytes":input_bytes.len(),
                   "sha256":hex::encode(Sha256::digest(input_bytes))}],
        "assertions":[{"id":"stdout","target":{"type":"stdout","launchStep":1},"expectedSizeBytes": if revised { 1 } else { 0 }}],
        "totalTimeoutSeconds":60,"processTimeoutSeconds": if revised { 21 } else { 20 },"stdoutMaxBytes":4096,
        "stderrMaxBytes":4096,"fileMaxBytes":8192
    }))
    .unwrap();
    aiw_admin_workflow::application_package::export_package(
        &project,
        &settings,
        &source,
        &std::collections::BTreeMap::from([("data".to_owned(), input)]),
        temp.path(),
        leaf,
    )
    .unwrap()
}

#[test]
#[cfg(windows)]
fn replay_comparison_distinguishes_manifest_bytes_from_declared_changes() {
    let temp = TempDir::new();
    let baseline = synthetic_replay_package(
        &temp,
        "baseline",
        false,
        "inert-private-argument",
        "ordinary",
    );
    let candidate = synthetic_replay_package(
        &temp,
        "candidate",
        false,
        "inert-private-argument",
        "ordinary",
    );
    let compare_with_review = |baseline: &Path, candidate: &Path, include: bool| {
        let mut command = Command::new(aiw());
        command
            .args(["application", "compare-assessment-packages", "--baseline"])
            .arg(baseline)
            .arg("--candidate")
            .arg(candidate);
        if include {
            command.arg("--include-candidate-review");
        }
        command.output().unwrap()
    };
    let compare =
        |baseline: &Path, candidate: &Path| compare_with_review(baseline, candidate, false);
    let succeeded = |output: std::process::Output| {
        assert!(output.status.success(), "{:?}", output.stderr);
        assert!(output.stderr.is_empty());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let exact = succeeded(compare(&baseline, &candidate));
    assert_eq!(
        exact["schemaVersion"],
        "aiw.dev/application-replay-package-comparison/v0alpha1"
    );
    assert_eq!(exact["baseline"], exact["candidate"]);
    let unchanged = serde_json::json!({
        "manifestBytes": false, "project": false, "compiledPlan": false, "portablePayload": false,
        "inputs": false, "steps": false, "expectedOutputs": false, "requestedRunConditions": false
    });
    assert_eq!(exact["changes"], unchanged);

    let manifest = candidate.join("package.json");
    let mut changed_bytes = fs::read(&manifest).unwrap();
    changed_bytes.push(b'\n');
    fs::write(&manifest, &changed_bytes).unwrap();
    let whitespace = succeeded(compare(&baseline, &candidate));
    let mut manifest_only = unchanged;
    manifest_only["manifestBytes"] = serde_json::json!(true);
    assert_eq!(whitespace["changes"], manifest_only);
    assert_eq!(
        whitespace["baseline"]["semanticSha256"],
        whitespace["candidate"]["semanticSha256"]
    );
    assert_eq!(
        whitespace["candidate"]["packageManifestSha256"],
        hex::encode(Sha256::digest(&changed_bytes))
    );
    assert_eq!(fs::read(&manifest).unwrap(), changed_bytes);

    let changed_mode = synthetic_replay_package(
        &temp,
        "changed-mode",
        false,
        "inert-private-argument",
        "candidate",
    );
    let declared = |package: &Path| -> Value {
        serde_json::from_slice(&fs::read(package.join("package.json")).unwrap()).unwrap()
    };
    let ordinary = declared(&baseline);
    let classic = declared(&changed_mode);
    assert_eq!(ordinary["compiled"]["mode"], "ordinary");
    assert_eq!(ordinary["compiled"]["settings"]["candidateId"], "ordinary");
    assert_eq!(classic["compiled"]["mode"], "classicAppContainer");
    assert_eq!(classic["compiled"]["settings"]["candidateId"], "candidate");
    let condition_change = succeeded(compare(&baseline, &changed_mode));
    assert_eq!(
        condition_change["baseline"]["semanticSha256"],
        condition_change["candidate"]["semanticSha256"]
    );
    let mut conditions_only = manifest_only.clone();
    for field in ["compiledPlan", "requestedRunConditions"] {
        conditions_only[field] = serde_json::json!(true);
    }
    assert_eq!(condition_change["changes"], conditions_only);

    let argument_only = synthetic_replay_package(
        &temp,
        "argument-only",
        false,
        "argument-only-private-marker",
        "ordinary",
    );
    let compared = succeeded(compare(&baseline, &argument_only));
    let mut expected = manifest_only;
    for field in ["project", "compiledPlan", "steps"] {
        expected[field] = serde_json::json!(true);
    }
    assert_eq!(compared["changes"], expected);
    assert!(
        !compared
            .to_string()
            .contains("argument-only-private-marker")
    );

    let revised = synthetic_replay_package(
        &temp,
        "revised",
        true,
        "revised-private-argument",
        "ordinary",
    );
    let revised_manifest = fs::read(revised.join("package.json")).unwrap();
    let compared = compare(&baseline, &revised);
    assert_eq!(compare(&baseline, &revised).stdout, compared.stdout);
    let changes = succeeded(compared);
    assert!(
        changes["changes"]
            .as_object()
            .unwrap()
            .values()
            .all(|v| *v == true)
    );
    assert_ne!(
        changes["baseline"]["semanticSha256"],
        changes["candidate"]["semanticSha256"]
    );
    assert!(!changes.to_string().contains("revised-private-argument"));

    let mut combined = succeeded(compare_with_review(&baseline, &revised, true));
    assert!(!combined.to_string().contains("revised-private-argument"));
    let review = combined
        .as_object_mut()
        .unwrap()
        .remove("candidateReview")
        .unwrap();
    assert_eq!(combined, changes);
    for field in [
        "packageManifestSha256",
        "portableManifestSha256",
        "semanticSha256",
    ] {
        assert_eq!(review[field], changes["candidate"][field]);
    }
    let pin = review["packageManifestSha256"].as_str().unwrap();
    assert_eq!(pin, hex::encode(Sha256::digest(&revised_manifest)));
    let standalone_review = succeeded(
        Command::new(aiw())
            .args(["application", "verify-assessment-package", "--package"])
            .arg(&revised)
            .args(["--format", "review", "--expected-manifest-sha256", pin])
            .output()
            .unwrap(),
    );
    assert_eq!(review, standalone_review);
    assert_eq!(
        fs::read(revised.join("package.json")).unwrap(),
        revised_manifest
    );

    fs::write(revised.join("payload").join("fixture.exe"), b"drift").unwrap();
    for output in [
        compare(&baseline, &revised),
        compare(&revised, &baseline),
        compare_with_review(&baseline, &revised, true),
        compare_with_review(&revised, &baseline, true),
    ] {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["code"], "AIW_REPLAY_CONTENT_MISMATCH");
    }
}

#[test]
#[cfg(windows)]
fn replay_manifest_pin_rejects_stale_review_before_preparation() {
    let temp = TempDir::new();
    let package = synthetic_replay_package(
        &temp,
        "pin-test",
        false,
        "inert-private-argument",
        "ordinary",
    );
    let manifest = package.join("package.json");
    let original = fs::read(&manifest).unwrap();
    let sha256 = hex::encode(Sha256::digest(&original));
    let verify = |format: &str, expected: Option<&str>| {
        let mut command = Command::new(aiw());
        command
            .args(["application", "verify-assessment-package", "--package"])
            .arg(&package)
            .args(["--format", format]);
        if let Some(expected) = expected {
            command.args(["--expected-manifest-sha256", expected]);
        }
        command.output().unwrap()
    };
    let rejected = |output: std::process::Output, code: &str| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["code"], code, "{error}");
        assert_eq!(error["stage"], "replayValidation");
        assert_eq!(error["retryable"], false);
        assert!(!String::from_utf8_lossy(&output.stderr).contains(&sha256));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("PRIVATE-INVALID-HASH"));
    };
    for format in ["json", "review"] {
        let pinned = verify(format, Some(&sha256));
        assert!(pinned.status.success(), "{:?}", pinned.stderr);
        assert!(pinned.stderr.is_empty());
        assert_eq!(pinned.stdout, verify(format, None).stdout);
    }
    rejected(
        verify("review", Some("PRIVATE-INVALID-HASH")),
        "AIW_REPLAY_EXPECTED_MANIFEST_SHA256_INVALID",
    );

    // A valid package can still differ from the reviewed manifest bytes.
    let mut changed = original;
    changed.push(b'\n');
    fs::write(&manifest, &changed).unwrap();
    assert!(verify("review", None).status.success());
    for format in ["json", "review"] {
        rejected(
            verify(format, Some(&sha256)),
            "AIW_REPLAY_MANIFEST_SHA256_MISMATCH",
        );
    }
    let evidence = temp.path().join("evidence");
    fs::create_dir(&evidence).unwrap();
    let output = Command::new(aiw())
        .args(["application", "prepare-assessment-package", "--package"])
        .arg(&package)
        .args(["--expected-manifest-sha256", &sha256, "--guest-agent"])
        .arg(temp.path().join("absent-agent.exe"))
        .args(["--guest-agent-sha256", &"0".repeat(64), "--evidence-parent"])
        .arg(&evidence)
        .args(["--operator", "test-operator"])
        .output()
        .unwrap();
    rejected(output, "AIW_REPLAY_MANIFEST_SHA256_MISMATCH");
    assert!(fs::read_dir(&evidence).unwrap().next().is_none());
    assert_eq!(fs::read(&manifest).unwrap(), changed);
}

#[test]
#[cfg(windows)]
fn replay_verification_distinguishes_package_failures() {
    use aiw_windows_platform::CreatedWorkspaceDirectory;

    let temp = TempDir::new();
    let verify = |path: &Path| {
        Command::new(aiw())
            .args(["application", "verify-assessment-package", "--package"])
            .arg(path)
            .output()
            .unwrap()
    };
    let reject = |path: &Path, code: &str| {
        let output = verify(path);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["code"], code, "{error}");
        assert_eq!(error["stage"], "replayValidation");
        assert_eq!(error["retryable"], false);
        assert!(!error["remediation"].as_str().unwrap().is_empty());
        error
    };
    let missing = CreatedWorkspaceDirectory::create_protected(temp.path(), "missing").unwrap();
    let missing_path = missing.final_path().to_path_buf();
    drop(missing.create_directory_new("payload").unwrap());
    drop(missing);
    let error = reject(&missing_path, "AIW_REPLAY_MANIFEST_MISSING");
    assert_eq!(error["detail"], "package.json is required as a file");
    assert!(!missing_path.join("package.json").exists());

    let package = synthetic_replay_package(
        &temp,
        "package",
        false,
        "inert-private-argument",
        "ordinary",
    );
    let manifest = package.join("package.json");
    let original_bytes = fs::read(&manifest).unwrap();
    let original: Value = serde_json::from_slice(&original_bytes).unwrap();
    let accepted = verify(&package);
    assert!(accepted.status.success(), "{:?}", accepted.stderr);
    assert!(accepted.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&accepted.stdout).unwrap(),
        original
    );

    let review = || {
        Command::new(aiw())
            .args(["application", "verify-assessment-package", "--package"])
            .arg(&package)
            .args(["--format", "review"])
            .output()
            .unwrap()
    };
    let first = review();
    assert!(first.status.success(), "{:?}", first.stderr);
    assert!(first.stderr.is_empty());
    assert_eq!(review().stdout, first.stdout);
    let reviewed: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(
        reviewed["schemaVersion"],
        "aiw.dev/application-replay-package-review/v0alpha1"
    );
    assert_eq!(
        reviewed["packageManifestSha256"],
        hex::encode(Sha256::digest(&original_bytes))
    );
    assert_eq!(
        reviewed["semanticSha256"],
        original["compiled"]["semanticSha256"]
    );
    assert_eq!(reviewed["mode"], "ordinary");
    assert_eq!(reviewed["userContext"], "standardUser");
    assert_eq!(reviewed["networkBlockingRequested"], true);
    assert_eq!(
        reviewed["inputs"],
        original["compiled"]["settings"]["inputs"]
    );
    assert_eq!(
        reviewed["expectedOutputs"],
        original["compiled"]["settings"]["assertions"]
    );
    assert_eq!(reviewed["steps"][1]["argumentCount"], 1);
    assert_eq!(reviewed["steps"][2]["type"], "expectExitCode");
    assert_eq!(reviewed["steps"][2]["value"], 0);
    assert!(!reviewed.to_string().contains("inert-private-argument"));
    assert_eq!(fs::read(&manifest).unwrap(), original_bytes);
    assert_eq!(fs::read_dir(&package).unwrap().count(), 3);

    let mut with_whitespace = original_bytes.clone();
    with_whitespace.push(b'\n');
    fs::write(&manifest, &with_whitespace).unwrap();
    let changed = review();
    assert!(changed.status.success(), "{:?}", changed.stderr);
    let changed: Value = serde_json::from_slice(&changed.stdout).unwrap();
    assert_eq!(changed["semanticSha256"], reviewed["semanticSha256"]);
    assert_eq!(
        changed["packageManifestSha256"],
        hex::encode(Sha256::digest(with_whitespace))
    );

    let mut unsupported = original.clone();
    unsupported["schemaVersion"] = serde_json::json!("unrecognized-synthetic-schema");
    let bytes = serde_json::to_vec(&unsupported).unwrap();
    fs::write(&manifest, &bytes).unwrap();
    let error = reject(&package, "AIW_REPLAY_SCHEMA_UNSUPPORTED");
    assert!(!error.to_string().contains("unrecognized-synthetic-schema"));
    assert_eq!(fs::read(&manifest).unwrap(), bytes);

    let mut invalid = original.clone();
    invalid["compiled"]["settings"]["processTimeoutSeconds"] = serde_json::json!(21);
    let bytes = serde_json::to_vec(&invalid).unwrap();
    fs::write(&manifest, &bytes).unwrap();
    let error = reject(&package, "AIW_REPLAY_PLAN_INVALID");
    assert!(error["detail"].as_str().unwrap().contains("compiled plan"));
    assert_eq!(fs::read(&manifest).unwrap(), bytes);

    fs::write(&manifest, serde_json::to_vec(&original).unwrap()).unwrap();
    let payload = package.join("payload").join("fixture.exe");
    let original_payload = fs::read(&payload).unwrap();
    let extra = package.join("unlisted-private-name.bin");
    fs::rename(&payload, &extra).unwrap();
    let error = reject(&package, "AIW_REPLAY_INVENTORY_MISMATCH");
    assert_eq!(
        error["detail"],
        "replay inventory differs (1 missing, 1 unexpected, 0 wrong entry type)"
    );
    assert_eq!(fs::read(&extra).unwrap(), original_payload);
    assert!(!payload.exists());
    fs::rename(&extra, &payload).unwrap();

    for changed in [&b"short"[..], &b"inert altered bytes"[..]] {
        fs::write(&payload, changed).unwrap();
        let error = reject(&package, "AIW_REPLAY_CONTENT_MISMATCH");
        assert_eq!(
            error["detail"],
            "replay file size or SHA-256 differs from the reviewed package"
        );
        assert!(!error.to_string().contains("fixture.exe"));
        assert_eq!(fs::read(&payload).unwrap(), changed);
    }

    let rejected_review = review();
    assert_eq!(rejected_review.status.code(), Some(1));
    assert!(rejected_review.stdout.is_empty());
    let diagnostic: Value = serde_json::from_slice(&rejected_review.stderr).unwrap();
    assert_eq!(diagnostic["code"], "AIW_REPLAY_CONTENT_MISMATCH");

    // Use the same protected creation path as the exporter before adding the extra.
    let holding = CreatedWorkspaceDirectory::create_protected(temp.path(), "holding").unwrap();
    let extra_source = holding.final_path().join("extra.bin");
    let mut file = holding.create_file_new("extra.bin").unwrap();
    file.as_file_mut()
        .write_all(b"unlisted synthetic content")
        .unwrap();
    file.as_file_mut().sync_all().unwrap();
    drop(file);
    drop(holding);
    // Inventory errors take precedence if the package also contains changed bytes.
    fs::rename(extra_source, &extra).unwrap();
    let error = reject(&package, "AIW_REPLAY_INVENTORY_MISMATCH");
    assert_eq!(
        error["detail"],
        "replay inventory differs (0 missing, 1 unexpected, 0 wrong entry type)"
    );
    assert!(!error.to_string().contains("unlisted-private-name.bin"));
    fs::remove_file(&extra).unwrap();
    fs::write(&payload, original_payload).unwrap();
    let restored = verify(&package);
    assert!(restored.status.success(), "{:?}", restored.stderr);
    assert!(restored.stderr.is_empty());
    assert_eq!(restored.stdout, accepted.stdout);
}

#[test]
#[cfg(windows)]
fn admin_export_rejects_missing_package_and_guest_drift_before_destination_creation() {
    let temp = TempDir::new();
    let executable = temp.path().join("aiw.exe");
    fs::copy(aiw(), &executable).unwrap();
    let destination = temp.path().join("export.txt");
    let invoke = |format: &str| {
        Command::new(&executable)
            .args(["admin", "export-document", "--workspace"])
            .arg(temp.path().join("missing-workspace"))
            .args(["--run-id", "run-one", "--destination"])
            .arg(&destination)
            .args(["--format", format])
            .output()
            .unwrap()
    };
    let output = invoke("summary");
    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .starts_with("Export stopped:")
    );
    assert!(!destination.exists());

    let assets = temp.path().join("product/notepad-plus-plus-interactive");
    fs::create_dir_all(assets.join("tools")).unwrap();
    let project = include_bytes!("../product/notepad-plus-plus-interactive/project.yaml");
    fs::write(assets.join("project.yaml"), project).unwrap();
    fs::copy(aiw(), assets.join("tools/agent.exe")).unwrap();
    let manifest = serde_json::json!({
        "schemaVersion": "aiw.dev/admin-product-assets/v0alpha1",
        "productId": "notepad-plus-plus-interactive",
        "scenarioId": "install-launch-close",
        "projectPath": "project.yaml",
        "projectSha256": hex::encode(Sha256::digest(project)),
        "guestAgentPath": "tools/agent.exe",
        "guestAgentSha256": "a".repeat(64)
    });
    fs::write(
        assets.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let output = invoke("json");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "AIW_WSB_EXPORT_FAILED");
    assert_eq!(error["runId"], "run-one");
    assert!(
        error["detail"]
            .as_str()
            .unwrap()
            .contains("guest agent bytes do not match")
    );
    assert!(!destination.exists());
    assert!(!temp.path().join("missing-workspace").exists());
}

#[test]
fn export_preflight_failure_identifies_export_and_creates_no_destination() {
    let temp = TempDir::new();
    let destination = temp.path().join("export.txt");
    for format in ["summary", "json"] {
        let output = Command::new(aiw())
            .args(["run", "export-wsb-msi-document", "--root"])
            .arg(temp.path())
            .args(["--run-id", "run-one", "--project"])
            .arg(temp.path().join("missing-project.yaml"))
            .args(["--guest-agent-sha256", "abc", "--destination"])
            .arg(&destination)
            .args(["--format", format])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!destination.exists());
        let error = String::from_utf8(output.stderr).unwrap();
        if format == "summary" {
            assert!(error.starts_with("Export stopped:"));
            assert!(error.contains("AIW_WSB_EXPORT_FAILED"));
        } else {
            let envelope: Value = serde_json::from_str(&error).unwrap();
            assert_eq!(envelope["code"], "AIW_WSB_EXPORT_FAILED");
            assert_eq!(envelope["stage"], "wsbDocumentExport");
            assert_eq!(envelope["runId"], "run-one");
        }
    }
    assert!(fs::read_dir(temp.path()).unwrap().next().is_none());
}

#[test]
fn interactive_approval_rejects_redirected_input_without_mutation() {
    let temp = TempDir::new();
    let plan_path = temp.path().join("input-plan.json");
    write_plan(&plan_path, &repo_path("examples/minimal.aiw.yaml"), None);
    let plan: RunPlan = serde_json::from_slice(&fs::read(&plan_path).unwrap()).unwrap();
    let root = temp.path().join("runs");
    fs::create_dir(&root).unwrap();
    let layout = RunLayout::new(&root, &plan.run_id).unwrap();
    layout.create(&plan).unwrap();
    let before = layout.status().unwrap();
    let output = Command::new(aiw())
        .args(["run", "review-approval", "--root"])
        .arg(&root)
        .args([
            "--run-id",
            &plan.run_id,
            "--approved-by",
            "operator",
            "--approved-at",
            "now",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires terminal input"));
    assert_eq!(
        serde_json::to_value(layout.status().unwrap()).unwrap(),
        serde_json::to_value(before).unwrap()
    );
    assert!(layout.read_approval().is_err());
}

#[test]
fn retired_named_authoring_refuses_at_cli_boundary_without_evidence_mutation() {
    let temp = TempDir::new();
    let parent = temp.path().to_str().unwrap();
    let pin = "a".repeat(64);
    // Complete argument shapes previously supported by the CLI. None may
    // reach source intake, preparation, bundle creation or provider authority.
    for args in [
        vec![
            "admin",
            "assess",
            "--installer",
            "missing.msi",
            "--evidence",
            parent,
            "--identity",
            "operator",
        ],
        vec![
            "admin",
            "assess",
            "--product",
            "notepad-plus-plus",
            "--installer",
            "missing.msi",
            "--evidence",
            parent,
            "--identity",
            "operator",
            "--format",
            "json",
        ],
        vec![
            "admin",
            "assess",
            "--product",
            "bambu-studio-export",
            "--installer",
            "missing.exe",
            "--evidence",
            parent,
            "--identity",
            "operator",
        ],
        vec![
            "admin",
            "launch-document",
            "--installer",
            "missing.msi",
            "--document-input",
            "input.txt",
            "--evidence",
            parent,
            "--identity",
            "operator",
        ],
        vec![
            "package",
            "export-wsb-bambu",
            "--project",
            "missing-project.json",
            "--import-receipt",
            "import.json",
            "--scenario",
            "local-file-export",
            "--output-parent",
            parent,
            "--bundle-id",
            "never-created",
        ],
        vec![
            "package",
            "import-bambu",
            "--bundle",
            parent,
            "--manifest-sha256",
            &pin,
            "--intake-parent",
            parent,
            "--intake-id",
            "never-created",
        ],
        vec![
            "run",
            "prepare-wsb-bambu",
            "--run-id",
            "never-created",
            "--project",
            "missing-project.json",
            "--guest-agent",
            "agent.exe",
            "--guest-agent-sha256",
            &pin,
            "--workspace-parent",
            parent,
            "--created-at",
            "2026-12-31T00:00:00Z",
            "--import-receipt",
            "import.json",
            "--scenario",
            "local-file-export",
        ],
    ] {
        let output = Command::new(aiw()).args(&args).output().unwrap();
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let error = parse_one_json(&output.stderr);
        assert_eq!(error["code"], "AIW_CLI_ARGUMENT_INVALID", "{args:?}");
        assert!(fs::read_dir(temp.path()).unwrap().next().is_none());
    }
}

#[cfg(windows)]
#[test]
fn launch_profile_rejection_preserves_actionable_diagnostics() {
    let temp = TempDir::new();
    let profile = temp.path().join("profile.json");
    fs::write(&profile, serde_json::to_vec(&serde_json::json!({
        "profileSha256": "a".repeat(64),
        "profile": {
            "schemaVersion": "aiw.dev/wsb-local-settings-launch-profile/v0alpha1",
            "evidence": {"schemaVersion": "aiw.dev/wsb-msi-report-set-input/v0alpha1", "entries": []},
            "comparisonSha256": "a".repeat(64),
            "applicationSha256": "a".repeat(64),
            "projectRevisionSha256": "a".repeat(64),
            "scenarioSha256": "a".repeat(64),
            "guestAgentSha256": "a".repeat(64)
        }
    })).unwrap()).unwrap();
    let output = Command::new(aiw())
        .args(["package", "check-wsb-launch-profile", "--profile"])
        .arg(&profile)
        .args(["--profile-sha256", &"b".repeat(64), "--root"])
        .arg(temp.path().join("never-created"))
        .arg("--project")
        .arg(repo_path(
            "examples/notepad-plus-plus-local-settings.aiw.yaml",
        ))
        .args(["--guest-agent-sha256", &"a".repeat(64)])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "AIW_WSB_LAUNCH_PROFILE_REJECTED");
    assert_eq!(error["stage"], "wsbLaunchProfile");
    assert!(
        error["detail"]
            .as_str()
            .unwrap()
            .contains("independently retained profile hash")
    );
    assert!(!temp.path().join("never-created").exists());
}

fn repo_path(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(path)
}

fn parse_one_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("expected exactly one JSON document")
}

#[cfg(windows)]
#[test]
fn settings_comparison_rejects_missing_trials_without_output() {
    let temp = TempDir::new();
    let input = temp.path().join("input.json");
    fs::write(
        &input,
        r#"{"schemaVersion":"aiw.dev/wsb-msi-report-set-input/v0alpha1","entries":[]}"#,
    )
    .unwrap();
    let output = Command::new(aiw())
        .args(["run", "report-wsb-settings-comparison", "--input"])
        .arg(&input)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = parse_one_json(&output.stderr);
    assert_eq!(error["runId"], "settings-comparison");
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
    let schema = Command::new(aiw())
        .args(["schema", "wsb-settings-comparison"])
        .output()
        .unwrap();
    assert!(schema.status.success());
    assert_eq!(
        parse_one_json(&schema.stdout)["title"],
        "WsbSettingsComparison"
    );
}

fn canonical_hash<T: Serialize>(value: &T) -> String {
    let value = serde_json::to_value(value).unwrap();
    hex::encode(Sha256::digest(canonical_json_bytes(&value).unwrap()))
}

#[cfg(windows)]
#[test]
fn recipe_inspection_failure_preserves_actionable_preparation_diagnostic() {
    let temp = TempDir::new();
    let result = Command::new(aiw())
        .args(["package", "inspect-wsb-msi-recipe", "--root"])
        .arg(temp.path().join("missing-preparation"))
        .arg("--project")
        .arg(repo_path("examples/notepad-plus-plus-msi.aiw.yaml"))
        .args(["--guest-agent-sha256", &"f".repeat(64)])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    let error = parse_one_json(&result.stderr);
    assert_eq!(error["code"], "AIW_WSB_RECIPE_INSPECTION_REJECTED");
    assert_eq!(error["stage"], "wsbRecipeInspection");
    assert!(error["detail"].as_str().unwrap().contains("preparation"));
    assert!(error["detail"].as_str().unwrap().chars().count() <= 512);
}

#[cfg(windows)]
#[test]
fn bundle_failure_preserves_actionable_diagnostic() {
    let temp = TempDir::new();
    let result = Command::new(aiw())
        .args(["package", "verify", "--bundle"])
        .arg(temp.path())
        .args(["--manifest-sha256", "bad-hash"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    let error = parse_one_json(&result.stderr);
    assert_eq!(error["code"], "AIW_SANDBOX_BUNDLE_REJECTED");
    assert!(
        error["detail"]
            .as_str()
            .unwrap()
            .contains("expected manifest hash")
    );
}

#[cfg(windows)]
#[test]
fn historical_bambu_bundle_verify_rejection_is_structured_and_creates_no_intake() {
    let temp = TempDir::new();
    let result = Command::new(aiw())
        .args(["package", "verify-bambu", "--bundle"])
        .arg(temp.path())
        .args(["--manifest-sha256", "bad-hash"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    let error = parse_one_json(&result.stderr);
    assert_eq!(error["code"], "AIW_SANDBOX_BUNDLE_REJECTED");
    assert!(
        error["detail"]
            .as_str()
            .unwrap()
            .contains("expected manifest hash")
    );
    assert!(fs::read_dir(temp.path()).unwrap().next().is_none());
}

#[test]
fn typed_msi_compilation_emits_bound_review_and_rejects_unknown_scenario() {
    let project_path = repo_path("examples/notepad-plus-plus-msi.aiw.yaml");
    let project_bytes = fs::read(&project_path).unwrap();
    let project: Project = serde_yaml::from_slice(&project_bytes).unwrap();
    let result = Command::new(aiw())
        .args(["provider", "compile-msi-scenario", "--project"])
        .arg(&project_path)
        .args(["--scenario", "install-launch-close"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stderr.is_empty());
    let review = parse_one_json(&result.stdout);
    assert_eq!(
        review["projectRevisionSha256"],
        project_revision_hash(&project).unwrap()
    );
    assert_eq!(
        review["scenarioSha256"],
        canonical_hash(&review["scenario"])
    );
    assert_eq!(review["scenario"]["processWaitTimeoutSeconds"], 30);
    assert_eq!(fs::read(&project_path).unwrap(), project_bytes);

    let rejected = Command::new(aiw())
        .args(["provider", "compile-msi-scenario", "--project"])
        .arg(&project_path)
        .args(["--scenario", "unsupported"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    assert_eq!(
        parse_one_json(&rejected.stderr)["code"],
        "AIW_MSI_SCENARIO_REJECTED"
    );
}

fn write_plan(path: &Path, project_path: &Path, hash: Option<String>) {
    let project: Project = serde_yaml::from_slice(&fs::read(project_path).unwrap()).unwrap();
    let revision_hash = hash.unwrap_or_else(|| project_revision_hash(&project).unwrap());
    let plan = RunPlan::new(
        "run-one",
        project.metadata.name,
        revision_hash,
        RunLifecycleKind::Assessment,
        "2026-08-27T00:00:00Z",
        vec![PlannedAction::AssessHost],
        Vec::new(),
    )
    .unwrap();
    fs::write(path, serde_json::to_vec_pretty(&plan).unwrap()).unwrap();
}

fn write_wsb_plan(path: &Path, project_path: &Path) -> RunPlan {
    let project: Project = serde_yaml::from_slice(&fs::read(project_path).unwrap()).unwrap();
    let revision_hash = project_revision_hash(&project).unwrap();
    let owner = "S-1-5-21-1".to_owned();
    let identity = |path: &str, marker: u8| aiw_probe::WindowsFileIdentity {
        final_path: path.to_owned(),
        volume_serial_number: "1".repeat(16),
        file_id: format!("{marker:032x}"),
    };
    let workspace = aiw_probe::WorkspaceBindingEvidence {
        schema_version: aiw_probe::WINDOWS_WORKSPACE_SCHEMA_VERSION.to_owned(),
        policy: aiw_probe::WINDOWS_WORKSPACE_SECURITY_POLICY.to_owned(),
        security_policy_sha256: aiw_probe::workspace_policy_hash(&owner),
        owner_sid: owner.clone(),
        dacl_protected: true,
        allowed_sids: vec![aiw_probe::WINDOWS_SYSTEM_SID.to_owned(), owner],
        parent: identity(r"C:\AIW", 1),
        root: identity(r"C:\AIW\run-one", 2),
        tools: identity(r"C:\AIW\run-one\tools", 3),
        output: identity(r"C:\AIW\run-one\output", 4),
    };
    let workspace_identity_sha256 = canonical_hash(&workspace);
    let plan = RunPlan::new(
        "run-one",
        project.metadata.name,
        revision_hash,
        RunLifecycleKind::Assessment,
        "2026-08-27T00:00:00Z",
        vec![
            PlannedAction::AssessHost,
            PlannedAction::PrepareWorkspace,
            PlannedAction::ExecuteWindowsSandboxGoldenProbe {
                sandbox_plan_sha256: "b".repeat(64),
                provider_sha256: "a".repeat(64),
                guest_agent_sha256: "c".repeat(64),
                workspace: Box::new(workspace),
                workspace_identity_sha256,
            },
            PlannedAction::CollectEvidence,
        ],
        vec!["starts an approved Windows Sandbox golden probe".to_owned()],
    )
    .unwrap();
    fs::write(path, serde_json::to_vec_pretty(&plan).unwrap()).unwrap();
    plan
}

fn write_clean_wsb_transaction(run_dir: &Path, plan: &RunPlan) {
    let directory = run_dir.join("wsb-session-transaction");
    fs::create_dir(&directory).unwrap();
    let plan_hash = plan.hash().unwrap();
    let workspace_identity_sha256 = plan
        .actions
        .iter()
        .find_map(|action| match action {
            PlannedAction::ExecuteWindowsSandboxGoldenProbe {
                workspace_identity_sha256,
                ..
            } => Some(workspace_identity_sha256.clone()),
            _ => None,
        })
        .unwrap();
    let zero_hash = "0".repeat(64);
    let mut previous_hash = zero_hash;
    let mut transitions = Vec::new();
    for (index, (state, reason_code)) in [
        ("startIntent", "approved-start"),
        ("active", "start-confirmed"),
        ("cleanupIntent", "cleanup-attempt"),
        ("cleanupVerified", "cleanup-verified"),
    ]
    .into_iter()
    .enumerate()
    {
        let sequence = index + 1;
        let hash_input = serde_json::json!({
            "schemaVersion": "aiw.dev/wsb-session-transaction/v0alpha2",
            "runId": "run-one",
            "planHash": plan_hash,
            "projectRevisionHash": plan.project_revision_hash,
            "providerSha256": "a".repeat(64),
            "configSha256": "d".repeat(64),
            "sessionId": "11111111-1111-1111-1111-111111111111",
            "requestSha256": "e".repeat(64),
            "workspaceIdentitySha256": workspace_identity_sha256,
            "sequence": sequence,
            "state": state,
            "reasonCode": reason_code,
            "previousHash": previous_hash,
        });
        let hash = hex::encode(Sha256::digest(canonical_json_bytes(&hash_input).unwrap()));
        transitions.push(serde_json::json!({
            "sequence": sequence,
            "state": state,
            "reasonCode": reason_code,
            "previousHash": previous_hash,
            "hash": hash,
        }));
        previous_hash = hash;
        let transaction = serde_json::json!({
            "schemaVersion": "aiw.dev/wsb-session-transaction/v0alpha2",
            "runId": "run-one",
            "planHash": plan_hash,
            "projectRevisionHash": plan.project_revision_hash,
            "providerSha256": "a".repeat(64),
            "configSha256": "d".repeat(64),
            "sessionId": "11111111-1111-1111-1111-111111111111",
            "requestSha256": "e".repeat(64),
            "workspaceIdentitySha256": workspace_identity_sha256,
            "transitions": transitions,
        });
        fs::write(
            directory.join(format!("{sequence:020}.json")),
            serde_json::to_vec_pretty(&transaction).unwrap(),
        )
        .unwrap();
    }
}

fn persist_test_wsb_import(root: &Path, plan: &RunPlan) -> RunLayout {
    let PlannedAction::ExecuteWindowsSandboxGoldenProbe {
        sandbox_plan_sha256,
        provider_sha256,
        guest_agent_sha256,
        workspace,
        workspace_identity_sha256,
    } = &plan.actions[2]
    else {
        unreachable!();
    };
    let receipt = WsbPlanningImportReceipt {
        schema_version: WSB_PLANNING_IMPORT_RECEIPT_SCHEMA_VERSION.to_owned(),
        run_id: plan.run_id.clone(),
        imported_at: "2026-08-29T00:01:00Z".to_owned(),
        status: WsbPlanningImportStatus::PendingApproval,
        project_revision_sha256: plan.project_revision_hash.clone(),
        workspace_root: workspace.root.final_path.clone(),
        workspace_identity_sha256: workspace_identity_sha256.clone(),
        preparation_receipt_sha256: "d".repeat(64),
        run_plan_sha256: plan.hash().unwrap(),
        windows_sandbox_plan_sha256: sandbox_plan_sha256.clone(),
        guest_agent_sha256: guest_agent_sha256.clone(),
        provider_sha256: provider_sha256.clone(),
        run_root: workspace.root.final_path.clone(),
        journal_sequence: 1,
        approval_present: false,
        provider_acquired: false,
        provider_mutated: false,
    };
    let layout = RunLayout::new(root, &plan.run_id).unwrap();
    layout
        .create_or_verify_pending_wsb_import(plan, &receipt)
        .unwrap();
    layout
}

#[test]
fn clap_failures_emit_one_json_envelope_and_no_stdout() {
    let output = Command::new(aiw())
        .args(["run", "status", "--root", "."])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let envelope = parse_one_json(&output.stderr);
    assert_eq!(envelope["code"], "AIW_CLI_ARGUMENT_INVALID");
    assert_eq!(envelope["stage"], "cliParse");
}

#[test]
fn application_inspection_is_json_only_and_type_bound() {
    let temp = TempDir::new();
    let source = temp.path().join("aiw-fixture.exe");
    fs::copy(aiw(), &source).unwrap();
    let inspected = Command::new(aiw())
        .args(["application", "inspect", "--source"])
        .arg(&source)
        .args(["--kind", "exe"])
        .output()
        .unwrap();
    assert!(inspected.status.success());
    assert!(inspected.stderr.is_empty());
    let value = parse_one_json(&inspected.stdout);
    assert_eq!(
        value["schemaVersion"],
        "aiw.dev/application-inspection/v0alpha1"
    );
    assert_eq!(value["kind"], "exe");
    assert_eq!(value["architecture"], "x64");
    assert_eq!(value["signatureStatus"], "missing");
    assert_eq!(
        value["fileAuthority"]["schemaVersion"],
        "aiw.dev/application-file-authority/v0alpha1"
    );
    assert_eq!(value["fileAuthority"]["linkCount"], 1);
    assert_eq!(value["fileAuthority"]["sha256"], value["sha256"]);
    assert_eq!(value["fileAuthority"]["sizeBytes"], value["sizeBytes"]);
    assert_eq!(value["fileAuthority"]["onlyUnnamedDataStream"], true);

    let portable = temp.path().join("portable");
    fs::create_dir(&portable).unwrap();
    fs::write(portable.join("app.txt"), b"portable").unwrap();
    let inspected_portable = Command::new(aiw())
        .args(["application", "inspect", "--source"])
        .arg(&portable)
        .args(["--kind", "portable-directory"])
        .output()
        .unwrap();
    assert!(inspected_portable.status.success());
    assert!(inspected_portable.stderr.is_empty());
    let portable_value = parse_one_json(&inspected_portable.stdout);
    assert_eq!(portable_value["kind"], "portableDirectory");
    assert_eq!(
        portable_value["portableDirectoryAuthority"]["schemaVersion"],
        "aiw.dev/portable-directory-authority/v0alpha1"
    );
    assert_eq!(
        portable_value["portableDirectoryAuthority"]["manifestSha256"],
        portable_value["portableManifest"]["manifestSha256"]
    );
    assert_eq!(
        portable_value["portableDirectoryAuthority"]["entries"][0]["relativePath"],
        "app.txt"
    );

    let rejected = Command::new(aiw())
        .args(["application", "inspect", "--source"])
        .arg(&source)
        .args(["--kind", "msi"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    let error = parse_one_json(&rejected.stderr);
    assert_eq!(error["code"], "AIW_APPLICATION_INSPECTION_REJECTED");
    assert_eq!(error["stage"], "applicationInspection");

    #[cfg(windows)]
    {
        fs::write(format!("{}:extra", source.display()), b"untrusted").unwrap();
        let streamed = Command::new(aiw())
            .args(["application", "inspect", "--source"])
            .arg(&source)
            .args(["--kind", "exe"])
            .output()
            .unwrap();
        assert!(!streamed.status.success());
        assert!(streamed.stdout.is_empty());
        let error = parse_one_json(&streamed.stderr);
        assert_eq!(error["code"], "AIW_APPLICATION_AUTHORITY_REJECTED");
    }
}

#[cfg(windows)]
#[test]
fn protected_file_import_is_receipt_last_create_new_and_read_only_verifiable() {
    let temp = TempDir::new();
    let source = temp.path().join("fixture.exe");
    fs::copy(aiw(), &source).unwrap();
    let intake_parent = temp.path().join("intakes");
    fs::create_dir(&intake_parent).unwrap();
    let imported = Command::new(aiw())
        .args(["application", "import", "--source"])
        .arg(&source)
        .args(["--kind", "exe", "--intake-parent"])
        .arg(&intake_parent)
        .args(["--intake-id", "cli-intake-001"])
        .output()
        .unwrap();
    assert!(
        imported.status.success(),
        "protected file import failed: stdout={} stderr={}",
        String::from_utf8_lossy(&imported.stdout),
        String::from_utf8_lossy(&imported.stderr)
    );
    assert!(imported.stderr.is_empty());
    let receipt = parse_one_json(&imported.stdout);
    assert_eq!(
        receipt["schemaVersion"],
        "aiw.dev/application-file-import-receipt/v0alpha2"
    );
    assert_eq!(receipt["sourceKind"], "exe");
    assert_eq!(receipt["payloadRelativePath"], "source/payload.exe");
    let receipt_path = temp.path().join("receipt.json");
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();

    let verified = Command::new(aiw())
        .args(["application", "verify-import", "--receipt"])
        .arg(&receipt_path)
        .output()
        .unwrap();
    assert!(verified.status.success());
    assert!(verified.stderr.is_empty());
    let verification = parse_one_json(&verified.stdout);
    assert_eq!(verification["verified"], true);
    assert_eq!(
        verification["schemaVersion"],
        "aiw.dev/application-file-import-verification/v0alpha1"
    );

    let collision = Command::new(aiw())
        .args(["application", "import", "--source"])
        .arg(&source)
        .args(["--kind", "exe", "--intake-parent"])
        .arg(&intake_parent)
        .args(["--intake-id", "cli-intake-001"])
        .output()
        .unwrap();
    assert!(!collision.status.success());
    assert!(collision.stdout.is_empty());
    let collision_error = parse_one_json(&collision.stderr);
    assert_eq!(collision_error["code"], "AIW_APPLICATION_IMPORT_REJECTED");
    assert_eq!(collision_error["retryable"], false);

    let payload = receipt["payload"]["finalPath"].as_str().unwrap();
    fs::write(payload, b"tampered").unwrap();
    let rejected = Command::new(aiw())
        .args(["application", "verify-import", "--receipt"])
        .arg(&receipt_path)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    let rejected_error = parse_one_json(&rejected.stderr);
    assert_eq!(
        rejected_error["code"],
        "AIW_APPLICATION_IMPORT_VERIFICATION_REJECTED"
    );
    assert_eq!(rejected_error["stage"], "applicationImportVerification");
}

#[cfg(windows)]
#[test]
fn downloaded_import_requires_explicit_archiving_and_preserves_metadata() {
    let temp = TempDir::new();
    let source = temp.path().join("download.exe");
    fs::copy(aiw(), &source).unwrap();
    let stream = format!("{}:Zone.Identifier", source.display());
    let origin = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.invalid/private\r\n";
    fs::write(&stream, origin).unwrap();
    let inspect = Command::new(aiw())
        .args(["application", "inspect", "--kind", "exe", "--source"])
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        inspect.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let observed = parse_one_json(&inspect.stdout);
    assert_eq!(
        observed["fileAuthority"]["downloadMetadata"][0]["name"],
        "Zone.Identifier"
    );
    assert!(!String::from_utf8_lossy(&inspect.stdout).contains("example.invalid/private"));
    let invoke = |explicit: bool| {
        let mut command = Command::new(aiw());
        command
            .args(["application", "import", "--kind", "exe", "--source"])
            .arg(&source)
            .args(["--intake-parent"])
            .arg(temp.path())
            .args(["--intake-id", "download-intake"]);
        if explicit {
            command.arg("--archive-download-metadata");
        }
        command.output().unwrap()
    };
    assert!(!invoke(false).status.success());
    assert!(!temp.path().join("download-intake").exists());
    let imported = invoke(true);
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let receipt = parse_one_json(&imported.stdout);
    assert_eq!(
        receipt["schemaVersion"],
        "aiw.dev/application-file-import-receipt/v0alpha3"
    );
    assert_eq!(
        receipt["downloadMetadataArchive"]["policy"],
        "archiveForSandbox"
    );
    assert_eq!(fs::read(&stream).unwrap(), origin);
    assert_eq!(
        fs::read(
            receipt["downloadMetadataArchive"]["entries"][0]["identity"]["finalPath"]
                .as_str()
                .unwrap()
        )
        .unwrap(),
        origin
    );
    let receipt_path = temp.path().join("receipt.json");
    fs::write(&receipt_path, imported.stdout).unwrap();
    let verified = Command::new(aiw())
        .args(["application", "verify-import", "--receipt"])
        .arg(&receipt_path)
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

#[test]
fn protected_portable_import_is_json_only_and_read_only_verifiable() {
    let temp = TempDir::new();
    let source = temp.path().join("portable");
    fs::create_dir(&source).unwrap();
    fs::create_dir(source.join("bin")).unwrap();
    fs::create_dir(source.join("empty")).unwrap();
    fs::write(source.join("bin").join("app.exe"), b"portable-app").unwrap();
    fs::write(source.join("readme.txt"), b"readme").unwrap();
    let intake_parent = temp.path().join("intakes");
    fs::create_dir(&intake_parent).unwrap();

    let imported = Command::new(aiw())
        .args(["application", "import-portable", "--source"])
        .arg(&source)
        .arg("--intake-parent")
        .arg(&intake_parent)
        .args(["--intake-id", "portable-001"])
        .output()
        .unwrap();
    assert!(
        imported.status.success(),
        "protected portable import failed: stdout={} stderr={}",
        String::from_utf8_lossy(&imported.stdout),
        String::from_utf8_lossy(&imported.stderr)
    );
    assert!(imported.stderr.is_empty());
    let receipt = parse_one_json(&imported.stdout);
    assert_eq!(
        receipt["schemaVersion"],
        "aiw.dev/portable-directory-import-receipt/v0alpha2"
    );
    assert_eq!(receipt["sourceKind"], "portableDirectory");
    assert_eq!(receipt["entryCount"], 4);
    let receipt_path = temp.path().join("portable-receipt.json");
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();

    let verified = Command::new(aiw())
        .args(["application", "verify-portable-import", "--receipt"])
        .arg(&receipt_path)
        .output()
        .unwrap();
    assert!(verified.status.success());
    assert!(verified.stderr.is_empty());
    assert_eq!(parse_one_json(&verified.stdout)["verified"], true);

    let payload = receipt["payloadDirectory"]["finalPath"].as_str().unwrap();
    fs::write(Path::new(payload).join("readme.txt"), b"tampered").unwrap();
    let rejected = Command::new(aiw())
        .args(["application", "verify-portable-import", "--receipt"])
        .arg(&receipt_path)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    let error = parse_one_json(&rejected.stderr);
    assert_eq!(error["code"], "AIW_PORTABLE_IMPORT_VERIFICATION_REJECTED");
    assert_eq!(error["stage"], "portableImportVerification");
}

#[test]
fn legacy_validation_reports_pending_review_as_one_success_result() {
    let project = repo_path("examples/minimal-v0alpha1.aiw.yaml");
    let output = Command::new(aiw())
        .args(["project", "validate", "--path"])
        .arg(project)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let result = parse_one_json(&output.stdout);
    assert_eq!(result["valid"], false);
    assert_eq!(result["sourceSchemaVersion"], "aiw.dev/v0alpha1");
    assert_eq!(result["effectiveSchemaVersion"], "aiw.dev/v0alpha2");
    assert_eq!(result["migrationReview"], "pending");
    assert!(
        result["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["code"] == "migrationReviewPending")
    );
}

#[test]
fn migration_is_non_destructive_create_new_and_returns_bounded_receipt() {
    let temp = TempDir::new();
    let source = repo_path("examples/minimal-v0alpha1.aiw.yaml");
    let original_source = fs::read(&source).unwrap();
    let destination = temp.path().join("migrated.aiw.yaml");

    let first = Command::new(aiw())
        .args(["project", "migrate", "--path"])
        .arg(&source)
        .arg("--output")
        .arg(&destination)
        .output()
        .unwrap();
    assert!(first.status.success());
    assert!(first.stderr.is_empty());
    let receipt = parse_one_json(&first.stdout);
    assert_eq!(receipt["migrationReview"], "pending");
    assert_eq!(receipt["planningValid"], false);
    assert!(receipt.get("project").is_none());
    let migrated = fs::read(&destination).unwrap();
    assert_ne!(migrated, original_source);
    assert_eq!(fs::read(&source).unwrap(), original_source);

    let second = Command::new(aiw())
        .args(["project", "migrate", "--path"])
        .arg(&source)
        .arg("--output")
        .arg(&destination)
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(second.stdout.is_empty());
    assert_eq!(parse_one_json(&second.stderr)["code"], "AIW_CLI_FAILED");
    assert_eq!(fs::read(&destination).unwrap(), migrated);
}

#[test]
fn run_plan_rejects_pending_migration_and_project_hash_drift_before_persisting() {
    let temp = TempDir::new();
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let plan = temp.path().join("plan.json");
    let current = temp.path().join("project.yaml");
    fs::copy(repo_path("examples/minimal.aiw.yaml"), &current).unwrap();
    write_plan(&plan, &current, None);
    let changed = fs::read_to_string(&current).unwrap().replace(
        "Contoso Editor isolation assessment",
        "Changed project revision",
    );
    fs::write(&current, changed).unwrap();

    let mismatch = Command::new(aiw())
        .args(["run", "plan", "--root"])
        .arg(&root)
        .arg("--plan")
        .arg(&plan)
        .arg("--project")
        .arg(&current)
        .output()
        .unwrap();
    assert!(!mismatch.status.success());
    assert!(!root.join("runs").exists());

    let legacy = repo_path("examples/minimal-v0alpha1.aiw.yaml");
    let pending = Command::new(aiw())
        .args(["run", "plan", "--root"])
        .arg(&root)
        .arg("--plan")
        .arg(&plan)
        .arg("--project")
        .arg(&legacy)
        .output()
        .unwrap();
    assert!(!pending.status.success());
    assert!(!root.join("runs").exists());
}

#[test]
fn legacy_unbound_run_plan_fails_with_stable_schema_error() {
    let temp = TempDir::new();
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let plan = temp.path().join("legacy-plan.json");
    fs::write(
        &plan,
        br#"{"schema":"aiw.dev/run-plan/v0alpha1","runId":"run-one","projectId":"contoso-editor","lifecycle":"assessment","createdAt":"now","actions":[{"kind":"assessHost"}],"trustDeltas":[]}"#,
    )
    .unwrap();
    let output = Command::new(aiw())
        .args(["run", "plan", "--root"])
        .arg(&root)
        .arg("--plan")
        .arg(&plan)
        .arg("--project")
        .arg(repo_path("examples/minimal.aiw.yaml"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(
        parse_one_json(&output.stderr)["code"],
        "AIW_PLAN_SCHEMA_UNSUPPORTED"
    );
    assert!(!root.join("runs").exists());
}

#[test]
fn generic_run_plan_rejects_wsb_before_creating_storage() {
    let temp = TempDir::new();
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let project = repo_path("examples/minimal.aiw.yaml");
    let plan_path = temp.path().join("wsb-plan.json");
    write_wsb_plan(&plan_path, &project);
    let output = Command::new(aiw())
        .args(["run", "plan", "--root"])
        .arg(&root)
        .arg("--plan")
        .arg(&plan_path)
        .arg("--project")
        .arg(&project)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = parse_one_json(&output.stderr);
    assert_eq!(error["code"], "AIW_WSB_IMPORT_REQUIRED");
    assert_eq!(error["runId"], "run-one");
    assert!(!root.join("runs").exists());
}

#[test]
fn run_status_is_read_only_for_missing_and_existing_runs() {
    let temp = TempDir::new();
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let missing = Command::new(aiw())
        .args(["run", "status", "--root"])
        .arg(&root)
        .args(["--run-id", "missing"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(!root.join("runs").exists());

    let project = repo_path("examples/minimal.aiw.yaml");
    let plan = temp.path().join("plan.json");
    write_plan(&plan, &project, None);
    let created = Command::new(aiw())
        .args(["run", "plan", "--root"])
        .arg(&root)
        .arg("--plan")
        .arg(&plan)
        .arg("--project")
        .arg(&project)
        .output()
        .unwrap();
    assert!(created.status.success());
    let journal = root.join("runs/run-one/events.jsonl");
    let before = fs::read(&journal).unwrap();
    let status = Command::new(aiw())
        .args(["run", "status", "--root"])
        .arg(&root)
        .args(["--run-id", "run-one"])
        .output()
        .unwrap();
    assert!(status.status.success());
    let status_json = parse_one_json(&status.stdout);
    assert_eq!(status_json["schemaVersion"], "aiw.dev/run-status/v0alpha1");
    assert_eq!(status_json["runId"], "run-one");
    assert_eq!(status_json["core"]["status"], "pendingApproval");
    assert_eq!(status_json["windowsSandbox"]["status"], "none");
    assert_eq!(fs::read(journal).unwrap(), before);
}

#[test]
fn corrupt_wsb_transaction_errors_preserve_run_identity() {
    let temp = TempDir::new();
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let project = repo_path("examples/minimal.aiw.yaml");
    let plan = temp.path().join("plan.json");
    write_plan(&plan, &project, None);
    let created = Command::new(aiw())
        .args(["run", "plan", "--root"])
        .arg(&root)
        .arg("--plan")
        .arg(&plan)
        .arg("--project")
        .arg(&project)
        .output()
        .unwrap();
    assert!(created.status.success());
    let transaction_dir = root.join("runs/run-one/wsb-session-transaction");
    fs::create_dir(&transaction_dir).unwrap();
    fs::write(transaction_dir.join("00000000000000000001.json"), b"{}").unwrap();

    for command in ["status", "recover"] {
        let output = Command::new(aiw())
            .args(["run", command, "--root"])
            .arg(&root)
            .args(["--run-id", "run-one"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error = parse_one_json(&output.stderr);
        assert_eq!(error["code"], "AIW_WSB_SESSION_STATUS_INVALID");
        assert_eq!(error["stage"], "wsbSessionStatus");
        assert_eq!(error["runId"], "run-one");
        assert_eq!(error["retryable"], false);
        assert!(error["detail"].as_str().unwrap().chars().count() <= 512);
    }
}

#[test]
fn clean_wsb_transaction_without_terminal_result_fails_closed() {
    let temp = TempDir::new();
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let project = repo_path("examples/minimal.aiw.yaml");
    let plan_path = temp.path().join("wsb-plan.json");
    let plan = write_wsb_plan(&plan_path, &project);
    let layout = persist_test_wsb_import(&root, &plan);
    layout
        .write_approval(&ApprovalRecord::for_plan(&plan, "admin", "now").unwrap())
        .unwrap();
    write_clean_wsb_transaction(&layout.run_dir(), &plan);
    let journal = layout.journal_path();
    let before = fs::read(&journal).unwrap();

    let status = Command::new(aiw())
        .args(["run", "status", "--root"])
        .arg(&root)
        .args(["--run-id", "run-one"])
        .output()
        .unwrap();
    assert!(status.status.success());
    let status_json = parse_one_json(&status.stdout);
    assert_eq!(status_json["core"]["status"], "ready");
    assert_eq!(status_json["windowsSandbox"]["status"], "recoveryRequired");
    assert_eq!(
        status_json["windowsSandbox"]["reasonCode"],
        "legacy-request-location-unavailable"
    );
    assert_eq!(fs::read(&journal).unwrap(), before);

    let recovery = Command::new(aiw())
        .args(["run", "recover", "--root"])
        .arg(&root)
        .args(["--run-id", "run-one"])
        .output()
        .unwrap();
    assert!(!recovery.status.success());
    assert!(recovery.stdout.is_empty());
    let error = parse_one_json(&recovery.stderr);
    assert_eq!(error["code"], "AIW_WSB_RECOVERY_FAILED");
    assert_eq!(error["stage"], "wsbRecovery");
    assert_eq!(error["runId"], "run-one");
    assert_eq!(fs::read(journal).unwrap(), before);

    layout
        .write_result(
            &RunResult::new(
                "run-one",
                RunOutcome::InsufficientEvidence,
                "now",
                None,
                true,
                "provider cleanup was previously verified",
            )
            .unwrap(),
        )
        .unwrap();
    let terminal = Command::new(aiw())
        .args(["run", "recover", "--root"])
        .arg(&root)
        .args(["--run-id", "run-one"])
        .output()
        .unwrap();
    assert!(!terminal.status.success());
    let terminal_error = parse_one_json(&terminal.stderr);
    assert_eq!(terminal_error["code"], "AIW_WSB_RECOVERY_FAILED");
    assert_eq!(terminal_error["runId"], "run-one");
}

#[test]
fn recover_repairs_interrupted_core_journal_before_provider_reconciliation() {
    let temp = TempDir::new();
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let project = repo_path("examples/minimal.aiw.yaml");
    let plan_path = temp.path().join("wsb-plan.json");
    let plan = write_wsb_plan(&plan_path, &project);
    let layout = persist_test_wsb_import(&root, &plan);
    layout
        .write_approval(&ApprovalRecord::for_plan(&plan, "admin", "now").unwrap())
        .unwrap();
    write_clean_wsb_transaction(&layout.run_dir(), &plan);
    let mut journal = OpenOptions::new()
        .append(true)
        .open(layout.journal_path())
        .unwrap();
    journal.write_all(b"interrupted-tail").unwrap();
    journal.sync_all().unwrap();
    drop(journal);

    let recovery = Command::new(aiw())
        .args(["run", "recover", "--root"])
        .arg(&root)
        .args(["--run-id", "run-one"])
        .output()
        .unwrap();
    assert!(!recovery.status.success());
    let error = parse_one_json(&recovery.stderr);
    assert_eq!(error["code"], "AIW_WSB_RECOVERY_FAILED");
    assert_eq!(error["stage"], "wsbRecovery");
    assert_eq!(error["runId"], "run-one");
    assert!(
        layout.status().is_ok(),
        "core recovery did not repair the tail"
    );
}

#[test]
fn rejected_start_and_provider_recovery_preserve_run_identity() {
    let temp = TempDir::new();
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let project = repo_path("examples/minimal.aiw.yaml");
    let start = Command::new(aiw())
        .args(["run", "start", "--root"])
        .arg(&root)
        .args(["--run-id", "exact-run-id", "--project"])
        .arg(&project)
        .args([
            "--guest-agent-sha256",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .output()
        .unwrap();
    assert!(!start.status.success());
    let start_error = parse_one_json(&start.stderr);
    assert_eq!(start_error["code"], "AIW_WSB_START_REJECTED");
    assert_eq!(start_error["runId"], "exact-run-id");

    let plan = temp.path().join("plan.json");
    write_plan(&plan, &project, None);
    let created = Command::new(aiw())
        .args(["run", "plan", "--root"])
        .arg(&root)
        .arg("--plan")
        .arg(&plan)
        .arg("--project")
        .arg(&project)
        .output()
        .unwrap();
    assert!(created.status.success());
    let run_dir = root.join("runs/run-one");
    let transaction_dir = run_dir.join("wsb-session-transaction");
    fs::create_dir(&transaction_dir).unwrap();
    let journal = run_dir.join("events.jsonl");
    let before = fs::read(&journal).unwrap();
    let recovery = Command::new(aiw())
        .args(["run", "recover", "--root"])
        .arg(&root)
        .args(["--run-id", "run-one"])
        .output()
        .unwrap();
    assert!(!recovery.status.success());
    let recovery_error = parse_one_json(&recovery.stderr);
    assert_eq!(recovery_error["code"], "AIW_WSB_RECOVERY_FAILED");
    assert_eq!(recovery_error["stage"], "wsbRecovery");
    assert_eq!(recovery_error["runId"], "run-one");
    assert_eq!(fs::read(journal).unwrap(), before);
    assert!(transaction_dir.is_dir());
}

#[test]
fn duplicate_project_keys_are_rejected_before_version_dispatch() {
    let temp = TempDir::new();
    let project = temp.path().join("duplicate.json");
    fs::write(
        &project,
        br#"{"schemaVersion":"aiw.dev/v0alpha1","schemaVersion":"aiw.dev/v0alpha2"}"#,
    )
    .unwrap();

    let output = Command::new(aiw())
        .args(["project", "validate", "--path"])
        .arg(project)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(parse_one_json(&output.stderr)["code"], "AIW_CLI_FAILED");
}

#[test]
fn versioned_project_and_orchestrator_schemas_are_public() {
    for (kind, expected_title) in [
        ("project-v0alpha1", "LegacyProjectV0Alpha1"),
        ("project-v0alpha2", "Project"),
        ("run-plan", "RunPlan"),
        ("run-plan-v0alpha1", "LegacyRunPlanV0Alpha1"),
        ("run-plan-v0alpha2", "LegacyRunPlanV0Alpha2"),
        ("run-plan-v0alpha3", "RunPlan"),
        ("approval-record", "ApprovalRecord"),
        ("run-event", "RunEvent"),
        ("run-result", "RunResult"),
        ("cancellation-request", "CancellationRequest"),
        ("recovery-status", "RecoveryStatus"),
        ("run-status", "RunStatusEnvelope"),
        ("wsb-session-transaction", "SessionTransaction"),
        ("wsb-session-status", "WsbSessionStatus"),
        ("wsb-preparation-receipt", "WsbPreparationReceipt"),
        ("wsb-preparation-result", "WsbPreparationResult"),
        ("wsb-planning-import-receipt", "WsbPlanningImportReceipt"),
        ("wsb-planning-import-result", "WsbPlanningImportResult"),
        ("wsb-revocation-record", "WsbRevocationRecord"),
        ("error-envelope", "AiwError"),
    ] {
        let output = Command::new(aiw()).args(["schema", kind]).output().unwrap();
        assert!(
            output.status.success(),
            "schema command failed for {kind}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(parse_one_json(&output.stdout)["title"], expected_title);
    }
}

#[cfg(windows)]
#[test]
fn preparation_rejects_pending_migration_before_creating_workspace() {
    let temp = TempDir::new();
    let run_id = "invalid-preparation";
    let workspace = temp.path().join(run_id);
    let output = Command::new(aiw())
        .args(["run", "prepare-wsb", "--run-id", run_id, "--project"])
        .arg(repo_path("examples/minimal-v0alpha1.aiw.yaml"))
        .args(["--guest-agent", "C:\\missing-agent.exe"])
        .args(["--guest-agent-sha256", &"0".repeat(64)])
        .arg("--workspace-parent")
        .arg(temp.path())
        .args(["--created-at", "2026-08-29T00:00:00Z"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = parse_one_json(&output.stderr);
    assert_eq!(error["code"], "AIW_WSB_PREPARATION_PROJECT_INVALID");
    assert_eq!(error["stage"], "wsbPreparationPreflight");
    assert_eq!(error["runId"], run_id);
    assert!(!workspace.exists());
}

#[cfg(windows)]
#[test]
fn powershell_preserves_structured_stderr_envelope() {
    let temp = TempDir::new();
    let script =
        repo_path("powershell/AppIsolationWorkbench/AppIsolationWorkbench.Integration.Tests.ps1");
    let module = repo_path("powershell/AppIsolationWorkbench/AppIsolationWorkbench.psd1");
    // Test-only explicit image; privileged production selection never reads it.
    let runtime = std::env::var_os("AIW_TEST_PWSH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(aiw_probe::powershell::POWERSHELL_EXECUTABLE));
    assert!(
        runtime.is_absolute()
            && runtime
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("pwsh.exe"))
    );
    let output = Command::new(runtime)
        .args(["-NoLogo", "-NoProfile", "-File"])
        .arg(script)
        .arg("-ModulePath")
        .arg(module)
        .arg("-CliPath")
        .arg(aiw())
        .arg("-RootPath")
        .arg(temp.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "PowerShell integration failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(all(target_os = "windows", target_env = "msvc", target_arch = "x86_64"))]
#[test]
fn windows_cli_reserves_measured_native_stack() {
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_aiw")).unwrap();
    assert_eq!(&bytes[..2], b"MZ");
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    assert_eq!(&bytes[pe..pe + 4], b"PE\0\0");
    let optional = pe + 24;
    assert_eq!(
        u16::from_le_bytes(bytes[optional..optional + 2].try_into().unwrap()),
        0x20b
    );
    let reserve = u64::from_le_bytes(bytes[optional + 72..optional + 80].try_into().unwrap());
    assert_eq!(reserve, 8 * 1024 * 1024);
}
