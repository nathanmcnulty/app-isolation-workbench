//! Desktop boundary for preparing and running a reviewed generic assessment.
use crate::results::{LocalChain, LocalLocationKind, contains_path, hold_existing_location};
use crate::{Phase, ResultOutcome, ResultView};
use aiw_admin_workflow::{
    ApprovalGate, ApprovalReview,
    application_assessment::{self, ApplicationAssessmentRun, PreparedApplicationAssessment},
    approve_review, wait_for_start,
};
use aiw_orchestrator::{AiwError, RunLayout};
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
    application_assessment::prepare_from_files(
        project.resolved_path(),
        settings.resolved_path(),
        source.resolved_path(),
        &inputs,
        guest_agent.resolved_path(),
        guest_agent_sha256,
        evidence_parent.resolved_path(),
        operator,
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

pub fn run_with_gate(
    prepared: PreparedApplicationAssessment,
    gate: &dyn ApprovalGate,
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
            match application_assessment::start(run)? {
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
enum AssessmentDispatch {
    ApprovalDeclined,
    StartDeclined,
    Attempted(Result<()>),
}

fn dispatch_with_gate(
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
    let report_markdown = match report {
        Ok(report) => serde_json::to_string_pretty(&report)?,
        Err(error) => {
            summary.push_str(&format!("\n\nReport verification stopped. {error:#}"));
            String::new()
        }
    };
    Ok((
        phase,
        ResultView {
            outcome,
            live_generic_assessment: true,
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
    use aiw_orchestrator::{
        APPLICATION_CHANNEL_START_INTENT_FILE, ApprovalRecord, PlannedAction, RecoveryStatus,
        RunLifecycleKind, RunPlan,
    };
    use serde_json::{Value, json};
    use std::{cell::Cell, fs};

    struct OwnedFixture(PathBuf);

    impl Drop for OwnedFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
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
        prepare(
            &fixture.project,
            &fixture.settings,
            &fixture.source,
            &fixture.inputs,
            &fixture.guest_agent,
            &fixture.guest_agent_sha256,
            &fixture.evidence_parent,
            &fixture.operator,
        )
        .unwrap()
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
        let (phase, result) = run_with_gate(prepared, &gate).unwrap();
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
