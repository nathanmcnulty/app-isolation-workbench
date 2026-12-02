//! Desktop boundary for protected generic assessment preparation.
use crate::results::{LocalChain, LocalLocationKind, contains_path, hold_existing_location};
use aiw_admin_workflow::application_assessment;
use aiw_orchestrator::AiwError;
use anyhow::{Result, anyhow};
use serde_json::{Value, json};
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
) -> Result<Value> {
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
    let prepared = application_assessment::prepare_from_files(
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
    })?;
    Ok(json!({
        "run": prepared.run,
        "recipe": prepared.review.recipe,
        "plan": prepared.review.plan,
        "proposedApproval": prepared.review.proposed_approval,
    }))
}

fn hold_location(label: &str, path: &Path, kind: LocalLocationKind) -> Result<LocalChain> {
    hold_existing_location(path, kind)
        .map_err(|error| anyhow!("Could not hold the {label}. {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aiw_admin_workflow::application_assessment::ApplicationAssessmentRun;
    use aiw_orchestrator::{APPLICATION_CHANNEL_START_INTENT_FILE, ApprovalRecord, RecoveryStatus};
    use std::fs;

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
            .unwrap_err()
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

    #[test]
    #[ignore = "requires enrolled fixture and an existing empty evidence directory in a disposable Windows VM"]
    fn stages_preparation_in_sandbox_owner_context() {
        let fixture = PathBuf::from(
            std::env::var_os("AIW_DESKTOP_ASSESSMENT_TEST_FIXTURE").expect("set fixture JSON path"),
        );
        let held = hold_location("native test fixture", &fixture, LocalLocationKind::File).unwrap();
        let fixture: NativePreparationFixture =
            serde_json::from_slice(&fs::read(held.resolved_path()).unwrap()).unwrap();
        assert_eq!(fs::read_dir(&fixture.evidence_parent).unwrap().count(), 0);

        let review = prepare(
            &fixture.project,
            &fixture.settings,
            &fixture.source,
            &fixture.inputs,
            &fixture.guest_agent,
            &fixture.guest_agent_sha256,
            &fixture.evidence_parent,
            &fixture.operator,
        )
        .unwrap();
        let run: ApplicationAssessmentRun = serde_json::from_value(review["run"].clone()).unwrap();
        let layout = run.validate().unwrap();
        let snapshot = layout.retained_snapshot().unwrap();
        assert_eq!(fs::read_dir(&fixture.evidence_parent).unwrap().count(), 1);
        assert_eq!(run.agent_sha256, fixture.guest_agent_sha256);
        assert_eq!(snapshot.plan.hash().unwrap(), run.plan_sha256);
        assert_eq!(
            review["plan"],
            serde_json::to_value(&snapshot.plan).unwrap()
        );
        let proposed: ApprovalRecord =
            serde_json::from_value(review["proposedApproval"].clone()).unwrap();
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
        assert!(!layout.result_path().exists());
        assert!(
            !layout
                .run_dir()
                .join(APPLICATION_CHANNEL_START_INTENT_FILE)
                .exists()
        );
        println!("{}", json!({"run": run, "status": "pendingApproval"}));
    }
}
