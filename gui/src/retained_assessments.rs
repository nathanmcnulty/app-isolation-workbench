//! Desktop boundary for opening and comparing two retained assessments.
use crate::results::{LocalChain, LocalLocationKind, hold_existing_location};
use aiw_admin_workflow::application_assessment::{self, ApplicationAssessmentRun};
use aiw_runner::GenericApplicationRunReport;
use serde_json::{Value, json};
use std::path::Path;

pub fn compare(
    baseline_workspace: &Path,
    baseline_run_id: &str,
    candidate_workspace: &Path,
    candidate_run_id: &str,
) -> Result<Value, String> {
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

fn assessment_row(report: &GenericApplicationRunReport) -> Value {
    let workflow_status = report
        .evidence
        .as_ref()
        .filter(|_| report.has_authenticated_start_evidence())
        .map(|evidence| json!(evidence.workflow_status))
        .filter(|status| matches!(status.as_str(), Some("passed" | "failed" | "notRun")));
    json!({
        "runId": report.run_id,
        "mode": report.mode,
        "workflowStatus": workflow_status,
        "cleanupVerified": report.recorded_cleanup_verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    struct OwnedFixture(PathBuf);

    impl Drop for OwnedFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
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
}
