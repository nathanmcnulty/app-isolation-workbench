//! Desktop boundary for reading, exporting and comparing retained assessments.
use crate::results::{LocalChain, LocalLocationKind, hold_existing_location, write_new};
use aiw_admin_workflow::application_assessment::{self, ApplicationAssessmentRun};
use aiw_runner::GenericApplicationRunReport;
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
