//! Source-neutral, ordinary-user operator session. This is distinct from the
//! authenticated noninteractive CLI assessment: a visible window and normal
//! exit do not establish independently measured application functionality.
use aiw_probe::{PortableContentEntry, PortableContentManifest};
use aiw_schema::{ApplicationSource, CandidateConfiguration, Project, ScenarioStep};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::assessment::{AssessmentBlocker, AssessmentBlockerCode as B, compile_operator_intake};

pub const COMPILED_OPERATOR_SESSION_SCHEMA: &str = "aiw.dev/compiled-operator-session/v0alpha1";
pub const OPERATOR_SESSION_SCOPE: &str = "Ordinary standard-user visible application operator session; bounded window observation, natural close, and cleanup. Operator tasks, effective isolation and general compatibility are not independently measured.";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledOperatorSession {
    pub schema_version: String,
    pub semantic_sha256: String,
    pub portable_manifest_sha256: String,
    pub portable_entries: Vec<PortableContentEntry>,
    pub portable_total_size_bytes: u64,
    pub standalone_exe: bool,
    pub entrypoint: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub arguments: Vec<String>,
    pub window_wait_seconds: u32,
    pub operator_session_seconds: u32,
    pub expected_exit_code: i32,
}

fn refused(code: B, field: &str, message: &str) -> AssessmentBlocker {
    AssessmentBlocker {
        code,
        field: field.into(),
        message: message.into(),
    }
}

pub fn compile_operator_session(
    project: &Project,
    scenario_id: &str,
    manifest: &PortableContentManifest,
) -> Result<CompiledOperatorSession, Vec<AssessmentBlocker>> {
    compile(project, scenario_id, manifest).map_err(|error| vec![error])
}

fn compile(
    project: &Project,
    scenario_id: &str,
    manifest: &PortableContentManifest,
) -> Result<CompiledOperatorSession, AssessmentBlocker> {
    if let Some(issue) = aiw_schema::validate_project_for_planning(project).first() {
        return Err(refused(
            B::InvalidProject,
            "project",
            &format!("project validation failed: {issue:?}"),
        ));
    }
    if !matches!(project.candidates.as_slice(), [candidate] if matches!(candidate.config, CandidateConfiguration::Baseline))
    {
        return Err(refused(
            B::UnsupportedCandidate,
            "candidates",
            "Operator use requires one ordinary standard-user candidate.",
        ));
    }
    let standalone_exe = match project.application {
        ApplicationSource::Exe(_) => true,
        ApplicationSource::PortableDirectory(_) => false,
        _ => {
            return Err(refused(
                B::UnsupportedSource,
                "application",
                "Choose a known portable application or standalone EXE, not an installer.",
            ));
        }
    };
    let scenario = project
        .scenarios
        .iter()
        .find(|s| s.id == scenario_id)
        .ok_or_else(|| {
            refused(
                B::InvalidSettings,
                "scenarioId",
                "Selected operator scenario does not exist.",
            )
        })?;
    let operations = if standalone_exe {
        scenario.steps.as_slice()
    } else if let [ScenarioStep::Install, rest @ ..] = scenario.steps.as_slice() {
        rest
    } else {
        return Err(refused(
            B::UnsupportedStep,
            "scenario.steps",
            "Portable source must be staged before launch.",
        ));
    };
    let [
        launch @ ScenarioStep::Launch { .. },
        ScenarioStep::WaitForProcess {
            image,
            timeout_seconds: window_wait_seconds,
        },
        ScenarioStep::WaitForUserClose {
            timeout_seconds: operator_session_seconds,
        },
        exit @ ScenarioStep::ExpectExitCode { value: 0 },
    ] = operations
    else {
        return Err(refused(
            B::UnsupportedStep,
            "scenario.steps",
            "Operator session requires exactly one reviewed launch, bounded window readiness, natural user close, and exit code 0.",
        ));
    };
    // Share the current MSI operator limits (1..60 seconds to observe a
    // window and 30..600 seconds to close). Their sum is the launch lifetime;
    // the outer worker must additionally bound staging and cleanup.
    if !(1..=60).contains(window_wait_seconds) || !(30..=600).contains(operator_session_seconds) {
        return Err(refused(
            B::InvalidSettings,
            "scenario.steps",
            "Window readiness must be 1–60 seconds and operator close 30–600 seconds.",
        ));
    }
    let mut projected = project.clone();
    let selected = projected
        .scenarios
        .iter_mut()
        .find(|s| s.id == scenario_id)
        .expect("validated scenario");
    selected.steps = if standalone_exe {
        vec![launch.clone(), exit.clone()]
    } else {
        vec![ScenarioStep::Install, launch.clone(), exit.clone()]
    };
    let intake = compile_operator_intake(&projected, scenario_id, manifest)?;
    if image != intake.path.rsplit('/').next().unwrap_or_default() {
        return Err(refused(
            B::MissingEntryPoint,
            "scenario.steps.waitForProcess",
            "Window must belong to the reviewed executable, not an arbitrary process.",
        ));
    }
    let mut compiled = CompiledOperatorSession {
        schema_version: COMPILED_OPERATOR_SESSION_SCHEMA.into(),
        semantic_sha256: String::new(),
        portable_manifest_sha256: manifest.manifest_sha256.clone(),
        portable_entries: manifest.entries.clone(),
        portable_total_size_bytes: manifest.total_size_bytes,
        standalone_exe,
        entrypoint: intake.entrypoint,
        path: intake.path,
        sha256: intake.sha256,
        size_bytes: intake.size_bytes,
        arguments: intake.arguments,
        window_wait_seconds: *window_wait_seconds,
        operator_session_seconds: *operator_session_seconds,
        expected_exit_code: 0,
    };
    let semantic = serde_json::json!({
        "schemaVersion":compiled.schema_version,"manifestSha256":compiled.portable_manifest_sha256,
        "standaloneExe":compiled.standalone_exe,"entrypoint":compiled.entrypoint,
        "path":compiled.path,"sha256":compiled.sha256,"sizeBytes":compiled.size_bytes,
        "arguments":compiled.arguments,"windowWaitSeconds":compiled.window_wait_seconds,
        "operatorSessionSeconds":compiled.operator_session_seconds,"expectedExitCode":compiled.expected_exit_code,
        "runtime":"ordinaryVisibleOperator"
    });
    let bytes = aiw_evidence::canonical_json_bytes(&semantic).map_err(|_| {
        refused(
            B::InvalidSettings,
            "compiled",
            "Cannot encode semantic identity.",
        )
    })?;
    compiled.semantic_sha256 = hex::encode(Sha256::digest(bytes));
    Ok(compiled)
}

impl CompiledOperatorSession {
    pub fn total_timeout_seconds(&self) -> u32 {
        self.window_wait_seconds
            .saturating_add(self.operator_session_seconds)
    }

    /// Worker-side wire validation reuses compiler rules. It does not establish
    /// custody or approval; the host must compare independently protected source.
    pub fn validate(&self) -> Result<(), AssessmentBlocker> {
        if self.schema_version != COMPILED_OPERATOR_SESSION_SCHEMA || self.expected_exit_code != 0 {
            return Err(refused(
                B::UnsupportedVersion,
                "compiled",
                "Unsupported operator-session contract.",
            ));
        }
        let entry_points =
            serde_json::json!([{"id":self.entrypoint,"path":self.path,"arguments":self.arguments}]);
        let application = if self.standalone_exe {
            serde_json::json!({"type":"exe","path":crate::assessment::ASSESSMENT_EXE_LEAF,
                "sha256":self.sha256,"architecture":"x64","entryPoints":entry_points})
        } else {
            serde_json::json!({"type":"portableDirectory","path":"source",
                "contentManifestSha256":self.portable_manifest_sha256,
                "architecture":"x64","entryPoints":entry_points})
        };
        let mut steps = Vec::new();
        if !self.standalone_exe {
            steps.push(ScenarioStep::Install);
        }
        steps.extend([
            ScenarioStep::Launch {
                entrypoint: self.entrypoint.clone(),
                arguments: vec![],
            },
            ScenarioStep::WaitForProcess {
                image: self.path.rsplit('/').next().unwrap_or_default().into(),
                timeout_seconds: self.window_wait_seconds,
            },
            ScenarioStep::WaitForUserClose {
                timeout_seconds: self.operator_session_seconds,
            },
            ScenarioStep::ExpectExitCode {
                value: self.expected_exit_code,
            },
        ]);
        let project:Project=serde_json::from_value(serde_json::json!({
            "schemaVersion":aiw_schema::PROJECT_SCHEMA_VERSION,"kind":aiw_schema::PROJECT_KIND,
            "metadata":{"name":"wire-validation","displayName":"Wire validation only","owner":"local"},
            "application":application,
            "isolationIntent":{"runtimeBoundary":"windowsSandbox","network":"blocked","allowClipboard":false,"allowHostFileAccess":false,"allowHostRegistryAccess":false,"requireDescendantCoverage":false},
            "candidates":[{"id":"ordinary","type":"unpackagedBaseline","config":{"type":"baseline"}}],
            "scenarios":[{"id":"operator","description":"Wire validation only","steps":steps}],
            "assertions":{"requireEffectiveBackendMatch":true,"requireTargetTokenEvidence":true,"requireExpectedChildCoverage":false,"requireOfflineCanaryDenied":false,"failOnEvidenceTruncation":true}
        })).map_err(|_| refused(B::InvalidProject,"compiled","Cannot reconstruct reviewed source and scenario."))?;
        let manifest = PortableContentManifest {
            schema_version: aiw_probe::PORTABLE_MANIFEST_SCHEMA.into(),
            root_path: String::new(),
            entries: self.portable_entries.clone(),
            total_size_bytes: self.portable_total_size_bytes,
            manifest_sha256: self.portable_manifest_sha256.clone(),
        };
        if compile(&project, "operator", &manifest)? != *self {
            return Err(refused(
                B::InvalidSettings,
                "compiled",
                "Resolved source, entry, or semantic commitment differs.",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assessment::{
        compile_assessment,
        tests::{exe_fixture, fixture},
    };

    fn operator(project: &mut Project, image: &str) {
        project.candidates.truncate(1);
        let steps = &mut project.scenarios[0].steps;
        let close = steps.pop().unwrap();
        steps.extend([
            ScenarioStep::WaitForProcess {
                image: image.into(),
                timeout_seconds: 30,
            },
            ScenarioStep::WaitForUserClose {
                timeout_seconds: 60,
            },
            close,
        ]);
    }

    #[test]
    fn both_source_kinds_roundtrip_and_require_exact_operator_commitment() {
        for (mut project, settings, manifest) in [fixture(), exe_fixture()] {
            let standalone = matches!(project.application, ApplicationSource::Exe(_));
            let image = if standalone {
                crate::assessment::ASSESSMENT_EXE_LEAF
            } else {
                "tool.exe"
            };
            let original = compile_assessment(&project, &settings, &manifest).unwrap();
            original.validate().unwrap();
            operator(&mut project, image);
            assert!(compile_assessment(&project, &settings, &manifest).is_err());
            let accepted = compile_operator_session(&project, "workflow", &manifest).unwrap();
            assert_eq!(accepted.standalone_exe, standalone);
            assert_eq!(accepted.path, image);
            assert_eq!(accepted.arguments, ["--read", "input.json"]);
            assert_eq!(accepted.total_timeout_seconds(), 90);
            let reread: CompiledOperatorSession =
                serde_json::from_slice(&serde_json::to_vec(&accepted).unwrap()).unwrap();
            assert_eq!(reread, accepted);
            reread.validate().unwrap();
            let mut altered = accepted.clone();
            altered.operator_session_seconds += 1;
            assert!(altered.validate().is_err());
            let mut altered = accepted.clone();
            altered.sha256 = "f".repeat(64);
            assert!(altered.validate().is_err());
            let mut altered = accepted.clone();
            altered.path = "other.exe".into();
            assert!(altered.validate().is_err());
            let steps = &mut project.scenarios[0].steps;
            let last = steps.len() - 2;
            steps[last] = ScenarioStep::WaitForUserClose {
                timeout_seconds: 61,
            };
            let changed = compile_operator_session(&project, "workflow", &manifest).unwrap();
            assert_ne!(accepted.semantic_sha256, changed.semantic_sha256);
            let mut drift = manifest.clone();
            drift.entries[0].sha256 = Some("f".repeat(64));
            assert!(compile_operator_session(&project, "workflow", &drift).is_err());
        }
    }

    #[test]
    fn rejects_wrong_process_arbitrary_operation_and_appcontainer() {
        let (mut project, _, manifest) = fixture();
        operator(&mut project, "not-reviewed.exe");
        assert!(compile_operator_session(&project, "workflow", &manifest).is_err());
        let steps = &mut project.scenarios[0].steps;
        steps[2] = ScenarioStep::WaitForProcess {
            image: "tool.exe".into(),
            timeout_seconds: 30,
        };
        assert!(compile_operator_session(&project, "workflow", &manifest).is_ok());
        let mut extra = project.clone();
        extra.scenarios[0].steps.insert(4, ScenarioStep::Install);
        assert!(compile_operator_session(&extra, "workflow", &manifest).is_err());
        let mut restricted = project.clone();
        restricted.candidates = fixture().0.candidates.into_iter().skip(1).collect();
        assert!(compile_operator_session(&restricted, "workflow", &manifest).is_err());
        let (mut installer, _, actual) = exe_fixture();
        operator(&mut installer, crate::assessment::ASSESSMENT_EXE_LEAF);
        installer.scenarios[0]
            .steps
            .insert(0, ScenarioStep::Install);
        assert!(compile_operator_session(&installer, "workflow", &actual).is_err());
    }
}
