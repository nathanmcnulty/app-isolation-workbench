//! Source-neutral, visible ordinary or Classic AppContainer operator session. This is distinct from the
//! authenticated noninteractive CLI assessment: a visible window and normal
//! exit do not establish independently measured application functionality.
use aiw_probe::{PortableContentEntry, PortableContentManifest};
use aiw_schema::{
    ApplicationArchitecture, ApplicationSource, NetworkIntent, Project, ScenarioStep,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::assessment::{
    AssessmentBlocker, AssessmentBlockerCode as B, AssessmentMode, compile_operator_intake,
};

pub const COMPILED_OPERATOR_SESSION_SCHEMA: &str = "aiw.dev/compiled-operator-session/v0alpha1";
pub const COMPILED_RESTRICTED_OPERATOR_SESSION_SCHEMA: &str =
    "aiw.dev/compiled-operator-session/v0alpha2";
pub const COMPILED_OPERATOR_ARTIFACT_SESSION_SCHEMA: &str =
    "aiw.dev/compiled-operator-session/v0alpha3";
pub const COMPILED_RESTRICTED_OPERATOR_ARTIFACT_SESSION_SCHEMA: &str =
    "aiw.dev/compiled-operator-session/v0alpha4";
pub const COMPILED_X86_OPERATOR_SESSION_SCHEMA: &str = "aiw.dev/compiled-operator-session/v0alpha7";
pub const COMPILED_OPERATOR_STATE_SESSION_SCHEMA: &str =
    "aiw.dev/compiled-operator-session/v0alpha5";
pub const COMPILED_RESTRICTED_OPERATOR_STATE_SESSION_SCHEMA: &str =
    "aiw.dev/compiled-operator-session/v0alpha6";
pub const PORTABLE_OPERATOR_ARTIFACT_GUEST_ROOT: &str = r"C:\AIW\Assessment\Work\AIW\Scenario";
pub const OPERATOR_SESSION_SCOPE: &str = "Ordinary standard-user visible application operator session; bounded window observation, natural close, and cleanup. Operator tasks, effective isolation and general compatibility are not independently measured.";
pub const RESTRICTED_OPERATOR_SESSION_SCOPE: &str = "Classic AppContainer visible application operator session; matching Low-integrity root token, bounded window observation, natural close, and cleanup. Operator tasks, descendants, resource denials, effective isolation and general compatibility are not independently measured.";

fn ordinary_mode() -> AssessmentMode {
    AssessmentMode::Ordinary
}
fn is_ordinary(mode: &AssessmentMode) -> bool {
    *mode == AssessmentMode::Ordinary
}
fn schema_for_mode(
    mode: AssessmentMode,
    artifact: bool,
    state: bool,
    architecture: ApplicationArchitecture,
) -> &'static str {
    if architecture == ApplicationArchitecture::X86 {
        return COMPILED_X86_OPERATOR_SESSION_SCHEMA;
    }
    if state {
        return match mode {
            AssessmentMode::Ordinary => COMPILED_OPERATOR_STATE_SESSION_SCHEMA,
            AssessmentMode::ClassicAppContainer => {
                COMPILED_RESTRICTED_OPERATOR_STATE_SESSION_SCHEMA
            }
        };
    }
    match (mode, artifact) {
        (AssessmentMode::Ordinary, false) => COMPILED_OPERATOR_SESSION_SCHEMA,
        (AssessmentMode::ClassicAppContainer, false) => COMPILED_RESTRICTED_OPERATOR_SESSION_SCHEMA,
        (AssessmentMode::Ordinary, true) => COMPILED_OPERATOR_ARTIFACT_SESSION_SCHEMA,
        (AssessmentMode::ClassicAppContainer, true) => {
            COMPILED_RESTRICTED_OPERATOR_ARTIFACT_SESSION_SCHEMA
        }
    }
}

pub fn default_operator_architecture() -> ApplicationArchitecture {
    ApplicationArchitecture::X64
}
pub fn is_default_operator_architecture(architecture: &ApplicationArchitecture) -> bool {
    *architecture == ApplicationArchitecture::X64
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledOperatorSession {
    pub schema_version: String,
    // Ordinary v1 serialized bytes and hashes remain unchanged.
    #[serde(default = "ordinary_mode", skip_serializing_if = "is_ordinary")]
    pub mode: AssessmentMode,
    #[serde(
        default = "default_operator_architecture",
        skip_serializing_if = "is_default_operator_architecture"
    )]
    pub architecture: ApplicationArchitecture,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_artifact: Option<aiw_schema::OperatorArtifactContract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_scope: Option<aiw_schema::OperatorStateScope>,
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
    if project.candidates.len() != 1 {
        return Err(refused(
            B::UnsupportedCandidate,
            "candidates",
            "Operator use requires one ordinary or zero-capability Classic AppContainer candidate.",
        ));
    }
    let architecture = match &project.application {
        ApplicationSource::Exe(source) => source.architecture,
        ApplicationSource::PortableDirectory(source) => source.architecture,
        _ => ApplicationArchitecture::Unknown,
    };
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
        tail @ ..,
    ] = operations
    else {
        return Err(refused(
            B::UnsupportedStep,
            "scenario.steps",
            "Operator session requires exactly one reviewed launch, bounded window readiness, natural user close, and exit code 0.",
        ));
    };
    let (state_scope, tail) = match tail {
        [ScenarioStep::ObserveOperatorState { scope }, rest @ ..] if scope.valid() => {
            (Some(scope.clone()), rest)
        }
        _ => (None, tail),
    };
    let (artifact, exit) = match tail {
        [exit @ ScenarioStep::ExpectExitCode { value: 0 }] => (None, exit),
        [
            ScenarioStep::VerifyOperatorArtifact { contract },
            exit @ ScenarioStep::ExpectExitCode { value: 0 },
        ] if contract.valid() => (Some(contract.clone()), exit),
        _ => {
            return Err(refused(
                B::UnsupportedStep,
                "scenario.steps",
                "Only one reviewed saved-file check followed by exit code 0 is supported.",
            ));
        }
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
        schema_version: schema_for_mode(
            intake.mode,
            artifact.is_some(),
            state_scope.is_some(),
            architecture,
        )
        .into(),
        mode: intake.mode,
        architecture,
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
        operator_artifact: artifact,
        state_scope,
    };
    let mut semantic = serde_json::json!({
        "schemaVersion":compiled.schema_version,"manifestSha256":compiled.portable_manifest_sha256,
        "standaloneExe":compiled.standalone_exe,"entrypoint":compiled.entrypoint,
        "path":compiled.path,"sha256":compiled.sha256,"sizeBytes":compiled.size_bytes,
        "arguments":compiled.arguments,"windowWaitSeconds":compiled.window_wait_seconds,
        "operatorSessionSeconds":compiled.operator_session_seconds,"expectedExitCode":compiled.expected_exit_code,
        "runtime":match compiled.mode { AssessmentMode::Ordinary => "ordinaryVisibleOperator", AssessmentMode::ClassicAppContainer => "classicAppContainerVisibleOperator" }
    });
    if compiled.architecture == ApplicationArchitecture::X86 {
        semantic["architecture"] = serde_json::json!(compiled.architecture);
    }
    if let Some(contract) = &compiled.operator_artifact {
        semantic["operatorArtifact"] = serde_json::to_value(contract).map_err(|_| {
            refused(
                B::InvalidSettings,
                "operatorArtifact",
                "Cannot encode the reviewed artifact.",
            )
        })?;
    }
    if let Some(scope) = &compiled.state_scope {
        semantic["stateScope"] = serde_json::to_value(scope).map_err(|_| {
            refused(
                B::InvalidSettings,
                "stateScope",
                "Cannot encode the reviewed state scope.",
            )
        })?;
    }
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
    pub fn scope(&self) -> &'static str {
        match (self.mode, self.operator_artifact.is_some()) {
            (AssessmentMode::Ordinary, false) => OPERATOR_SESSION_SCOPE,
            (AssessmentMode::ClassicAppContainer, false) => RESTRICTED_OPERATOR_SESSION_SCOPE,
            (AssessmentMode::Ordinary, true) => {
                "Ordinary visible application operator session; verifies the reviewed saved-file size and SHA-256 after natural close and job cleanup. Other tasks and general compatibility are not independently measured."
            }
            (AssessmentMode::ClassicAppContainer, true) => {
                "Classic AppContainer visible application operator session; verifies the measured Low-integrity root, natural close, job cleanup, and reviewed saved-file size and SHA-256. Other tasks, descendants, resource denials, effective isolation and general compatibility are not independently measured."
            }
        }
    }

    pub fn is_restricted(&self) -> bool {
        self.mode == AssessmentMode::ClassicAppContainer
    }
    pub fn total_timeout_seconds(&self) -> u32 {
        self.window_wait_seconds
            .saturating_add(self.operator_session_seconds)
    }

    /// Worker-side wire validation reuses compiler rules. It does not establish
    /// custody or approval; the host must compare independently protected source.
    pub fn validate(&self) -> Result<(), AssessmentBlocker> {
        if self.schema_version
            != schema_for_mode(
                self.mode,
                self.operator_artifact.is_some(),
                self.state_scope.is_some(),
                self.architecture,
            )
            || self.expected_exit_code != 0
        {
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
                "sha256":self.sha256,"architecture":self.architecture,"entryPoints":entry_points})
        } else {
            serde_json::json!({"type":"portableDirectory","path":"source",
                "contentManifestSha256":self.portable_manifest_sha256,
                "architecture":self.architecture,"entryPoints":entry_points})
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
        ]);
        if let Some(scope) = &self.state_scope {
            steps.push(ScenarioStep::ObserveOperatorState {
                scope: scope.clone(),
            });
        }
        if let Some(contract) = &self.operator_artifact {
            steps.push(ScenarioStep::VerifyOperatorArtifact {
                contract: contract.clone(),
            });
        }
        steps.push(ScenarioStep::ExpectExitCode {
            value: self.expected_exit_code,
        });
        let candidate = match self.mode {
            AssessmentMode::Ordinary => {
                serde_json::json!({"id":"ordinary","type":"unpackagedBaseline","config":{"type":"baseline"}})
            }
            AssessmentMode::ClassicAppContainer => {
                serde_json::json!({"id":"restricted","type":"classicAppContainer","config":{"type":"classicAppContainer","network":NetworkIntent::Blocked}})
            }
        };
        let project:Project=serde_json::from_value(serde_json::json!({
            "schemaVersion":aiw_schema::PROJECT_SCHEMA_VERSION,"kind":aiw_schema::PROJECT_KIND,
            "metadata":{"name":"wire-validation","displayName":"Wire validation only","owner":"local"},
            "application":application,
            "isolationIntent":{"runtimeBoundary":"windowsSandbox","network":"blocked","allowClipboard":false,"allowHostFileAccess":false,"allowHostRegistryAccess":false,"requireDescendantCoverage":false},
            "candidates":[candidate],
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
    fn x86_is_operator_only_and_uses_new_reviewed_contracts() {
        for (mut project, settings, manifest) in [fixture(), exe_fixture()] {
            let image = if matches!(project.application, ApplicationSource::Exe(_)) {
                crate::assessment::ASSESSMENT_EXE_LEAF
            } else {
                "tool.exe"
            };
            let set_arch = |project: &mut Project, architecture| match &mut project.application {
                ApplicationSource::Exe(source) => source.architecture = architecture,
                ApplicationSource::PortableDirectory(source) => source.architecture = architecture,
                _ => unreachable!(),
            };
            set_arch(&mut project, ApplicationArchitecture::X86);
            assert!(compile_assessment(&project, &settings, &manifest).is_err());
            operator(&mut project, image);
            for mode in [
                AssessmentMode::Ordinary,
                AssessmentMode::ClassicAppContainer,
            ] {
                let mut selected = project.clone();
                if mode == AssessmentMode::ClassicAppContainer {
                    selected.candidates = fixture().0.candidates.into_iter().skip(1).collect();
                }
                let x86 = compile_operator_session(&selected, "workflow", &manifest).unwrap();
                assert_eq!(x86.architecture, ApplicationArchitecture::X86);
                assert_eq!(serde_json::to_value(&x86).unwrap()["architecture"], "x86");
                assert_eq!(
                    x86.schema_version,
                    schema_for_mode(mode, false, false, ApplicationArchitecture::X86)
                );
                x86.validate().unwrap();
                let mut changed = x86.clone();
                changed.architecture = ApplicationArchitecture::X64;
                assert!(changed.validate().is_err());
                // Mode and optional file check are orthogonal in the one
                // x86 schema, and the result carries the reviewed profile.
                let mut artifact_project = selected.clone();
                let steps = &mut artifact_project.scenarios[0].steps;
                steps.insert(
                    steps.len() - 1,
                    ScenarioStep::VerifyOperatorArtifact {
                        contract: aiw_schema::OperatorArtifactContract {
                            input: None,
                            output: aiw_schema::OperatorArtifactFile {
                                leaf: "saved.txt".into(),
                                sha256: "b".repeat(64),
                                size_bytes: 14,
                            },
                        },
                    },
                );
                let artifact_session =
                    compile_operator_session(&artifact_project, "workflow", &manifest).unwrap();
                assert_eq!(artifact_session.schema_version, x86.schema_version);
                assert_ne!(artifact_session.semantic_sha256, x86.semantic_sha256);
                let request = crate::operator_execution::OperatorSessionGuestRequest::new(
                    "fresh-x86-file",
                    "00112233-4455-6677-8899-aabbccddeeff",
                    &"a".repeat(64),
                    &"b".repeat(64),
                    &"c".repeat(64),
                    artifact_session,
                )
                .unwrap();
                assert_eq!(
                    request.schema_version,
                    crate::operator_execution::X86_OPERATOR_SESSION_REQUEST_SCHEMA
                );
                let mut observation =
                    crate::operator_execution::OperatorSessionObservation::empty(&request);
                observation.error = Some("No execution".into());
                assert_eq!(
                    observation.schema_version,
                    crate::operator_execution::X86_OPERATOR_SESSION_OBSERVATION_SCHEMA
                );
                let profile = observation.operator_profile.as_ref().unwrap();
                assert_eq!(profile.mode, mode);
                assert!(profile.artifact_required);
                assert!(!profile.state_requested);
                observation.validate_for(&request).unwrap();
                observation
                    .operator_profile
                    .as_mut()
                    .unwrap()
                    .artifact_required = false;
                assert!(observation.validate_for(&request).is_err());
                set_arch(&mut selected, ApplicationArchitecture::X64);
                let old = compile_operator_session(&selected, "workflow", &manifest).unwrap();
                assert!(
                    serde_json::to_value(&old)
                        .unwrap()
                        .get("architecture")
                        .is_none()
                );
                assert_ne!(old.semantic_sha256, x86.semantic_sha256);
                set_arch(&mut selected, ApplicationArchitecture::Arm64);
                assert!(compile_operator_session(&selected, "workflow", &manifest).is_err());
            }
        }
    }
    #[test]
    fn optional_saved_file_check_roundtrips_and_binds_both_modes_without_changing_old_fields() {
        for (mut project, _, manifest) in [fixture(), exe_fixture()] {
            let image = if matches!(project.application, ApplicationSource::Exe(_)) {
                crate::assessment::ASSESSMENT_EXE_LEAF
            } else {
                "tool.exe"
            };
            operator(&mut project, image);
            for mode in [
                AssessmentMode::Ordinary,
                AssessmentMode::ClassicAppContainer,
            ] {
                let mut candidate_project = project.clone();
                if mode == AssessmentMode::ClassicAppContainer {
                    candidate_project.candidates =
                        fixture().0.candidates.into_iter().skip(1).collect();
                }
                let old =
                    compile_operator_session(&candidate_project, "workflow", &manifest).unwrap();
                assert!(
                    serde_json::to_value(&old)
                        .unwrap()
                        .get("operatorArtifact")
                        .is_none()
                );
                old.validate().unwrap();
                let contract = aiw_schema::OperatorArtifactContract {
                    input: Some(aiw_schema::OperatorArtifactFile {
                        leaf: "example.txt".into(),
                        sha256: "a".repeat(64),
                        size_bytes: 9,
                    }),
                    output: aiw_schema::OperatorArtifactFile {
                        leaf: "saved.txt".into(),
                        sha256: "b".repeat(64),
                        size_bytes: 14,
                    },
                };
                let steps = &mut candidate_project.scenarios[0].steps;
                steps.insert(
                    steps.len() - 1,
                    ScenarioStep::VerifyOperatorArtifact {
                        contract: contract.clone(),
                    },
                );
                let compiled =
                    compile_operator_session(&candidate_project, "workflow", &manifest).unwrap();
                assert_eq!(compiled.mode, mode);
                assert_eq!(compiled.operator_artifact, Some(contract.clone()));
                assert_ne!(old.semantic_sha256, compiled.semantic_sha256);
                assert_eq!(
                    compiled.schema_version,
                    schema_for_mode(mode, true, false, ApplicationArchitecture::X64)
                );
                let reread: CompiledOperatorSession =
                    serde_json::from_slice(&serde_json::to_vec(&compiled).unwrap()).unwrap();
                reread.validate().unwrap();
                assert_eq!(reread, compiled);
                let mut drift = compiled.clone();
                drift.operator_artifact.as_mut().unwrap().output.sha256 = "c".repeat(64);
                assert!(drift.validate().is_err());
                let mut drift = compiled.clone();
                drift.operator_artifact = None;
                assert!(drift.validate().is_err());
                let mut invalid = candidate_project.clone();
                let steps = &mut invalid.scenarios[0].steps;
                let position = steps.len() - 2;
                steps.swap(position, position - 1);
                assert!(compile_operator_session(&invalid, "workflow", &manifest).is_err());
            }
        }
    }

    #[test]
    fn reviewed_state_scope_binds_both_modes_and_saved_file_without_changing_legacy_bytes() {
        use crate::operator_execution::{
            OperatorSessionGuestRequest, OperatorSessionObservation, operator_result_max_bytes,
        };
        use aiw_schema::{OperatorStateFileRoot, OperatorStateFileScope, OperatorStateScope};
        for (mut project, _, manifest) in [fixture(), exe_fixture()] {
            let image = if matches!(project.application, ApplicationSource::Exe(_)) {
                crate::assessment::ASSESSMENT_EXE_LEAF
            } else {
                "tool.exe"
            };
            operator(&mut project, image);
            for restricted in [false, true] {
                let mut project = project.clone();
                if restricted {
                    project.candidates = fixture().0.candidates.into_iter().skip(1).collect();
                }
                let artifact = ScenarioStep::VerifyOperatorArtifact {
                    contract: aiw_schema::OperatorArtifactContract {
                        input: None,
                        output: aiw_schema::OperatorArtifactFile {
                            leaf: "result.txt".into(),
                            sha256: "a".repeat(64),
                            size_bytes: 5,
                        },
                    },
                };
                for with_artifact in [false, true] {
                    let mut project = project.clone();
                    let steps = &mut project.scenarios[0].steps;
                    if with_artifact {
                        steps.insert(steps.len() - 1, artifact.clone());
                    }
                    let old = compile_operator_session(&project, "workflow", &manifest).unwrap();
                    let make_request = |session| {
                        OperatorSessionGuestRequest::new(
                            "fresh-operator",
                            "00112233-4455-6677-8899-aabbccddeeff",
                            &"a".repeat(64),
                            &"b".repeat(64),
                            &"c".repeat(64),
                            session,
                        )
                        .unwrap()
                    };
                    let old_request = make_request(old.clone());
                    let old_bytes = serde_json::to_vec(&old_request).unwrap();
                    assert!(
                        serde_json::to_value(&old_request.session)
                            .unwrap()
                            .get("stateScope")
                            .is_none()
                    );
                    assert!(
                        serde_json::to_value(OperatorSessionObservation::empty(&old_request))
                            .unwrap()
                            .get("state")
                            .is_none()
                    );
                    assert_eq!(operator_result_max_bytes(&old), 64 * 1024);
                    let scope = OperatorStateScope {
                        filesystem: Some(OperatorStateFileScope {
                            root: OperatorStateFileRoot::LocalAppData,
                            relative_path: r"Vendor\State".into(),
                        }),
                        registry_software_subtree: Some(r"Vendor\Settings".into()),
                    };
                    let steps = &mut project.scenarios[0].steps;
                    let at = steps.len() - if with_artifact { 2 } else { 1 };
                    steps.insert(
                        at,
                        ScenarioStep::ObserveOperatorState {
                            scope: scope.clone(),
                        },
                    );
                    let compiled =
                        compile_operator_session(&project, "workflow", &manifest).unwrap();
                    assert_eq!(compiled.state_scope.as_ref(), Some(&scope));
                    assert_eq!(compiled.operator_artifact, old.operator_artifact);
                    assert_ne!(compiled.semantic_sha256, old.semantic_sha256);
                    assert_eq!(operator_result_max_bytes(&compiled), 1024 * 1024);
                    compiled.validate().unwrap();
                    let request = make_request(compiled.clone());
                    assert_eq!(
                        serde_json::from_slice::<OperatorSessionGuestRequest>(
                            &serde_json::to_vec(&request).unwrap()
                        )
                        .unwrap(),
                        request
                    );
                    assert_ne!(request.request_sha256, old_request.request_sha256);
                    let mut observation = OperatorSessionObservation::empty(&request);
                    assert_eq!(observation.state.as_ref().unwrap().scope, scope);
                    observation.error = Some("launch not reached".into());
                    observation.validate_for(&request).unwrap();
                    observation.state = None;
                    assert!(observation.validate_for(&request).is_err());
                    let mut x86_project = project.clone();
                    match &mut x86_project.application {
                        ApplicationSource::PortableDirectory(source) => {
                            source.architecture = ApplicationArchitecture::X86
                        }
                        ApplicationSource::Exe(source) => {
                            source.architecture = ApplicationArchitecture::X86
                        }
                        _ => unreachable!(),
                    }
                    let x86 =
                        compile_operator_session(&x86_project, "workflow", &manifest).unwrap();
                    x86.validate().unwrap();
                    assert_eq!(x86.schema_version, COMPILED_X86_OPERATOR_SESSION_SCHEMA);
                    assert_eq!(operator_result_max_bytes(&x86), 1024 * 1024);
                    let x86_request = make_request(x86);
                    assert_eq!(
                        x86_request.schema_version,
                        crate::operator_execution::X86_OPERATOR_SESSION_REQUEST_SCHEMA
                    );
                    let mut x86_observation = OperatorSessionObservation::empty(&x86_request);
                    assert_eq!(
                        x86_observation.schema_version,
                        crate::operator_execution::X86_OPERATOR_SESSION_OBSERVATION_SCHEMA
                    );
                    assert_eq!(x86_observation.state.as_ref().unwrap().scope, scope);
                    let profile = x86_observation.operator_profile.as_ref().unwrap();
                    assert!(profile.state_requested);
                    assert_eq!(profile.artifact_required, with_artifact);
                    x86_observation.error = Some("launch not reached".into());
                    x86_observation.validate_for(&x86_request).unwrap();
                    x86_observation
                        .operator_profile
                        .as_mut()
                        .unwrap()
                        .state_requested = false;
                    assert!(x86_observation.validate_for(&x86_request).is_err());
                    let mut drift = compiled.clone();
                    drift
                        .state_scope
                        .as_mut()
                        .unwrap()
                        .registry_software_subtree = Some("Different".into());
                    assert!(drift.validate().is_err());
                    let mut drift = compiled.clone();
                    drift.state_scope = None;
                    assert!(drift.validate().is_err());
                    let steps = &mut project.scenarios[0].steps;
                    steps.remove(at);
                    let restored =
                        compile_operator_session(&project, "workflow", &manifest).unwrap();
                    assert_eq!(
                        serde_json::to_vec(&make_request(restored)).unwrap(),
                        old_bytes
                    );
                }
            }
        }
    }
    #[test]
    fn restricted_operator_receipt_requires_actual_profile_token_session_and_cleanup() {
        use crate::operator_execution::{
            OperatorProcessObservation, OperatorSessionGuestRequest, OperatorSessionObservation,
            RESTRICTED_OPERATOR_SESSION_OBSERVATION_SCHEMA,
            RESTRICTED_OPERATOR_SESSION_REQUEST_SCHEMA,
        };
        use aiw_token::{
            ElevationType, IntegrityEvidence, IntegrityLevel, TokenEvidence, TokenType,
        };

        let (mut project, _, manifest) = fixture();
        operator(&mut project, "tool.exe");
        project.candidates = fixture().0.candidates.into_iter().skip(1).collect();
        let compiled = compile_operator_session(&project, "workflow", &manifest).unwrap();
        let request = OperatorSessionGuestRequest::new(
            "fresh-operator",
            "00112233-4455-6677-8899-aabbccddeeff",
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            compiled.clone(),
        )
        .unwrap();
        assert_eq!(
            request.schema_version,
            RESTRICTED_OPERATOR_SESSION_REQUEST_SCHEMA
        );
        let context = crate::StandardUserRuntimeContext {
            user_sid: "S-1-5-21-1-2-3-1001".into(),
            profile_path: crate::STANDARD_USER_PROFILE_PATH.into(),
            roaming_app_data: r"C:\Users\AiwStandardUser\AppData\Roaming".into(),
            local_app_data: r"C:\Users\AiwStandardUser\AppData\Local".into(),
            administrators_enabled: false,
        };
        let profile_sid = "S-1-15-2-1-2-3-4-5-6-7";
        let token = TokenEvidence {
            schema_version: aiw_token::TOKEN_EVIDENCE_SCHEMA_VERSION.into(),
            process_id: 42,
            token_type: TokenType::Primary,
            impersonation_level: None,
            is_app_container: true,
            app_container_sid: Some(profile_sid.into()),
            user_sid: context.user_sid.clone(),
            integrity: IntegrityEvidence {
                sid: "S-1-16-4096".into(),
                rid: 4096,
                level: IntegrityLevel::Low,
            },
            elevation_type: ElevationType::Default,
            is_elevated: false,
            capabilities: vec![],
            restricted_sid_count: 0,
        };
        let mut report = OperatorSessionObservation::empty(&request);
        assert_eq!(
            report.schema_version,
            RESTRICTED_OPERATOR_SESSION_OBSERVATION_SCHEMA
        );
        report.source_staged = true;
        report.agent_session_id = Some(1);
        report.standard_context = Some(context);
        report.profile_sid = Some(profile_sid.into());
        report.profile_cleanup = Some(true);
        report.process = Some(OperatorProcessObservation {
            process_id: 42,
            creation_time_100ns: "123456".into(),
            process_session_id: 1,
            token_session_id: 1,
            image_sha256: compiled.sha256,
            image_size_bytes: compiled.size_bytes,
            token,
            administrator_group_present: Some(false),
            wow64_architecture: None,
        });
        report.window_observed = true;
        report.exit_code = Some(0);
        report.job_empty = Some(true);
        report.account_cleanup.environment_destroyed = Some(true);
        report.account_cleanup.profile_unloaded = Some(true);
        report.account_cleanup.account_deleted = Some(true);
        assert!(report.passed());
        report.validate_for(&request).unwrap();
        let mut bad = report.clone();
        bad.profile_cleanup = None;
        assert!(!bad.passed());
        assert!(bad.validate_for(&request).is_err());
        let mut bad = report.clone();
        bad.profile_sid = Some("S-1-15-2-7-6-5-4-3-2-1".into());
        assert!(bad.validate_for(&request).is_err());
        let mut bad = report.clone();
        bad.process.as_mut().unwrap().token_session_id = 0;
        assert!(bad.validate_for(&request).is_err());
        let mut bad = report.clone();
        bad.process.as_mut().unwrap().administrator_group_present = Some(true);
        assert!(bad.validate_for(&request).is_err());
        let mut bad = report.clone();
        bad.process.as_mut().unwrap().token.integrity.level = IntegrityLevel::Medium;
        assert!(bad.validate_for(&request).is_err());
        let mut bad = report.clone();
        bad.process.as_mut().unwrap().token.is_app_container = false;
        assert!(bad.validate_for(&request).is_err());
        let mut bad = report.clone();
        bad.process
            .as_mut()
            .unwrap()
            .token
            .capabilities
            .push(aiw_token::SidAndAttributes {
                sid: "S-1-15-3-1".into(),
                attributes: 4,
            });
        assert!(bad.validate_for(&request).is_err());
        // The new x86 lane needs actual held root WOW64 evidence, not just
        // authored architecture or a filename; historical x64 still omits it.
        let mut x86_project = project.clone();
        if let ApplicationSource::PortableDirectory(source) = &mut x86_project.application {
            source.architecture = ApplicationArchitecture::X86;
        }
        let x86_session = compile_operator_session(&x86_project, "workflow", &manifest).unwrap();
        let x86_request = OperatorSessionGuestRequest::new(
            "fresh-x86-operator",
            "00112233-4455-6677-8899-aabbccddeeff",
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            x86_session,
        )
        .unwrap();
        let mut x86_result = report.clone();
        let x86_empty = OperatorSessionObservation::empty(&x86_request);
        x86_result.schema_version = x86_empty.schema_version;
        x86_result.operator_profile = x86_empty.operator_profile;
        x86_result.request_sha256 = x86_request.request_sha256.clone();
        x86_result.semantic_sha256 = x86_request.session.semantic_sha256.clone();
        assert!(!x86_result.passed());
        assert!(x86_result.validate_for(&x86_request).is_err());
        x86_result.process.as_mut().unwrap().wow64_architecture =
            Some(crate::operator_execution::Wow64ArchitectureObservation {
                process_machine: 0x014c,
                native_machine: 0x8664,
            });
        assert!(x86_result.passed());
        x86_result.validate_for(&x86_request).unwrap();
        // The v7 profile also supports the same explicit scoped state
        // observation. Both phases must be attempted for a completed run;
        // actual absence/unknown is represented by the common collector.
        let state_scope = aiw_schema::OperatorStateScope {
            filesystem: Some(aiw_schema::OperatorStateFileScope {
                root: aiw_schema::OperatorStateFileRoot::LocalAppData,
                relative_path: "Vendor".into(),
            }),
            registry_software_subtree: None,
        };
        let steps = &mut x86_project.scenarios[0].steps;
        steps.insert(
            steps.len() - 1,
            ScenarioStep::ObserveOperatorState {
                scope: state_scope.clone(),
            },
        );
        let x86_state_session =
            compile_operator_session(&x86_project, "workflow", &manifest).unwrap();
        let x86_state_request = OperatorSessionGuestRequest::new(
            "fresh-x86-state",
            "00112233-4455-6677-8899-aabbccddeeff",
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            x86_state_session,
        )
        .unwrap();
        let mut x86_state_result = x86_result.clone();
        let new_state = OperatorSessionObservation::empty(&x86_state_request);
        x86_state_result.semantic_sha256 = x86_state_request.session.semantic_sha256.clone();
        x86_state_result.request_sha256 = x86_state_request.request_sha256.clone();
        x86_state_result.operator_profile = new_state.operator_profile;
        x86_state_result.state = new_state.state;
        assert!(!x86_state_result.passed());
        assert!(x86_state_result.validate_for(&x86_state_request).is_err());
        let state_phase = crate::OperatorStatePhase {
            filesystem: Some(crate::OperatorFilesystemObservation {
                root_present: Some(false),
                snapshot: crate::ApplicationFilesystemSnapshot {
                    entries: vec![],
                    issues: vec![],
                },
            }),
            registry: None,
        };
        x86_state_result.state.as_mut().unwrap().before = Some(state_phase.clone());
        assert!(!x86_state_result.passed());
        x86_state_result.state.as_mut().unwrap().after = Some(state_phase);
        assert!(x86_state_result.passed());
        x86_state_result.validate_for(&x86_state_request).unwrap();
        assert!(
            x86_state_result
                .state
                .as_ref()
                .unwrap()
                .changes()
                .unwrap()
                .is_some()
        );
        let mut wrong_profile = x86_result.clone();
        wrong_profile.operator_profile.as_mut().unwrap().mode = AssessmentMode::Ordinary;
        assert!(!wrong_profile.passed());
        assert!(wrong_profile.validate_for(&x86_request).is_err());
        let mut wrong_artifact = x86_result.clone();
        wrong_artifact
            .operator_profile
            .as_mut()
            .unwrap()
            .artifact_required = true;
        assert!(!wrong_artifact.passed());
        assert!(wrong_artifact.validate_for(&x86_request).is_err());
        let mut missing_profile = x86_result.clone();
        missing_profile.operator_profile = None;
        assert!(!missing_profile.passed());
        assert!(missing_profile.validate_for(&x86_request).is_err());
        let mut x64_with_wow = report.clone();
        x64_with_wow.process.as_mut().unwrap().wow64_architecture = x86_result
            .process
            .as_ref()
            .unwrap()
            .wow64_architecture
            .clone();
        assert!(x64_with_wow.validate_for(&request).is_err());
        x86_result
            .process
            .as_mut()
            .unwrap()
            .wow64_architecture
            .as_mut()
            .unwrap()
            .native_machine = 0xaa64;
        assert!(!x86_result.passed());
        assert!(x86_result.validate_for(&x86_request).is_err());
        // Honest incomplete prefix remains readable, not a successful runtime.
        let mut incomplete = OperatorSessionObservation::empty(&request);
        incomplete.error = Some("AppContainer launch unavailable".into());
        assert!(!incomplete.passed());
        incomplete.validate_for(&request).unwrap();

        let artifact = aiw_schema::OperatorArtifactContract {
            input: None,
            output: aiw_schema::OperatorArtifactFile {
                leaf: "saved.txt".into(),
                sha256: "d".repeat(64),
                size_bytes: 12,
            },
        };
        let steps = &mut project.scenarios[0].steps;
        steps.insert(
            steps.len() - 1,
            ScenarioStep::VerifyOperatorArtifact {
                contract: artifact.clone(),
            },
        );
        let measured = compile_operator_session(&project, "workflow", &manifest).unwrap();
        let measured_request = OperatorSessionGuestRequest::new(
            "fresh-operator",
            "00112233-4455-6677-8899-aabbccddeeff",
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            measured,
        )
        .unwrap();
        assert_eq!(
            measured_request.schema_version,
            crate::operator_execution::RESTRICTED_OPERATOR_ARTIFACT_SESSION_REQUEST_SCHEMA
        );
        report.schema_version =
            crate::operator_execution::RESTRICTED_OPERATOR_ARTIFACT_SESSION_OBSERVATION_SCHEMA
                .into();
        report.request_sha256 = measured_request.request_sha256.clone();
        report.semantic_sha256 = measured_request.session.semantic_sha256.clone();
        assert!(!report.passed());
        assert!(report.validate_for(&measured_request).is_err());
        report.error = Some("reviewed operator artifact missing after application close".into());
        report.validate_for(&measured_request).unwrap();
        report.error = None;
        report.operator_artifact = Some(artifact);
        assert!(report.passed());
        report.validate_for(&measured_request).unwrap();
        let mut changed = report.clone();
        changed.operator_artifact.as_mut().unwrap().output.sha256 = "e".repeat(64);
        assert!(changed.validate_for(&measured_request).is_err());
        let mut changed = report.clone();
        changed.job_empty = Some(false);
        assert!(changed.validate_for(&measured_request).is_err());
        let mut changed = report.clone();
        changed.profile_cleanup = None;
        changed.error = Some("Profile cleanup incomplete".into());
        assert!(!changed.passed());
        assert!(changed.validate_for(&measured_request).is_err());
        let mut changed = report.clone();
        changed.error = Some("Later custody failure".into());
        assert!(!changed.passed());
        assert!(changed.validate_for(&measured_request).is_err());
        changed.operator_artifact = None;
        changed.validate_for(&measured_request).unwrap();

        let scope = aiw_schema::OperatorStateScope {
            filesystem: None,
            registry_software_subtree: Some("Vendor".into()),
        };
        let steps = &mut project.scenarios[0].steps;
        steps.insert(
            steps.len() - 2,
            ScenarioStep::ObserveOperatorState {
                scope: scope.clone(),
            },
        );
        let session = compile_operator_session(&project, "workflow", &manifest).unwrap();
        let request = OperatorSessionGuestRequest::new(
            "fresh-operator",
            "00112233-4455-6677-8899-aabbccddeeff",
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            session,
        )
        .unwrap();
        let mut observed = report.clone();
        observed.schema_version =
            crate::operator_execution::RESTRICTED_OPERATOR_STATE_SESSION_OBSERVATION_SCHEMA.into();
        observed.request_sha256 = request.request_sha256.clone();
        observed.semantic_sha256 = request.session.semantic_sha256.clone();
        observed.state = Some(crate::OperatorStateObservation::new(scope));
        // Successful executions always attempt both phases, but incomplete
        // diagnostic observations never erase a measured root/file verdict.
        assert!(observed.passed());
        assert!(observed.validate_for(&request).is_err());
        let phase = crate::OperatorStatePhase {
            filesystem: None,
            registry: Some(crate::ApplicationRegistrySnapshot {
                keys: vec![],
                values: vec![],
                absent_roots: vec![],
                issues: crate::operator_state::OPERATOR_USER_REGISTRY_SCOPES
                    .iter()
                    .map(|scope| crate::RegistryCaptureIssue {
                        root: scope.root,
                        view: scope.view,
                        reason: crate::RegistryCaptureIssueReason::Unreadable,
                    })
                    .collect(),
            }),
        };
        observed.state.as_mut().unwrap().before = Some(phase.clone());
        assert!(observed.validate_for(&request).is_err());
        observed.state.as_mut().unwrap().after = Some(phase);
        assert!(observed.passed());
        observed.validate_for(&request).unwrap();
        let mut contradictory = observed.clone();
        contradictory.operator_artifact = None;
        assert!(contradictory.validate_for(&request).is_err());
        let mut contradictory = observed.clone();
        contradictory
            .state
            .as_mut()
            .unwrap()
            .scope
            .registry_software_subtree = Some("Other".into());
        assert!(contradictory.validate_for(&request).is_err());
        let mut contradictory = observed;
        contradictory.state.as_mut().unwrap().before = Some(crate::OperatorStatePhase {
            filesystem: None,
            registry: Some(crate::ApplicationRegistrySnapshot {
                keys: vec![],
                values: vec![],
                absent_roots: crate::operator_state::OPERATOR_USER_REGISTRY_SCOPES.to_vec(),
                issues: vec![],
            }),
        });
        contradictory.state.as_mut().unwrap().after =
            contradictory.state.as_ref().unwrap().before.clone();
        contradictory.exit_code = None;
        contradictory.operator_artifact = None;
        contradictory.error = Some("did not exit".into());
        assert!(contradictory.validate_for(&request).is_err());
    }

    #[test]
    fn rejects_wrong_process_and_arbitrary_operation_but_allows_exact_classic_candidate() {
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
        let accepted = compile_operator_session(&restricted, "workflow", &manifest).unwrap();
        assert_eq!(accepted.mode, AssessmentMode::ClassicAppContainer);
        assert_eq!(
            accepted.schema_version,
            COMPILED_RESTRICTED_OPERATOR_SESSION_SCHEMA
        );
        accepted.validate().unwrap();
        let ordinary = compile_operator_session(&project, "workflow", &manifest).unwrap();
        assert!(
            serde_json::to_value(&ordinary)
                .unwrap()
                .get("mode")
                .is_none()
        );
        assert_ne!(ordinary.semantic_sha256, accepted.semantic_sha256);
        let mut mismatch = accepted.clone();
        mismatch.mode = AssessmentMode::Ordinary;
        assert!(mismatch.validate().is_err());
        let mut mismatch = accepted;
        mismatch.schema_version = COMPILED_OPERATOR_SESSION_SCHEMA.into();
        assert!(mismatch.validate().is_err());
        let (mut installer, _, actual) = exe_fixture();
        operator(&mut installer, crate::assessment::ASSESSMENT_EXE_LEAF);
        installer.scenarios[0]
            .steps
            .insert(0, ScenarioStep::Install);
        assert!(compile_operator_session(&installer, "workflow", &actual).is_err());
    }
}
