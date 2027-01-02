//! Typed, non-executing scenario compilation for approved Windows Sandbox runs.
//!
//! This module intentionally recognizes one reviewed application profile.  It
//! is not a command-line or scenario-step interpreter: all executable paths,
//! installer arguments, and observation targets are selected by the profile.
//! The requested process-wait timeout is preserved within a fixed bound and
//! included in the canonical hash; install and close deadlines are fixed.

use aiw_evidence::canonical_json_bytes;
use aiw_schema::{
    ApplicationArchitecture, ApplicationSource, NetworkIntent, Project, RuntimeBoundary,
    ScenarioStep,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const COMPILED_MSI_SCENARIO_SCHEMA_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha11";
pub const NOTEPAD_PLUS_PLUS_MSI_PROFILE: &str =
    "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha7";
pub(crate) const LEGACY_COMPILED_MSI_SCENARIO_SCHEMA_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha6";
pub(crate) const LEGACY_NOTEPAD_PLUS_PLUS_MSI_PROFILE: &str =
    "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha6";
pub const NOTEPAD_PLUS_PLUS_INTERACTIVE_PROFILE: &str =
    "aiw.dev/windows-sandbox/notepad-plus-plus-interactive/v0alpha1";
pub const NOTEPAD_PLUS_PLUS_INTERACTIVE_DOCUMENT_PROFILE: &str =
    "aiw.dev/windows-sandbox/notepad-plus-plus-interactive-document/v0alpha2";
pub(crate) const LEGACY_INTERACTIVE_DOCUMENT_PROFILE: &str =
    "aiw.dev/windows-sandbox/notepad-plus-plus-interactive-document/v0alpha1";
pub const COMPILED_MSI_INTERACTIVE_DOCUMENT_SCENARIO_SCHEMA_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha12";
pub const INTERACTIVE_MSI_INSTALL_LOG_PATH: &str = r"C:\AIW\interactive-msi-install.log";
pub const COMPILED_MSI_LOCAL_SETTINGS_SCENARIO_SCHEMA_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha10";
pub const NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_PROFILE: &str =
    "aiw.dev/windows-sandbox/notepad-plus-plus-local-settings/v0alpha2";
pub(crate) const LEGACY_COMPILED_MSI_LOCAL_SETTINGS_SCENARIO_SCHEMA_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha9";
pub(crate) const LEGACY_NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_PROFILE: &str =
    "aiw.dev/windows-sandbox/notepad-plus-plus-local-settings/v0alpha1";

const NOTEPAD_PLUS_PLUS_ENTRYPOINT_ID: &str = "notepad-plus-plus";
const NOTEPAD_PLUS_PLUS_ENTRYPOINT_PATH: &str = "notepad++.exe";
const NOTEPAD_PLUS_PLUS_INSTALLED_PATH: &str = r"C:\Program Files\Notepad++\notepad++.exe";
const NOTEPAD_PLUS_PLUS_PROCESS_IMAGE: &str = "notepad++.exe";
pub const NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_DIRECTORY: &str =
    r"C:\Users\AiwStandardUser\AppData\Local\Notepad++";
pub const NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_ARGUMENT: &str =
    "-settingsDir=C:\\Users\\AiwStandardUser\\AppData\\Local\\Notepad++";
const STAGED_INSTALLER_PATH: &str = r"C:\AIW\Tools\application.msi";
pub const INTERACTIVE_DOCUMENT_INPUT_PATH: &str = r"C:\AIW\Tools\document-input.txt";
pub const INTERACTIVE_DOCUMENT_OUTPUT_PATH: &str = r"C:\AIW\Output\document-output.txt";
pub const MAX_INTERACTIVE_DOCUMENT_BYTES: u64 = 1024 * 1024;
const INSTALL_TIMEOUT_SECONDS: u32 = 120;
const CURRENT_INSTALL_TIMEOUT_SECONDS: u32 = 300;
const MAX_PROCESS_WAIT_TIMEOUT_SECONDS: u32 = 60;
const GRACEFUL_CLOSE_TIMEOUT_SECONDS: u32 = 15;
const REVIEWED_MSI_GRACEFUL_CLOSE_TIMEOUT_SECONDS: u32 = 180;

/// A fully resolved, non-executable description of the one supported MSI
/// scenario.  Public fields are validated before use or hashing so callers
/// cannot turn this value into a command surface by constructing it directly.
#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledMsiScenario {
    pub schema_version: String,
    pub profile: String,
    pub scenario_id: String,
    pub application_sha256: String,
    pub installer_path: String,
    pub install_arguments: Vec<String>,
    pub install_timeout_seconds: u32,
    pub launch_path: String,
    pub launch_arguments: Vec<String>,
    pub process_image: String,
    pub process_wait_timeout_seconds: u32,
    pub graceful_close_timeout_seconds: u32,
    pub expected_exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_exercise: Option<FixedDocumentExercise>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interactive_session_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interactive_document: Option<InteractiveDocumentTransfer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_artifact: Option<aiw_schema::OperatorArtifactContract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_entry_point: Option<crate::MsiReviewedEntryPoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_root_relative_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user_installed_operator: Option<crate::CurrentUserMsiInstalledOperatorContract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_x86_capture: Option<crate::MachineX86MsiCaptureContract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user_x86_capture: Option<crate::IntelMsiCaptureContract>,
}

/// The only caller supplied value admitted by the interactive transfer
/// profile.  The guest and output paths remain fixed profile constants.
#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InteractiveDocumentTransfer {
    pub input_sha256: String,
    pub input_size_bytes: u64,
}

/// Exact fixed tools transport for either legacy document or reviewed input.
pub struct MsiStagedAuxiliaryInput<'a> {
    pub leaf: &'static str,
    pub sha256: &'a str,
    pub size_bytes: u64,
    pub maximum_bytes: u64,
    pub text_only: bool,
}

impl InteractiveDocumentTransfer {
    pub fn validate(&self) -> Result<(), ScenarioCompileError> {
        if !lower_hex_sha256(&self.input_sha256)
            || self.input_size_bytes > MAX_INTERACTIVE_DOCUMENT_BYTES
        {
            return Err(ScenarioCompileError::InvalidCompiledProfile);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FixedDocumentExercise {
    pub document_path: String,
    pub initial_sha256: String,
    pub expected_sha256: String,
}

impl FixedDocumentExercise {
    fn fixed_for(path: &str) -> Self {
        Self {
            document_path: path.to_owned(),
            initial_sha256: hex::encode(Sha256::digest(crate::DOCUMENT_INITIAL_TEXT.as_bytes())),
            expected_sha256: hex::encode(Sha256::digest(crate::DOCUMENT_EXPECTED_TEXT.as_bytes())),
        }
    }

    fn legacy() -> Self {
        Self::fixed_for(crate::DOCUMENT_EXERCISE_PATH)
    }
    fn standard_user() -> Self {
        Self::fixed_for(crate::STANDARD_USER_DOCUMENT_EXERCISE_PATH)
    }
}

/// Application-neutral install-only contract. The readonly staging mapping is
/// the source; Windows Installer uses a worker-local copy held by the agent.
pub const GENERIC_MSI_INSTALL_PROFILE: &str =
    "aiw.dev/windows-sandbox/msi-install-discovery/v0alpha1";
const GENERIC_MSI_SCENARIO_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha12";
const EXTENDED_MSI_DISCOVERY_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha16";
const REVIEWED_MSI_LAUNCH_PROFILE: &str = "aiw.dev/windows-sandbox/msi-reviewed-launch/v0alpha1";
const REVIEWED_MSI_SCENARIO_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha13";
const REVIEWED_MSI_OPERATOR_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha14";
const REVIEWED_MSI_DOCUMENT_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha15";
const REVIEWED_MSI_CAPTURE_PROFILE: &str = "aiw.dev/windows-sandbox/msi-reviewed-capture/v0alpha1";
const REVIEWED_MSI_CAPTURE_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha19";
const REVIEWED_MSI_ARTIFACT_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha18";
pub const OPERATOR_ARTIFACT_GUEST_ROOT: &str =
    r"C:\Users\AiwStandardUser\AppData\Local\AIW\Scenario";
pub const OPERATOR_ARTIFACT_INPUT_PATH: &str = r"C:\AIW\Tools\operator-input.bin";
pub const OPERATOR_ARTIFACT_OUTPUT_FILE: &str = "operator-output.bin";
pub const OPERATOR_ARTIFACT_INPUT_FILE: &str = "operator-input.bin";
const CURRENT_USER_MSI_INSTALL_PROFILE: &str =
    "aiw.dev/windows-sandbox/msi-current-user-install/v0alpha1";
const CURRENT_USER_MSI_SCENARIO_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha17";
const CURRENT_USER_MSI_CAPTURE_PROFILE: &str =
    "aiw.dev/windows-sandbox/msi-current-user-capture/v0alpha1";
const CURRENT_USER_MSI_CAPTURE_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha20";
const CURRENT_USER_MSI_INSTALLED_OPERATOR_PROFILE: &str =
    "aiw.dev/windows-sandbox/msi-current-user-installed-operator/v0alpha1";
pub const CURRENT_USER_MSI_INSTALLED_OPERATOR_SCENARIO_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha21";
pub const CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_SCENARIO_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha23";
const CURRENT_USER_X86_MSI_CAPTURE_PROFILE: &str =
    "aiw.dev/windows-sandbox/msi-current-user-x86-capture/v0alpha1";
const MACHINE_X86_MSI_CAPTURE_PROFILE: &str =
    "aiw.dev/windows-sandbox/msi-machine-x86-capture/v0alpha1";
pub const MACHINE_X86_MSI_CAPTURE_SCENARIO_VERSION: &str =
    "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha22";
const MSI_PROGRAM_FILES: &str = r"C:\Program Files";
const MAX_LEGACY_MSI_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_GENERIC_MSI_BYTES: u64 = 512 * 1024 * 1024;
pub const GENERIC_MSI_LOCAL_ROOT: &str = r"C:\AIW\InstallerStage";
pub const GENERIC_MSI_LOCAL_PACKAGE: &str = r"C:\AIW\InstallerStage\application.msi";
pub const GENERIC_MSI_LOCAL_LOG: &str = r"C:\AIW\InstallerStage\install.log";

fn current_user_msi_arguments() -> Vec<String> {
    ["/i", GENERIC_MSI_LOCAL_PACKAGE, "/qn", "/norestart"]
        .map(str::to_owned)
        .to_vec()
}

fn generic_install_arguments(buffered: bool) -> Vec<String> {
    [
        "/i",
        GENERIC_MSI_LOCAL_PACKAGE,
        "/qn",
        "/norestart",
        "ALLUSERS=1",
        if buffered {
            crate::msi_diagnostics::MSI_INSTALL_BUFFERED_LOG_ARGUMENT
        } else {
            crate::msi_diagnostics::MSI_INSTALL_LOG_ARGUMENT
        },
        GENERIC_MSI_LOCAL_LOG,
    ]
    .map(str::to_owned)
    .to_vec()
}

/// Compile an install-only scenario without selecting a discovered executable.
pub fn compile_generic_msi_install(
    project: &Project,
    scenario_id: &str,
    preview_timeout_seconds: impl Into<Option<u32>>,
    buffered: bool,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    let scenario = project
        .scenarios
        .iter()
        .find(|scenario| scenario.id == scenario_id)
        .ok_or(ScenarioCompileError::UnsupportedScenario)?;
    let preview = preview_timeout_seconds.into();
    let (seconds, version) = match scenario.steps.as_slice() {
        [ScenarioStep::Install] => {
            let seconds = preview.unwrap_or(CURRENT_INSTALL_TIMEOUT_SECONDS);
            if !(1..=CURRENT_INSTALL_TIMEOUT_SECONDS).contains(&seconds) {
                return Err(ScenarioCompileError::InvalidPreviewTimeout);
            }
            (seconds, GENERIC_MSI_SCENARIO_VERSION)
        }
        [ScenarioStep::InstallMsiForDiscovery { timeout_seconds }] => {
            if preview.is_some_and(|seconds| seconds != *timeout_seconds) {
                return Err(ScenarioCompileError::ConflictingDiscoveryTimeout(
                    *timeout_seconds,
                ));
            }
            (*timeout_seconds, EXTENDED_MSI_DISCOVERY_VERSION)
        }
        _ => return Err(ScenarioCompileError::UnsupportedScenario),
    };
    let mut operation = generic_msi_operation(project, scenario_id, seconds, buffered)?;
    operation.schema_version = version.into();
    operation.validate()?;
    Ok(operation)
}

/// Compile a distinct current-user install-only operation.
pub fn compile_current_user_msi_install(
    project: &Project,
    scenario_id: &str,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    let scenario = project
        .scenarios
        .iter()
        .find(|scenario| scenario.id == scenario_id)
        .ok_or(ScenarioCompileError::UnsupportedScenario)?;
    let [ScenarioStep::InstallMsiForCurrentUser { timeout_seconds }] = scenario.steps.as_slice()
    else {
        return Err(ScenarioCompileError::UnsupportedScenario);
    };
    let mut operation = generic_msi_operation(project, scenario_id, *timeout_seconds, true)?;
    operation.schema_version = CURRENT_USER_MSI_SCENARIO_VERSION.into();
    operation.profile = CURRENT_USER_MSI_INSTALL_PROFILE.into();
    // Preserve authored per-user scope and add no caller properties, log path,
    // elevation request, launch command or replay authority.
    operation.install_arguments = current_user_msi_arguments();
    operation.validate()?;
    Ok(operation)
}

/// Compile a single ordinary-user install and capture of one known new
/// directory under the measured user's LocalAppData\Programs. No registered
/// component key path or prior installation grants capture authority.
pub fn compile_current_user_msi_capture(
    project: &Project,
    scenario_id: &str,
    root_relative_path: &str,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    let mut operation = compile_current_user_msi_install(project, scenario_id)?;
    operation.profile = CURRENT_USER_MSI_CAPTURE_PROFILE.into();
    operation.schema_version = CURRENT_USER_MSI_CAPTURE_VERSION.into();
    operation.capture_root_relative_path = Some(root_relative_path.into());
    operation.validate()?;
    Ok(operation)
}
/// Repeat a verified current-user MSI installation and then use its exact
/// previously measured selected executable under the same ordinary account.
/// The runner independently reopens the prior capture before approval.
pub fn compile_current_user_msi_installed_operator(
    project: &Project,
    scenario_id: &str,
    run_id: &str,
    contract: &crate::CurrentUserMsiInstalledOperatorContract,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    let scenario = project
        .scenarios
        .iter()
        .find(|scenario| scenario.id == scenario_id)
        .ok_or(ScenarioCompileError::UnsupportedScenario)?;
    let [
        ScenarioStep::InstallMsiForCurrentUser { timeout_seconds },
        ScenarioStep::OperatorCheckpoint { prompt },
    ] = scenario.steps.as_slice()
    else {
        return Err(ScenarioCompileError::UnsupportedScenario);
    };
    if prompt != &contract.operator.task
        || !valid_id(run_id)
        || run_id == contract.operator.source_run_id
    {
        return Err(ScenarioCompileError::UnsupportedScenario);
    }
    let intel = contract.intel_capture.is_some();
    let mut operation = generic_msi_operation_for_architecture(
        project,
        scenario_id,
        *timeout_seconds,
        true,
        if intel {
            ApplicationArchitecture::X86
        } else {
            ApplicationArchitecture::X64
        },
    )?;
    operation.profile = CURRENT_USER_MSI_INSTALLED_OPERATOR_PROFILE.into();
    operation.schema_version = if intel {
        CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_SCENARIO_VERSION
    } else {
        CURRENT_USER_MSI_INSTALLED_OPERATOR_SCENARIO_VERSION
    }
    .into();
    operation.install_arguments = current_user_msi_arguments();
    operation.current_user_installed_operator = Some(contract.clone());
    operation.validate()?;
    Ok(operation)
}
/// Direct elevated capture of one reviewed absent Program Files (x86) child.
/// MSI package platform is declared by its held SummaryInformation template,
/// never inferred from the PE architecture of the separate system MSI client.
pub fn compile_machine_x86_msi_capture(
    project: &Project,
    scenario_id: &str,
    contract: &crate::MachineX86MsiCaptureContract,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    let scenario = project
        .scenarios
        .iter()
        .find(|scenario| scenario.id == scenario_id)
        .ok_or(ScenarioCompileError::UnsupportedScenario)?;
    if !matches!(scenario.steps.as_slice(), [ScenarioStep::Install]) || !contract.valid() {
        return Err(ScenarioCompileError::InvalidCompiledProfile);
    }
    let mut operation = generic_msi_operation_for_architecture(
        project,
        scenario_id,
        300,
        true,
        ApplicationArchitecture::X86,
    )?;
    operation.profile = MACHINE_X86_MSI_CAPTURE_PROFILE.into();
    operation.schema_version = MACHINE_X86_MSI_CAPTURE_SCENARIO_VERSION.into();
    operation.machine_x86_capture = Some(contract.clone());
    operation.validate()?;
    Ok(operation)
}
/// Explicit direct ordinary-user Intel MSI capture; no machine fallback,
/// legacy current-user x64 session, installed test or replay authority.
pub fn compile_current_user_x86_msi_capture(
    project: &Project,
    scenario_id: &str,
    contract: &crate::IntelMsiCaptureContract,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    let scenario = project
        .scenarios
        .iter()
        .find(|scenario| scenario.id == scenario_id)
        .ok_or(ScenarioCompileError::UnsupportedScenario)?;
    let [ScenarioStep::InstallMsiForCurrentUser { timeout_seconds }] = scenario.steps.as_slice()
    else {
        return Err(ScenarioCompileError::UnsupportedScenario);
    };
    if !contract.valid() {
        return Err(ScenarioCompileError::InvalidCompiledProfile);
    }
    let mut operation = generic_msi_operation_for_architecture(
        project,
        scenario_id,
        *timeout_seconds,
        true,
        ApplicationArchitecture::X86,
    )?;
    operation.profile = CURRENT_USER_X86_MSI_CAPTURE_PROFILE.into();
    operation.schema_version = MACHINE_X86_MSI_CAPTURE_SCENARIO_VERSION.into();
    operation.install_arguments = current_user_msi_arguments();
    operation.current_user_x86_capture = Some(contract.clone());
    operation.validate()?;
    Ok(operation)
}
/// Compile the explicit app-neutral sequence. No arbitrary executable path
/// or command line is carried into the plan. The runner must reverify the
/// source run before supplying this selection; compilation itself has no
/// execution authority.
pub fn compile_reviewed_msi_launch(
    project: &Project,
    scenario_id: &str,
    run_id: &str,
    reviewed: &crate::MsiReviewedEntryPoint,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    let mut operation = generic_msi_operation(project, scenario_id, 300, true)?;
    let ApplicationSource::Msi(application) = &project.application else {
        return Err(ScenarioCompileError::UnsupportedApplicationSource);
    };
    reviewed
        .validate_for_fresh_run(run_id, &operation.application_sha256)
        .map_err(|_| ScenarioCompileError::InvalidCompiledProfile)?;
    let path = &reviewed.candidate.relative_path;
    let leaf = path.rsplit('\\').next().unwrap_or_default();
    let scenario = project
        .scenarios
        .iter()
        .find(|scenario| scenario.id == scenario_id)
        .ok_or(ScenarioCompileError::UnsupportedScenario)?;
    let steps = scenario.steps.as_slice();
    let (leading, artifact) = match steps {
        [
            install,
            launch,
            wait,
            close,
            ScenarioStep::VerifyOperatorArtifact { contract },
            exit,
        ] if contract.valid() && matches!(close, ScenarioStep::WaitForUserClose { .. }) => {
            ([install, launch, wait, close, exit], Some(contract.clone()))
        }
        [install, launch, wait, close, exit] => ([install, launch, wait, close, exit], None),
        _ => return Err(ScenarioCompileError::UnsupportedScenario),
    };
    let [
        ScenarioStep::Install,
        ScenarioStep::Launch {
            entrypoint,
            arguments,
        },
        ScenarioStep::WaitForProcess {
            image,
            timeout_seconds,
        },
        close_step,
        ScenarioStep::ExpectExitCode { value: 0 },
    ] = leading
    else {
        return Err(ScenarioCompileError::UnsupportedScenario);
    };
    if image != leaf
        || !application.entry_points.iter().any(|entry| {
            &entry.id == entrypoint && &entry.path == path && entry.arguments.is_empty()
        })
    {
        return Err(ScenarioCompileError::UnsupportedScenario);
    }
    let (schema_version, graceful_close, operator_seconds) = match close_step {
        ScenarioStep::GracefulClose if arguments.is_empty() => (
            REVIEWED_MSI_SCENARIO_VERSION,
            REVIEWED_MSI_GRACEFUL_CLOSE_TIMEOUT_SECONDS,
            None,
        ),
        ScenarioStep::WaitForUserClose { timeout_seconds }
            if arguments.as_slice() == [crate::STANDARD_USER_DOCUMENT_EXERCISE_PATH] =>
        {
            operation.document_exercise = Some(FixedDocumentExercise::standard_user());
            (REVIEWED_MSI_DOCUMENT_VERSION, 0, Some(*timeout_seconds))
        }
        ScenarioStep::WaitForUserClose { timeout_seconds } if arguments.is_empty() => {
            (REVIEWED_MSI_OPERATOR_VERSION, 0, Some(*timeout_seconds))
        }
        _ => return Err(ScenarioCompileError::UnsupportedScenario),
    };
    if artifact.is_some()
        && (schema_version != REVIEWED_MSI_OPERATOR_VERSION || !arguments.is_empty())
    {
        return Err(ScenarioCompileError::UnsupportedScenario);
    }
    operation.schema_version = if artifact.is_some() {
        REVIEWED_MSI_ARTIFACT_VERSION
    } else {
        schema_version
    }
    .into();
    operation.operator_artifact = artifact;
    operation.profile = REVIEWED_MSI_LAUNCH_PROFILE.into();
    operation.launch_path = format!(r"{MSI_PROGRAM_FILES}\{path}");
    operation.process_image = leaf.into();
    operation.process_wait_timeout_seconds = *timeout_seconds;
    operation.graceful_close_timeout_seconds = graceful_close;
    operation.interactive_session_seconds = operator_seconds;
    operation.reviewed_entry_point = Some(reviewed.clone());
    operation.validate()?;
    Ok(operation)
}

/// A capture root is a strict Program Files-relative directory and an exact
/// ancestor of the reviewed executable. Native custody still checks every
/// actual component, stream, file identity and reparse state.
pub fn capture_entry_relative(root: &str, candidate: &str) -> Option<String> {
    if root.contains('/')
        || candidate.contains('/')
        || !crate::assessment::safe_assessment_relative_path(&root.replace('\\', "/"))
        || !crate::assessment::safe_assessment_relative_path(&candidate.replace('\\', "/"))
    {
        return None;
    }
    let suffix = candidate.strip_prefix(root)?.strip_prefix('\\')?;
    Some(suffix.replace('\\', "/"))
}

pub fn compile_reviewed_msi_capture(
    project: &Project,
    scenario_id: &str,
    run_id: &str,
    reviewed: &crate::MsiReviewedEntryPoint,
    root_relative_path: &str,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    let mut operation = generic_msi_operation(project, scenario_id, 300, true)?;
    let scenario = project
        .scenarios
        .iter()
        .find(|s| s.id == scenario_id)
        .ok_or(ScenarioCompileError::UnsupportedScenario)?;
    if !matches!(scenario.steps.as_slice(), [ScenarioStep::Install]) {
        return Err(ScenarioCompileError::UnsupportedScenario);
    }
    reviewed
        .validate_for_fresh_run(run_id, &operation.application_sha256)
        .map_err(|_| ScenarioCompileError::InvalidCompiledProfile)?;
    if capture_entry_relative(root_relative_path, &reviewed.candidate.relative_path).is_none() {
        return Err(ScenarioCompileError::InvalidCompiledProfile);
    }
    operation.profile = REVIEWED_MSI_CAPTURE_PROFILE.into();
    operation.schema_version = REVIEWED_MSI_CAPTURE_VERSION.into();
    operation.reviewed_entry_point = Some(reviewed.clone());
    operation.capture_root_relative_path = Some(root_relative_path.into());
    operation.validate()?;
    Ok(operation)
}

fn generic_msi_operation(
    project: &Project,
    scenario_id: &str,
    timeout_seconds: u32,
    buffered: bool,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    generic_msi_operation_for_architecture(
        project,
        scenario_id,
        timeout_seconds,
        buffered,
        ApplicationArchitecture::X64,
    )
}

fn generic_msi_operation_for_architecture(
    project: &Project,
    scenario_id: &str,
    timeout_seconds: u32,
    buffered: bool,
    architecture: ApplicationArchitecture,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    if !aiw_schema::validate_project_for_planning(project).is_empty() {
        return Err(ScenarioCompileError::InvalidProject);
    }
    require_project_semantics(project)?;
    if !project.extensions.is_empty()
        || project.analyst.is_some()
        || project
            .candidates
            .iter()
            .any(|entry| !entry.extensions.is_empty())
    {
        return Err(ScenarioCompileError::UnsupportedProjectSemantics);
    }
    let ApplicationSource::Msi(application) = &project.application else {
        return Err(ScenarioCompileError::UnsupportedApplicationSource);
    };
    if application.architecture != architecture
        || application.may_reboot
        || !application.silent_arguments.is_empty()
        || application.update_uninstall.is_some()
        || application.expected_signer.is_some()
    {
        return Err(ScenarioCompileError::UnsupportedInstallerSemantics);
    }
    Ok(CompiledMsiScenario {
        schema_version: GENERIC_MSI_SCENARIO_VERSION.into(),
        profile: GENERIC_MSI_INSTALL_PROFILE.into(),
        scenario_id: scenario_id.into(),
        application_sha256: application.sha256.clone(),
        installer_path: STAGED_INSTALLER_PATH.into(),
        install_arguments: generic_install_arguments(buffered),
        install_timeout_seconds: timeout_seconds,
        launch_path: String::new(),
        launch_arguments: Vec::new(),
        process_image: String::new(),
        process_wait_timeout_seconds: 0,
        graceful_close_timeout_seconds: 0,
        expected_exit_code: 0,
        document_exercise: None,
        interactive_session_seconds: None,
        interactive_document: None,
        operator_artifact: None,
        reviewed_entry_point: None,
        capture_root_relative_path: None,
        current_user_installed_operator: None,
        machine_x86_capture: None,
        current_user_x86_capture: None,
    })
}

impl CompiledMsiScenario {
    pub fn closes_reviewed_window_sequence(&self) -> bool {
        self.graceful_close_timeout_seconds == REVIEWED_MSI_GRACEFUL_CLOSE_TIMEOUT_SECONDS
    }

    /// Recompile a retained reviewed launch using its validated close budget.
    pub fn recompile_reviewed_launch(
        &self,
        project: &Project,
        run_id: &str,
    ) -> Result<Self, ScenarioCompileError> {
        self.validate_reviewed_launch()?;
        let reviewed = self
            .reviewed_entry_point
            .as_ref()
            .ok_or(ScenarioCompileError::InvalidCompiledProfile)?;
        let mut compiled =
            compile_reviewed_msi_launch(project, &self.scenario_id, run_id, reviewed)?;
        if !compiled.is_reviewed_operator_session() && !self.is_reviewed_operator_session() {
            compiled.graceful_close_timeout_seconds = self.graceful_close_timeout_seconds;
        }
        Ok(compiled)
    }

    pub fn is_current_user_msi(&self) -> bool {
        self.profile == CURRENT_USER_MSI_INSTALL_PROFILE
    }

    pub fn is_generic_install_only(&self) -> bool {
        self.profile == GENERIC_MSI_INSTALL_PROFILE || self.is_current_user_msi()
    }

    pub fn uses_generic_installer(&self) -> bool {
        self.is_generic_install_only()
            || self.is_reviewed_launch()
            || self.is_capture()
            || self.is_current_user_installed_operator()
    }

    /// Installer extent limit for this compiled operation.
    pub fn max_installer_bytes(&self) -> u64 {
        if self.uses_generic_installer() {
            MAX_GENERIC_MSI_BYTES
        } else {
            MAX_LEGACY_MSI_BYTES
        }
    }

    pub fn is_reviewed_capture(&self) -> bool {
        self.profile == REVIEWED_MSI_CAPTURE_PROFILE
    }

    pub fn is_current_user_capture(&self) -> bool {
        self.profile == CURRENT_USER_MSI_CAPTURE_PROFILE
    }

    pub fn is_machine_x86_capture(&self) -> bool {
        self.profile == MACHINE_X86_MSI_CAPTURE_PROFILE
    }

    pub fn is_current_user_x86_capture(&self) -> bool {
        self.profile == CURRENT_USER_X86_MSI_CAPTURE_PROFILE
    }
    pub fn is_intel_capture(&self) -> bool {
        self.is_machine_x86_capture() || self.is_current_user_x86_capture()
    }
    pub fn intel_capture_contract(&self) -> Option<&crate::IntelMsiCaptureContract> {
        self.machine_x86_capture
            .as_ref()
            .or(self.current_user_x86_capture.as_ref())
    }

    /// The same explicit Intel package declaration also binds a fresh installed test.
    pub fn intel_package_contract(&self) -> Option<&crate::IntelMsiCaptureContract> {
        self.intel_capture_contract().or_else(|| {
            self.current_user_installed_operator
                .as_ref()
                .and_then(|contract| contract.intel_capture.as_ref())
        })
    }

    pub fn is_current_user_intel_installed_operator(&self) -> bool {
        self.is_current_user_installed_operator()
            && self
                .current_user_installed_operator
                .as_ref()
                .is_some_and(|contract| contract.intel_capture.is_some())
    }

    pub fn is_capture(&self) -> bool {
        self.is_reviewed_capture() || self.is_current_user_capture() || self.is_intel_capture()
    }

    pub fn is_current_user_installed_operator(&self) -> bool {
        self.profile == CURRENT_USER_MSI_INSTALLED_OPERATOR_PROFILE
    }

    pub fn uses_current_user_install(&self) -> bool {
        self.is_current_user_msi()
            || self.is_current_user_capture()
            || self.is_current_user_installed_operator()
            || self.is_current_user_x86_capture()
    }
    pub fn is_reviewed_launch(&self) -> bool {
        self.profile == REVIEWED_MSI_LAUNCH_PROFILE
    }

    pub fn is_reviewed_operator_session(&self) -> bool {
        self.is_reviewed_launch()
            && matches!(
                self.schema_version.as_str(),
                REVIEWED_MSI_OPERATOR_VERSION
                    | REVIEWED_MSI_DOCUMENT_VERSION
                    | REVIEWED_MSI_ARTIFACT_VERSION
            )
    }

    pub fn staged_auxiliary_input(&self) -> Option<MsiStagedAuxiliaryInput<'_>> {
        if let Some(document) = &self.interactive_document {
            Some(MsiStagedAuxiliaryInput {
                leaf: "document-input.txt",
                sha256: &document.input_sha256,
                size_bytes: document.input_size_bytes,
                maximum_bytes: MAX_INTERACTIVE_DOCUMENT_BYTES,
                text_only: true,
            })
        } else {
            self.operator_artifact
                .as_ref()?
                .input
                .as_ref()
                .map(|input| MsiStagedAuxiliaryInput {
                    leaf: OPERATOR_ARTIFACT_INPUT_FILE,
                    sha256: &input.sha256,
                    size_bytes: input.size_bytes,
                    maximum_bytes: aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES,
                    text_only: false,
                })
        }
    }

    pub fn is_reviewed_operator_artifact(&self) -> bool {
        self.is_reviewed_launch() && self.schema_version == REVIEWED_MSI_ARTIFACT_VERSION
    }

    pub fn is_reviewed_document_edit(&self) -> bool {
        self.is_reviewed_launch() && self.schema_version == REVIEWED_MSI_DOCUMENT_VERSION
    }

    fn validate_reviewed_launch(&self) -> Result<(), ScenarioCompileError> {
        let reviewed = self
            .reviewed_entry_point
            .as_ref()
            .ok_or(ScenarioCompileError::InvalidCompiledProfile)?;
        reviewed
            .validate_for_installer(&self.application_sha256)
            .map_err(|_| ScenarioCompileError::InvalidCompiledProfile)?;
        let path = &reviewed.candidate.relative_path;
        let valid_close = if self.is_reviewed_operator_session() {
            self.graceful_close_timeout_seconds == 0
                && self
                    .interactive_session_seconds
                    .is_some_and(|seconds| (30..=600).contains(&seconds))
        } else {
            self.schema_version == REVIEWED_MSI_SCENARIO_VERSION
                && matches!(
                    self.graceful_close_timeout_seconds,
                    GRACEFUL_CLOSE_TIMEOUT_SECONDS | REVIEWED_MSI_GRACEFUL_CLOSE_TIMEOUT_SECONDS
                )
                && self.interactive_session_seconds.is_none()
        };
        let valid_document = if self.is_reviewed_document_edit() {
            self.document_exercise == Some(FixedDocumentExercise::standard_user())
        } else {
            self.document_exercise.is_none()
        };
        let valid_artifact = if self.is_reviewed_operator_artifact() {
            self.operator_artifact
                .as_ref()
                .is_some_and(aiw_schema::OperatorArtifactContract::valid)
        } else {
            self.operator_artifact.is_none()
        };
        if !valid_close
            || !valid_document
            || !valid_artifact
            || !self.launch_arguments.is_empty()
            || !valid_id(&self.scenario_id)
            || self.installer_path != STAGED_INSTALLER_PATH
            || self.install_arguments != generic_install_arguments(true)
            || self.install_timeout_seconds != 300
            || self.launch_path != format!(r"{MSI_PROGRAM_FILES}\{path}")
            || self.process_image != path.rsplit('\\').next().unwrap_or_default()
            || !(1..=MAX_PROCESS_WAIT_TIMEOUT_SECONDS).contains(&self.process_wait_timeout_seconds)
            || self.expected_exit_code != 0
            || self.interactive_document.is_some()
        {
            return Err(ScenarioCompileError::InvalidCompiledProfile);
        }
        Ok(())
    }

    fn validate_generic_install(&self) -> Result<(), ScenarioCompileError> {
        let valid_timeout = if self.is_current_user_msi() {
            self.schema_version == CURRENT_USER_MSI_SCENARIO_VERSION
                && (1..=CURRENT_INSTALL_TIMEOUT_SECONDS).contains(&self.install_timeout_seconds)
        } else {
            match self.schema_version.as_str() {
                GENERIC_MSI_SCENARIO_VERSION => {
                    (1..=CURRENT_INSTALL_TIMEOUT_SECONDS).contains(&self.install_timeout_seconds)
                }
                EXTENDED_MSI_DISCOVERY_VERSION => aiw_schema::EXTENDED_MSI_DISCOVERY_SECONDS
                    .contains(&self.install_timeout_seconds),
                _ => false,
            }
        };
        let valid_arguments = if self.is_current_user_msi() {
            self.install_arguments == current_user_msi_arguments()
        } else {
            self.install_arguments == generic_install_arguments(true)
                || self.install_arguments == generic_install_arguments(false)
        };
        if !valid_timeout
            || !valid_id(&self.scenario_id)
            || !lower_hex_sha256(&self.application_sha256)
            || self.installer_path != STAGED_INSTALLER_PATH
            || !valid_arguments
            || !self.launch_path.is_empty()
            || !self.launch_arguments.is_empty()
            || !self.process_image.is_empty()
            || self.process_wait_timeout_seconds != 0
            || self.graceful_close_timeout_seconds != 0
            || self.expected_exit_code != 0
            || self.document_exercise.is_some()
            || self.interactive_session_seconds.is_some()
            || self.interactive_document.is_some()
        {
            return Err(ScenarioCompileError::InvalidCompiledProfile);
        }
        Ok(())
    }
    /// Validates the fixed profile constants and the copied source binding.
    pub fn validate(&self) -> Result<(), ScenarioCompileError> {
        if self.operator_artifact.is_some() && !self.is_reviewed_operator_artifact() {
            return Err(ScenarioCompileError::InvalidCompiledProfile);
        }
        if self.is_current_user_x86_capture() {
            if self.schema_version != MACHINE_X86_MSI_CAPTURE_SCENARIO_VERSION
                || self
                    .current_user_x86_capture
                    .as_ref()
                    .is_none_or(|contract| !contract.valid())
                || self.machine_x86_capture.is_some()
                || self.reviewed_entry_point.is_some()
                || self.capture_root_relative_path.is_some()
                || self.current_user_installed_operator.is_some()
            {
                return Err(ScenarioCompileError::InvalidCompiledProfile);
            }
            let mut install = self.clone();
            install.profile = CURRENT_USER_MSI_INSTALL_PROFILE.into();
            install.schema_version = CURRENT_USER_MSI_SCENARIO_VERSION.into();
            install.current_user_x86_capture = None;
            return install.validate_generic_install();
        }
        if self.current_user_x86_capture.is_some() {
            return Err(ScenarioCompileError::InvalidCompiledProfile);
        }
        if self.is_machine_x86_capture() {
            if self.schema_version != MACHINE_X86_MSI_CAPTURE_SCENARIO_VERSION
                || self
                    .machine_x86_capture
                    .as_ref()
                    .is_none_or(|contract| !contract.valid())
                || self.reviewed_entry_point.is_some()
                || self.capture_root_relative_path.is_some()
                || self.current_user_installed_operator.is_some()
                || self.install_timeout_seconds != 300
                || self.install_arguments != generic_install_arguments(true)
            {
                return Err(ScenarioCompileError::InvalidCompiledProfile);
            }
            let mut install = self.clone();
            install.profile = GENERIC_MSI_INSTALL_PROFILE.into();
            install.schema_version = GENERIC_MSI_SCENARIO_VERSION.into();
            install.machine_x86_capture = None;
            return install.validate_generic_install();
        }
        if self.machine_x86_capture.is_some() {
            return Err(ScenarioCompileError::InvalidCompiledProfile);
        }
        if self.is_current_user_installed_operator() {
            let contract = self
                .current_user_installed_operator
                .as_ref()
                .ok_or(ScenarioCompileError::InvalidCompiledProfile)?;
            if self.schema_version
                != if contract.intel_capture.is_some() {
                    CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_SCENARIO_VERSION
                } else {
                    CURRENT_USER_MSI_INSTALLED_OPERATOR_SCENARIO_VERSION
                }
                || self.reviewed_entry_point.is_some()
                || self.capture_root_relative_path.is_some()
                || !contract.valid_for_installer(&self.application_sha256)
            {
                return Err(ScenarioCompileError::InvalidCompiledProfile);
            }
            let mut install = self.clone();
            install.schema_version = CURRENT_USER_MSI_SCENARIO_VERSION.into();
            install.profile = CURRENT_USER_MSI_INSTALL_PROFILE.into();
            install.current_user_installed_operator = None;
            return install.validate_generic_install();
        }
        if self.current_user_installed_operator.is_some() {
            return Err(ScenarioCompileError::InvalidCompiledProfile);
        }
        if self.is_current_user_capture() {
            let root = self
                .capture_root_relative_path
                .as_deref()
                .ok_or(ScenarioCompileError::InvalidCompiledProfile)?;
            if self.schema_version != CURRENT_USER_MSI_CAPTURE_VERSION
                || self.reviewed_entry_point.is_some()
                || root.contains('/')
                || !crate::assessment::safe_assessment_relative_path(&root.replace('\\', "/"))
            {
                return Err(ScenarioCompileError::InvalidCompiledProfile);
            }
            // Reuse the original ordinary-user install shape, not machine
            // capture/launch or any new installer properties.
            let mut install = self.clone();
            install.schema_version = CURRENT_USER_MSI_SCENARIO_VERSION.into();
            install.profile = CURRENT_USER_MSI_INSTALL_PROFILE.into();
            install.capture_root_relative_path = None;
            return install.validate_generic_install();
        }
        if self.is_reviewed_capture() {
            let root = self
                .capture_root_relative_path
                .as_deref()
                .ok_or(ScenarioCompileError::InvalidCompiledProfile)?;
            let reviewed = self
                .reviewed_entry_point
                .as_ref()
                .ok_or(ScenarioCompileError::InvalidCompiledProfile)?;
            reviewed
                .validate_for_installer(&self.application_sha256)
                .map_err(|_| ScenarioCompileError::InvalidCompiledProfile)?;
            if self.schema_version != REVIEWED_MSI_CAPTURE_VERSION
                || capture_entry_relative(root, &reviewed.candidate.relative_path).is_none()
                || self.install_timeout_seconds != 300
                || self.install_arguments != generic_install_arguments(true)
            {
                return Err(ScenarioCompileError::InvalidCompiledProfile);
            }
            // All fields other than the reviewed source and capture binding
            // must satisfy precisely the existing install-only shape.
            let mut install = self.clone();
            install.schema_version = GENERIC_MSI_SCENARIO_VERSION.into();
            install.profile = GENERIC_MSI_INSTALL_PROFILE.into();
            install.reviewed_entry_point = None;
            install.capture_root_relative_path = None;
            return install.validate_generic_install();
        }
        if self.capture_root_relative_path.is_some() {
            return Err(ScenarioCompileError::InvalidCompiledProfile);
        }
        if self.is_generic_install_only() {
            if self.reviewed_entry_point.is_some() {
                return Err(ScenarioCompileError::InvalidCompiledProfile);
            }
            return self.validate_generic_install();
        }
        if self.is_reviewed_launch() {
            return self.validate_reviewed_launch();
        }
        if self.reviewed_entry_point.is_some() {
            return Err(ScenarioCompileError::InvalidCompiledProfile);
        }
        let current = self.schema_version == COMPILED_MSI_SCENARIO_SCHEMA_VERSION
            && self.profile == NOTEPAD_PLUS_PLUS_MSI_PROFILE;
        let legacy_current = self.schema_version == LEGACY_COMPILED_MSI_SCENARIO_SCHEMA_VERSION
            && self.profile == LEGACY_NOTEPAD_PLUS_PLUS_MSI_PROFILE;
        let local_settings = self.schema_version
            == COMPILED_MSI_LOCAL_SETTINGS_SCENARIO_SCHEMA_VERSION
            && self.profile == NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_PROFILE;
        let legacy_local_settings = self.schema_version
            == LEGACY_COMPILED_MSI_LOCAL_SETTINGS_SCENARIO_SCHEMA_VERSION
            && self.profile == LEGACY_NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_PROFILE;
        let interactive = self.schema_version
            == "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha7"
            && self.profile == NOTEPAD_PLUS_PLUS_INTERACTIVE_PROFILE;
        let current_interactive_document = self.schema_version
            == COMPILED_MSI_INTERACTIVE_DOCUMENT_SCENARIO_SCHEMA_VERSION
            && self.profile == NOTEPAD_PLUS_PLUS_INTERACTIVE_DOCUMENT_PROFILE;
        let legacy_interactive_document = self.schema_version
            == "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha8"
            && self.profile == LEGACY_INTERACTIVE_DOCUMENT_PROFILE;
        let interactive_document = current_interactive_document || legacy_interactive_document;
        let mut install_arguments = vec![
            "/i".to_owned(),
            STAGED_INSTALLER_PATH.to_owned(),
            "/qn".to_owned(),
            "/norestart".to_owned(),
        ];
        if current_interactive_document {
            install_arguments.extend([
                "/L*V".to_owned(),
                INTERACTIVE_MSI_INSTALL_LOG_PATH.to_owned(),
            ]);
        }
        let registry_profile = self.schema_version
            == "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha5"
            && self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha5";
        let token_profile = self.schema_version
            == "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha2"
            && self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha2";
        let legacy_exercise = self.schema_version
            == "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha3"
            && self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha3";
        let standard_user_legacy = self.schema_version
            == "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha4"
            && self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha4";
        let legacy = self.schema_version
            == "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha1"
            && self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha1";
        if !(current
            || legacy_current
            || local_settings
            || legacy_local_settings
            || interactive
            || interactive_document
            || registry_profile
            || standard_user_legacy
            || legacy_exercise
            || token_profile
            || legacy)
            || (legacy_exercise
                && self.document_exercise.as_ref() != Some(&FixedDocumentExercise::legacy()))
            || ((current
                || legacy_current
                || local_settings
                || legacy_local_settings
                || registry_profile
                || standard_user_legacy)
                && self.document_exercise.as_ref() != Some(&FixedDocumentExercise::standard_user()))
            || (!current
                && !legacy_current
                && !local_settings
                && !legacy_local_settings
                && !registry_profile
                && !standard_user_legacy
                && !legacy_exercise
                && self.document_exercise.is_some())
            || ((interactive || interactive_document) && self.document_exercise.is_some())
            || !valid_id(&self.scenario_id)
            || ((interactive || interactive_document)
                && !self
                    .interactive_session_seconds
                    .is_some_and(|seconds| (30..=600).contains(&seconds)))
            || (!interactive && !interactive_document && self.interactive_session_seconds.is_some())
            || (interactive_document
                && self
                    .interactive_document
                    .as_ref()
                    .is_none_or(|value| value.validate().is_err()))
            || (!interactive_document && self.interactive_document.is_some())
            || !lower_hex_sha256(&self.application_sha256)
            || self.installer_path != STAGED_INSTALLER_PATH
            || self.install_arguments != install_arguments
            || self.install_timeout_seconds
                != if current || local_settings || current_interactive_document {
                    CURRENT_INSTALL_TIMEOUT_SECONDS
                } else {
                    INSTALL_TIMEOUT_SECONDS
                }
            || self.launch_path != NOTEPAD_PLUS_PLUS_INSTALLED_PATH
            || if local_settings || legacy_local_settings {
                !has_local_settings_argument(&self.launch_arguments)
            } else {
                !self.launch_arguments.is_empty()
            }
            || self.process_image != NOTEPAD_PLUS_PLUS_PROCESS_IMAGE
            || self.process_wait_timeout_seconds == 0
            || self.process_wait_timeout_seconds > MAX_PROCESS_WAIT_TIMEOUT_SECONDS
            || self.graceful_close_timeout_seconds != GRACEFUL_CLOSE_TIMEOUT_SECONDS
            || self.expected_exit_code != 0
        {
            return Err(ScenarioCompileError::InvalidCompiledProfile);
        }
        Ok(())
    }

    /// The versioned profile is part of the approved scenario hash.
    pub fn requires_application_token(&self) -> bool {
        self.is_reviewed_launch()
            || self.profile == NOTEPAD_PLUS_PLUS_INTERACTIVE_PROFILE
            || self.requires_document_transfer()
            || self.profile == NOTEPAD_PLUS_PLUS_MSI_PROFILE
            || self.profile == LEGACY_NOTEPAD_PLUS_PLUS_MSI_PROFILE
            || self.is_local_settings_profile()
            || self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha5"
            || self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha3"
            || self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha4"
            || self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha2"
    }

    pub fn requires_application_exercise(&self) -> bool {
        self.profile == NOTEPAD_PLUS_PLUS_MSI_PROFILE
            || self.profile == LEGACY_NOTEPAD_PLUS_PLUS_MSI_PROFILE
            || self.is_local_settings_profile()
            || self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha5"
            || self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha3"
            || self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha4"
    }

    pub fn requires_standard_user(&self) -> bool {
        self.is_reviewed_operator_session()
            || self.profile == NOTEPAD_PLUS_PLUS_INTERACTIVE_PROFILE
            || self.requires_document_transfer()
            || self.profile == NOTEPAD_PLUS_PLUS_MSI_PROFILE
            || self.profile == LEGACY_NOTEPAD_PLUS_PLUS_MSI_PROFILE
            || self.is_local_settings_profile()
            || self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha5"
            || self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha4"
    }

    pub fn requires_registry_observations(&self) -> bool {
        self.profile == NOTEPAD_PLUS_PLUS_MSI_PROFILE
            || self.profile == LEGACY_NOTEPAD_PLUS_PLUS_MSI_PROFILE
            || self.is_local_settings_profile()
            || self.profile == "aiw.dev/windows-sandbox/notepad-plus-plus-msi/v0alpha5"
    }

    pub fn requires_product_registration(&self) -> bool {
        self.profile == NOTEPAD_PLUS_PLUS_MSI_PROFILE
            || self.profile == LEGACY_NOTEPAD_PLUS_PLUS_MSI_PROFILE
            || self.is_local_settings_profile()
    }

    pub fn requires_document_transfer(&self) -> bool {
        self.profile == NOTEPAD_PLUS_PLUS_INTERACTIVE_DOCUMENT_PROFILE
            || self.profile == LEGACY_INTERACTIVE_DOCUMENT_PROFILE
    }

    pub fn requires_local_settings(&self) -> bool {
        self.is_local_settings_profile()
    }

    fn is_local_settings_profile(&self) -> bool {
        self.profile == NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_PROFILE
            || self.profile == LEGACY_NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_PROFILE
    }

    /// The exact application argument array the fixed guest supplies after it
    /// has prepared its profile-bound document, if any.
    pub fn effective_launch_arguments(&self) -> Vec<String> {
        let mut arguments = self.launch_arguments.clone();
        if self.interactive_document.is_some() {
            arguments.push(crate::STANDARD_USER_DOCUMENT_EXERCISE_PATH.to_owned());
        } else if let Some(exercise) = &self.document_exercise {
            arguments.push(exercise.document_path.clone());
        }
        arguments
    }

    /// Returns the canonical digest used by later plan/approval layers.
    pub fn canonical_sha256(&self) -> Result<String, ScenarioCompileError> {
        self.validate()?;
        let value = serde_json::to_value(self)
            .map_err(|error| ScenarioCompileError::Canonicalization(error.to_string()))?;
        let bytes = canonical_json_bytes(&value)
            .map_err(|error| ScenarioCompileError::Canonicalization(error.to_string()))?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScenarioCompileError {
    #[error("project is invalid or awaits migration review")]
    InvalidProject,
    #[error("only MSI application sources are supported by this Windows Sandbox scenario profile")]
    UnsupportedApplicationSource,
    #[error(
        "the imported MSI profile does not accept caller-supplied silent arguments or reboot semantics"
    )]
    UnsupportedInstallerSemantics,
    #[error(
        "the project requests unsupported secrets, host resources, network access, or runtime boundary"
    )]
    UnsupportedProjectSemantics,
    #[error("the requested scenario does not exist or is not the exact Notepad++ MSI sequence")]
    UnsupportedScenario,
    #[error("MSI install timeout must be between 1 and 300 seconds for the plain install step")]
    InvalidPreviewTimeout,
    #[error("preview timeout conflicts with the project discovery timeout of {0} seconds")]
    ConflictingDiscoveryTimeout(u32),
    #[error("compiled MSI scenario does not match the fixed profile")]
    InvalidCompiledProfile,
    #[error("compiled MSI scenario could not be canonicalized: {0}")]
    Canonicalization(String),
}

/// Recompile the exact scenario for preparation, approval and Start.
pub fn compile_imported_msi_scenario(
    project: &Project,
    scenario_id: &str,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    if project.scenarios.iter().any(|scenario| {
        scenario.id == scenario_id
            && matches!(
                scenario.steps.as_slice(),
                [ScenarioStep::InstallMsiForCurrentUser { .. }]
            )
    }) {
        compile_current_user_msi_install(project, scenario_id)
    } else if project.scenarios.iter().any(|scenario| {
        scenario.id == scenario_id
            && matches!(
                scenario.steps.as_slice(),
                [ScenarioStep::Install | ScenarioStep::InstallMsiForDiscovery { .. }]
            )
    }) {
        compile_generic_msi_install(project, scenario_id, None, true)
    } else {
        compile_notepad_plus_plus_msi_scenario(project, scenario_id)
    }
}

/// Compiles exactly `Install -> Launch -> WaitForProcess -> GracefulClose ->
/// ExpectExitCode(0)` for one imported Notepad++ MSI.  It performs no file,
/// process, provider, or host mutation.
pub fn compile_notepad_plus_plus_msi_scenario(
    project: &Project,
    scenario_id: &str,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    if !aiw_schema::validate_project_for_planning(project).is_empty() {
        return Err(ScenarioCompileError::InvalidProject);
    }
    require_project_semantics(project)?;
    let ApplicationSource::Msi(application) = &project.application else {
        return Err(ScenarioCompileError::UnsupportedApplicationSource);
    };
    if !application.silent_arguments.is_empty()
        || application.architecture != ApplicationArchitecture::X64
        || application.may_reboot
        || application
            .update_uninstall
            .as_ref()
            .is_some_and(|value| value.requires_reboot)
        || !lower_hex_sha256(&application.sha256)
        || !application.entry_points.iter().any(|entrypoint| {
            entrypoint.id == NOTEPAD_PLUS_PLUS_ENTRYPOINT_ID
                && entrypoint.path == NOTEPAD_PLUS_PLUS_ENTRYPOINT_PATH
                && entrypoint.arguments.is_empty()
        })
    {
        return Err(ScenarioCompileError::UnsupportedInstallerSemantics);
    }
    let scenario = project
        .scenarios
        .iter()
        .find(|scenario| scenario.id == scenario_id)
        .ok_or(ScenarioCompileError::UnsupportedScenario)?;
    let interactive_seconds = match scenario.steps.as_slice() {
        [
            ScenarioStep::Install,
            ScenarioStep::Launch {
                entrypoint,
                arguments,
            },
            ScenarioStep::WaitForProcess {
                image,
                timeout_seconds,
            },
            ScenarioStep::WaitForUserClose {
                timeout_seconds: lifetime,
            },
            ScenarioStep::ExpectExitCode { value: 0 },
        ] if entrypoint == NOTEPAD_PLUS_PLUS_ENTRYPOINT_ID
            && arguments.is_empty()
            && image == NOTEPAD_PLUS_PLUS_PROCESS_IMAGE
            && (1..=60).contains(timeout_seconds)
            && (30..=600).contains(lifetime) =>
        {
            Some(*lifetime)
        }
        _ => None,
    };
    if !valid_id(scenario_id)
        || (!matches_notepad_plus_plus_sequence(&scenario.steps) && interactive_seconds.is_none())
    {
        return Err(ScenarioCompileError::UnsupportedScenario);
    }
    let ScenarioStep::WaitForProcess {
        timeout_seconds, ..
    } = &scenario.steps[2]
    else {
        return Err(ScenarioCompileError::UnsupportedScenario);
    };
    let mut compiled = CompiledMsiScenario {
        schema_version: COMPILED_MSI_SCENARIO_SCHEMA_VERSION.to_owned(),
        profile: NOTEPAD_PLUS_PLUS_MSI_PROFILE.to_owned(),
        scenario_id: scenario.id.clone(),
        application_sha256: application.sha256.clone(),
        installer_path: STAGED_INSTALLER_PATH.to_owned(),
        install_arguments: vec![
            "/i".to_owned(),
            STAGED_INSTALLER_PATH.to_owned(),
            "/qn".to_owned(),
            "/norestart".to_owned(),
        ],
        install_timeout_seconds: CURRENT_INSTALL_TIMEOUT_SECONDS,
        launch_path: NOTEPAD_PLUS_PLUS_INSTALLED_PATH.to_owned(),
        launch_arguments: match scenario.steps.as_slice() {
            [
                ScenarioStep::Install,
                ScenarioStep::Launch { arguments, .. },
                ScenarioStep::WaitForProcess { .. },
                ScenarioStep::GracefulClose,
                ScenarioStep::ExpectExitCode { value: 0 },
            ] => arguments.clone(),
            _ => Vec::new(),
        },
        process_image: NOTEPAD_PLUS_PLUS_PROCESS_IMAGE.to_owned(),
        process_wait_timeout_seconds: *timeout_seconds,
        graceful_close_timeout_seconds: GRACEFUL_CLOSE_TIMEOUT_SECONDS,
        expected_exit_code: 0,
        document_exercise: Some(FixedDocumentExercise::standard_user()),
        interactive_session_seconds: interactive_seconds,
        interactive_document: None,
        operator_artifact: None,
        reviewed_entry_point: None,
        capture_root_relative_path: None,
        current_user_installed_operator: None,
        machine_x86_capture: None,
        current_user_x86_capture: None,
    };
    if interactive_seconds.is_some() {
        compiled.schema_version = "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha7".into();
        compiled.profile = NOTEPAD_PLUS_PLUS_INTERACTIVE_PROFILE.into();
        compiled.document_exercise = None;
        compiled.install_timeout_seconds = INSTALL_TIMEOUT_SECONDS;
    } else if has_local_settings_argument(&compiled.launch_arguments) {
        compiled.schema_version = COMPILED_MSI_LOCAL_SETTINGS_SCENARIO_SCHEMA_VERSION.to_owned();
        compiled.profile = NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_PROFILE.to_owned();
        compiled.install_timeout_seconds = CURRENT_INSTALL_TIMEOUT_SECONDS;
    }
    compiled.validate()?;
    Ok(compiled)
}

/// Compiles the reviewed interactive sequence with one bounded UTF-8 text
/// document copied into the worker and a receipt-bound output artifact.
pub fn compile_notepad_plus_plus_msi_scenario_with_document(
    project: &Project,
    scenario_id: &str,
    input_sha256: &str,
    input_size_bytes: u64,
) -> Result<CompiledMsiScenario, ScenarioCompileError> {
    let mut compiled = compile_notepad_plus_plus_msi_scenario(project, scenario_id)?;
    if compiled.interactive_session_seconds.is_none()
        || !lower_hex_sha256(input_sha256)
        || input_size_bytes > MAX_INTERACTIVE_DOCUMENT_BYTES
    {
        return Err(ScenarioCompileError::UnsupportedScenario);
    }
    compiled.schema_version = COMPILED_MSI_INTERACTIVE_DOCUMENT_SCENARIO_SCHEMA_VERSION.to_owned();
    compiled.profile = NOTEPAD_PLUS_PLUS_INTERACTIVE_DOCUMENT_PROFILE.to_owned();
    compiled.install_timeout_seconds = CURRENT_INSTALL_TIMEOUT_SECONDS;
    compiled.install_arguments.extend([
        "/L*V".to_owned(),
        INTERACTIVE_MSI_INSTALL_LOG_PATH.to_owned(),
    ]);
    compiled.interactive_document = Some(InteractiveDocumentTransfer {
        input_sha256: input_sha256.to_owned(),
        input_size_bytes,
    });
    compiled.validate()?;
    Ok(compiled)
}

fn require_project_semantics(project: &Project) -> Result<(), ScenarioCompileError> {
    let intent = &project.isolation_intent;
    if !project.secrets.is_empty()
        || intent.runtime_boundary != RuntimeBoundary::WindowsSandbox
        || intent.network != NetworkIntent::Blocked
        || intent.allow_clipboard
        || intent.allow_host_file_access
        || intent.allow_host_registry_access
    {
        return Err(ScenarioCompileError::UnsupportedProjectSemantics);
    }
    Ok(())
}

fn matches_notepad_plus_plus_sequence(steps: &[ScenarioStep]) -> bool {
    matches!(
        steps,
        [
            ScenarioStep::Install,
            ScenarioStep::Launch { entrypoint, arguments },
            ScenarioStep::WaitForProcess { image, timeout_seconds },
            ScenarioStep::GracefulClose,
            ScenarioStep::ExpectExitCode { value: 0 },
        ] if entrypoint == NOTEPAD_PLUS_PLUS_ENTRYPOINT_ID
            && (arguments.is_empty()
                || has_local_settings_argument(arguments))
            && image == NOTEPAD_PLUS_PLUS_PROCESS_IMAGE
            && *timeout_seconds > 0
            && *timeout_seconds <= MAX_PROCESS_WAIT_TIMEOUT_SECONDS
    )
}

fn lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn has_local_settings_argument(arguments: &[String]) -> bool {
    arguments.len() == 1 && arguments[0] == NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_ARGUMENT
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reviewed_test_project() -> (Project, crate::MsiReviewedEntryPoint) {
        let mut project = project();
        let ApplicationSource::Msi(application) = &mut project.application else {
            unreachable!()
        };
        application.entry_points[0].path = r"Vendor\Tool.exe".into();
        let ScenarioStep::WaitForProcess { image, .. } = &mut project.scenarios[0].steps[2] else {
            unreachable!()
        };
        *image = "Tool.exe".into();
        let code = "{A1234567-89AB-CDEF-0123-456789ABCDEF}".to_owned();
        let reviewed = crate::MsiReviewedEntryPoint {
            schema_version: crate::MSI_ENTRY_POINT_SELECTION_VERSION.into(),
            source_run_id: "prior".into(),
            source_receipt_sha256: "b".repeat(64),
            source_evidence_root_hash: "c".repeat(64),
            source_project_revision_sha256: "d".repeat(64),
            installer_sha256: "a".repeat(64),
            product_code: code.clone(),
            candidate: crate::MsiLaunchCandidate {
                component_code: code,
                relative_path: r"Vendor\Tool.exe".into(),
                size_bytes: 1024,
                sha256: "e".repeat(64),
            },
        };
        (project, reviewed)
    }

    #[test]
    fn reviewed_capture_commits_root_and_entry_without_launch_authority() {
        let (mut project, reviewed) = reviewed_test_project();
        project.scenarios[0].steps = vec![ScenarioStep::Install];
        let capture =
            compile_reviewed_msi_capture(&project, "first-run", "fresh", &reviewed, "Vendor")
                .unwrap();
        assert!(capture.is_reviewed_capture());
        assert!(capture.uses_generic_installer());
        assert!(!capture.is_reviewed_launch());
        assert!(!capture.is_generic_install_only());
        assert!(capture.launch_path.is_empty());
        assert_eq!(capture.install_timeout_seconds, 300);
        capture.validate().unwrap();
        let wire = serde_json::to_value(&capture).unwrap();
        assert_eq!(wire["captureRootRelativePath"], "Vendor");
        let reread: CompiledMsiScenario = serde_json::from_value(wire).unwrap();
        assert_eq!(reread, capture);
        for wrong in [
            "",
            "vendor",
            "Other",
            "Vendor\\",
            "Vendor\\..",
            "Vendor\\Tool.exe",
            "Vendor:stream",
            "VENDOR~1",
            "Vendor/Other",
            "CON",
        ] {
            assert!(
                compile_reviewed_msi_capture(&project, "first-run", "fresh", &reviewed, wrong)
                    .is_err(),
                "{wrong}"
            );
        }
        let mut tampered = capture.clone();
        tampered.launch_path = "unexpected.exe".into();
        assert!(tampered.validate().is_err());
        let generic = compile_generic_msi_install(&project, "first-run", None, true).unwrap();
        assert!(
            serde_json::to_value(&generic)
                .unwrap()
                .get("captureRootRelativePath")
                .is_none()
        );
        let mut tampered = generic;
        tampered.capture_root_relative_path = Some("Vendor".into());
        assert!(tampered.validate().is_err());
        assert!(
            compile_reviewed_msi_capture(
                &project,
                "first-run",
                &reviewed.source_run_id,
                &reviewed,
                "Vendor"
            )
            .is_err()
        );
        project.scenarios[0].steps = vec![ScenarioStep::InstallMsiForCurrentUser {
            timeout_seconds: 300,
        }];
        assert!(
            compile_reviewed_msi_capture(&project, "first-run", "fresh", &reviewed, "Vendor")
                .is_err()
        );
    }

    #[test]
    fn reviewed_capture_matches_fresh_discovery_and_exact_archive_manifest() {
        use aiw_probe::{
            PORTABLE_MANIFEST_SCHEMA, PortableContentEntry, PortableContentEntryKind,
            PortableContentManifest,
        };
        let (mut project, reviewed) = reviewed_test_project();
        project.scenarios[0].steps = vec![ScenarioStep::Install];
        let capture =
            compile_reviewed_msi_capture(&project, "first-run", "fresh", &reviewed, "Vendor")
                .unwrap();
        let request = crate::ImportedMsiGuestRequest::new(
            "fresh",
            "00112233-4455-6677-8899-aabbccddeeff",
            "b".repeat(64),
            "c".repeat(64),
            capture,
            reviewed.installer_sha256.clone(),
            1024,
            "d".repeat(64),
        )
        .unwrap();
        assert_eq!(
            request.schema_version,
            crate::REVIEWED_MSI_CAPTURE_REQUEST_VERSION
        );
        let fresh = crate::MsiInstallDiscovery {
            product_code: reviewed.product_code.clone(),
            before_install: crate::MsiMachineProductState::NotRegistered,
            after_install: crate::MsiMachineProductState::Installed,
            candidates: vec![reviewed.candidate.clone()],
            candidate_scan_complete: true,
            reported_executable_outside_launch_root: false,
            current_user: None,
        };
        let entries = vec![PortableContentEntry {
            relative_path: "Tool.exe".into(),
            kind: PortableContentEntryKind::File,
            size_bytes: reviewed.candidate.size_bytes,
            sha256: Some(reviewed.candidate.sha256.clone()),
        }];
        let payload = crate::MsiCapturedPayload {
            root_relative_path: "Vendor".into(),
            manifest: PortableContentManifest {
                schema_version: PORTABLE_MANIFEST_SCHEMA.into(),
                root_path: String::new(),
                manifest_sha256: crate::assessment::assessment_manifest_sha256(&entries),
                total_size_bytes: reviewed.candidate.size_bytes,
                entries,
            },
            archive_sha256: "f".repeat(64),
            archive_size_bytes: 1024,
        };
        let result =
            crate::ImportedMsiScenarioResult::captured(&request, fresh.clone(), payload.clone())
                .unwrap();
        result.validate_for_request(&request).unwrap();
        assert!(crate::ImportedMsiScenarioResult::discovered(&request, fresh.clone()).is_err());
        let mut changed = fresh;
        changed.candidates[0].sha256 = "0".repeat(64);
        assert!(
            crate::ImportedMsiScenarioResult::captured(&request, changed, payload.clone()).is_err()
        );
        for bad in [
            crate::MsiCapturedPayload {
                root_relative_path: "Other".into(),
                ..payload.clone()
            },
            crate::MsiCapturedPayload {
                archive_size_bytes: 0,
                ..payload.clone()
            },
            crate::MsiCapturedPayload {
                archive_size_bytes: crate::MAX_MSI_CAPTURE_ARCHIVE_BYTES + 1,
                ..payload.clone()
            },
            crate::MsiCapturedPayload {
                manifest: PortableContentManifest {
                    root_path: "C:\\unexpected".into(),
                    ..payload.manifest.clone()
                },
                ..payload.clone()
            },
            crate::MsiCapturedPayload {
                manifest: PortableContentManifest {
                    manifest_sha256: "0".repeat(64),
                    ..payload.manifest.clone()
                },
                ..payload.clone()
            },
        ] {
            let tampered = crate::ImportedMsiScenarioResult {
                captured_payload: Some(bad),
                ..result.clone()
            };
            assert!(tampered.validate_for_request(&request).is_err());
        }
        let tampered = crate::ImportedMsiScenarioResult {
            captured_payload: None,
            ..result
        };
        assert!(tampered.validate_for_request(&request).is_err());
    }

    #[test]
    fn current_user_install_cannot_fall_through_to_machine_or_reviewed_launch() {
        let (mut project, reviewed) = reviewed_test_project();
        project.scenarios[0].steps = vec![ScenarioStep::InstallMsiForCurrentUser {
            timeout_seconds: 300,
        }];
        let op = compile_current_user_msi_install(&project, "first-run").unwrap();
        assert_eq!(op.schema_version, CURRENT_USER_MSI_SCENARIO_VERSION);
        assert_eq!(op.profile, CURRENT_USER_MSI_INSTALL_PROFILE);
        assert_eq!(
            op.install_arguments,
            ["/i", GENERIC_MSI_LOCAL_PACKAGE, "/qn", "/norestart"].map(str::to_owned)
        );
        assert!(op.launch_path.is_empty());
        assert!(op.is_current_user_msi());
        assert!(op.is_generic_install_only());
        assert!(op.validate().is_ok());
        let mut elevated = op.clone();
        elevated.install_arguments = generic_install_arguments(true);
        assert!(elevated.validate().is_err());
        let mut rebound = op.clone();
        rebound.profile = GENERIC_MSI_INSTALL_PROFILE.into();
        assert!(rebound.validate().is_err());
        assert!(compile_generic_msi_install(&project, "first-run", None, true).is_err());
        assert_eq!(
            compile_imported_msi_scenario(&project, "first-run").unwrap(),
            op
        );
        assert!(compile_reviewed_msi_launch(&project, "first-run", "fresh", &reviewed).is_err());
        for invalid in [0, 301] {
            project.scenarios[0].steps[0] = ScenarioStep::InstallMsiForCurrentUser {
                timeout_seconds: invalid,
            };
            assert!(compile_current_user_msi_install(&project, "first-run").is_err());
        }
    }

    fn current_user_discovery_fixture() -> crate::MsiInstallDiscovery {
        use crate::MsiMachineProductState::{Installed, NotRegistered};
        let sid = "S-1-5-21-110-220-330-1001";
        crate::MsiInstallDiscovery {
            product_code: "{A1234567-89AB-CDEF-0123-456789ABCDEF}".into(),
            before_install: NotRegistered,
            after_install: NotRegistered,
            candidates: Vec::new(),
            candidate_scan_complete: false,
            reported_executable_outside_launch_root: false,
            current_user: Some(crate::MsiCurrentUserRegistration {
                context: crate::StandardUserRuntimeContext {
                    user_sid: sid.into(),
                    profile_path: r"C:\Users\AiwStandardUser".into(),
                    roaming_app_data: r"C:\Users\AiwStandardUser\AppData\Roaming".into(),
                    local_app_data: r"C:\Users\AiwStandardUser\AppData\Local".into(),
                    administrators_enabled: false,
                },
                installer_token: aiw_token::TokenEvidence {
                    schema_version: aiw_token::TOKEN_EVIDENCE_SCHEMA_VERSION.into(),
                    process_id: 42,
                    token_type: aiw_token::TokenType::Primary,
                    impersonation_level: None,
                    is_app_container: false,
                    app_container_sid: None,
                    user_sid: sid.into(),
                    integrity: aiw_token::IntegrityEvidence {
                        sid: "S-1-16-8192".into(),
                        rid: 8192,
                        level: aiw_token::IntegrityLevel::Medium,
                    },
                    elevation_type: aiw_token::ElevationType::Default,
                    is_elevated: false,
                    capabilities: Vec::new(),
                    restricted_sid_count: 0,
                },
                before: NotRegistered,
                after: Installed,
            }),
        }
    }

    #[test]
    fn machine_x86_msi_capture_binds_declared_template_native_client_and_mixed_payload() {
        use crate::{
            MachineX86MsiCaptureContract, MachineX86MsiCaptureObservation, MsiMachineProductState,
        };
        for value in [
            "Intel;1033",
            ";1033",
            "Intel ;1033,2046",
            "Intel;",
            ";",
            "Intel;0",
        ] {
            crate::validate_machine_x86_msi_template(value).unwrap();
        }
        for value in [
            "",
            "Intel",
            "x64;1033",
            "Intel64;1033",
            "Intel,x64;1033",
            "Arm64;1033",
            "Intel;1033,",
            "Intel;bad",
            "Unknown;0",
        ] {
            assert!(
                crate::validate_machine_x86_msi_template(value).is_err(),
                "{value}"
            );
        }
        let mut project = project();
        project.scenarios[0].steps = vec![ScenarioStep::Install];
        let ApplicationSource::Msi(source) = &mut project.application else {
            unreachable!()
        };
        source.architecture = ApplicationArchitecture::X86;
        let contract = MachineX86MsiCaptureContract {
            root_relative_path: "Vendor".into(),
            installer_architecture: ApplicationArchitecture::X86,
            package_template: ";1033".into(),
        };
        let operation = compile_machine_x86_msi_capture(&project, "first-run", &contract).unwrap();
        assert!(
            operation.is_capture()
                && operation.is_machine_x86_capture()
                && operation.uses_generic_installer()
        );
        assert!(
            !operation.is_current_user_capture()
                && !operation.is_reviewed_capture()
                && !operation.uses_current_user_install()
        );
        assert_eq!(
            operation.schema_version,
            MACHINE_X86_MSI_CAPTURE_SCENARIO_VERSION
        );
        assert!(operation.reviewed_entry_point.is_none() && operation.launch_path.is_empty());
        assert!(compile_generic_msi_install(&project, "first-run", None, true).is_err());
        let mut wrong = contract.clone();
        wrong.root_relative_path = r"C:\Program Files (x86)".into();
        assert!(compile_machine_x86_msi_capture(&project, "first-run", &wrong).is_err());
        let request = crate::ImportedMsiGuestRequest::new(
            "fresh",
            "00112233-4455-6677-8899-aabbccddeeff",
            "b".repeat(64),
            "c".repeat(64),
            operation,
            "a".repeat(64),
            4096,
            "d".repeat(64),
        )
        .unwrap();
        assert_eq!(
            request.schema_version,
            crate::MACHINE_X86_MSI_CAPTURE_REQUEST_VERSION
        );
        let source = current_user_discovery_fixture();
        let mut token = source.current_user.unwrap().installer_token;
        token.is_elevated = true;
        token.elevation_type = aiw_token::ElevationType::Full;
        token.integrity = aiw_token::IntegrityEvidence {
            sid: "S-1-16-12288".into(),
            rid: 12288,
            level: aiw_token::IntegrityLevel::High,
        };
        let discovery = crate::MsiInstallDiscovery {
            product_code: source.product_code,
            before_install: MsiMachineProductState::NotRegistered,
            after_install: MsiMachineProductState::Installed,
            candidates: vec![],
            candidate_scan_complete: false,
            reported_executable_outside_launch_root: false,
            current_user: None,
        };
        let payload = crate::MsiCapturedPayload {
            root_relative_path: "Vendor".into(),
            manifest: crate::assessment::assessment_exe_manifest(&"e".repeat(64), 123),
            archive_sha256: "f".repeat(64),
            archive_size_bytes: 512,
        };
        let observation = MachineX86MsiCaptureObservation {
            package_template: contract.package_template.clone(),
            installer_image_path: crate::CURRENT_USER_MSI_CLIENT_IMAGE_PATH.into(),
            installer_process_id: token.process_id,
            installer_lifetime_id: "1234".into(),
            process_session_id: 1,
            token_session_id: 1,
            agent_session_id: 1,
            agent_user_sid: token.user_sid.clone(),
            installer_token: token,
            client_architecture: ApplicationArchitecture::X64,
            job_empty: true,
            root_absent_before: true,
            candidate_scan_complete: true,
            candidates: vec![crate::InstalledExeCandidate {
                relative_path: "payload.exe".into(),
                sha256: "e".repeat(64),
                size_bytes: 123,
                architecture: ApplicationArchitecture::X86,
            }],
        };
        let result = crate::ImportedMsiScenarioResult::machine_x86_captured(
            &request,
            discovery,
            payload,
            observation,
        )
        .unwrap();
        assert_eq!(
            result.schema_version,
            crate::MACHINE_X86_MSI_CAPTURE_RESULT_VERSION
        );
        assert!(
            !result.successful(),
            "capture is not launched application success"
        );
        result.validate_for_request(&request).unwrap();
        for change in 0..7 {
            let mut wrong = result.clone();
            let observation = wrong.machine_x86_capture.as_mut().unwrap();
            match change {
                0 => observation.package_template = "Intel;1033".into(),
                1 => observation.client_architecture = ApplicationArchitecture::X86,
                2 => observation.installer_token.is_elevated = false,
                3 => observation.job_empty = false,
                4 => observation.candidate_scan_complete = false,
                5 => observation.candidates[0].architecture = ApplicationArchitecture::Arm64,
                _ => observation.installer_image_path = r"C:\tmp\msiexec.exe".into(),
            }
            assert!(
                wrong.validate_for_request(&request).is_err(),
                "change {change}"
            );
        }
        let mut wrong = result.clone();
        wrong
            .install_discovery
            .as_mut()
            .unwrap()
            .candidate_scan_complete = true;
        assert!(wrong.validate_for_request(&request).is_err());
        let mut wrong = result.clone();
        wrong.machine_x86_capture = None;
        assert!(wrong.validate_for_request(&request).is_err());
        // Same Intel V8 generation, but only the explicit ordinary scope can
        // accept this ordinary registration/context and one account cleanup.
        project.scenarios[0].steps = vec![ScenarioStep::InstallMsiForCurrentUser {
            timeout_seconds: 300,
        }];
        let ordinary_operation =
            compile_current_user_x86_msi_capture(&project, "first-run", &contract).unwrap();
        assert!(
            ordinary_operation.is_current_user_x86_capture()
                && ordinary_operation.is_intel_capture()
                && ordinary_operation.is_capture()
                && ordinary_operation.uses_current_user_install()
        );
        assert!(
            !ordinary_operation.is_machine_x86_capture()
                && !ordinary_operation.is_current_user_capture()
                && !ordinary_operation.is_current_user_installed_operator()
        );
        assert_eq!(
            ordinary_operation.schema_version,
            request.scenario.schema_version
        );
        assert_eq!(
            ordinary_operation.install_arguments,
            current_user_msi_arguments()
        );
        assert!(compile_current_user_msi_capture(&project, "first-run", "Vendor").is_err());
        assert!(compile_current_user_msi_install(&project, "first-run").is_err());
        let ordinary_request = crate::ImportedMsiGuestRequest::new(
            "fresh-user",
            &request.sandbox_id,
            &request.config_sha256,
            &request.agent_sha256,
            ordinary_operation,
            &request.installer_sha256,
            4096,
            &request.import_receipt_sha256,
        )
        .unwrap();
        assert_eq!(ordinary_request.schema_version, request.schema_version);
        let ordinary_discovery = current_user_discovery_fixture();
        let user = ordinary_discovery.current_user.as_ref().unwrap();
        let mut common = result.machine_x86_capture.clone().unwrap();
        common.installer_token = user.installer_token.clone();
        common.installer_process_id = user.installer_token.process_id;
        common.agent_user_sid = "S-1-5-21-110-220-330-1002".into();
        let ordinary_observation = crate::CurrentUserX86MsiCaptureObservation {
            capture: common,
            account_cleanup: crate::assessment_observation::AssessmentAccountCleanup {
                environment_destroyed: Some(true),
                profile_unloaded: Some(true),
                account_deleted: Some(true),
                errors: vec![],
            },
        };
        let ordinary_result = crate::ImportedMsiScenarioResult::current_user_x86_captured(
            &ordinary_request,
            ordinary_discovery,
            result.captured_payload.clone().unwrap(),
            ordinary_observation,
        )
        .unwrap();
        assert_eq!(ordinary_result.schema_version, result.schema_version);
        assert!(ordinary_result.validate_for_request(&request).is_err());
        assert!(result.validate_for_request(&ordinary_request).is_err());
        let ordinary_wire = serde_json::to_value(&ordinary_result).unwrap();
        assert!(ordinary_wire.get("machineX86Capture").is_none());
        assert_eq!(
            ordinary_wire["currentUserX86Capture"]["capture"]["clientArchitecture"],
            "x64"
        );
        assert!(
            serde_json::to_value(&result)
                .unwrap()
                .get("currentUserX86Capture")
                .is_none()
        );
        for change in 0..8 {
            let mut wrong = ordinary_result.clone();
            let observed = wrong.current_user_x86_capture.as_mut().unwrap();
            match change {
                0 => observed.capture.installer_token.is_elevated = true,
                1 => {
                    observed.capture.agent_user_sid =
                        observed.capture.installer_token.user_sid.clone()
                }
                2 => observed.capture.token_session_id = 2,
                3 => observed.account_cleanup.account_deleted = Some(false),
                4 => observed.capture.root_absent_before = false,
                5 => observed.capture.package_template = "Intel;1033".into(),
                6 => observed.capture.client_architecture = ApplicationArchitecture::X86,
                _ => observed.capture.candidates[0].architecture = ApplicationArchitecture::Arm64,
            }
            assert!(
                wrong.validate_for_request(&ordinary_request).is_err(),
                "ordinary change {change}"
            );
        }
        let mut wrong = ordinary_result.clone();
        wrong.install_discovery.as_mut().unwrap().after_install = MsiMachineProductState::Installed;
        assert!(wrong.validate_for_request(&ordinary_request).is_err());
        let mut wrong = ordinary_result.clone();
        wrong.machine_x86_capture = result.machine_x86_capture.clone();
        assert!(wrong.validate_for_request(&ordinary_request).is_err());
        let mut log = aiw_evidence::EvidenceLog::new();
        log.append(aiw_evidence::EvidenceEvent {
            observed_utc: "2026-12-31T00:00:00Z".into(),
            kind: "importedMsiScenario".into(),
            source: "aiw-guest-agent".into(),
            payload: serde_json::to_value(&result).unwrap(),
        })
        .unwrap();
        let mut bytes = Vec::new();
        for record in log.records() {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        let root = log.manifest().unwrap().root_hash;
        crate::verify_msi_install_discovery(&bytes, &root, &request, &result).unwrap();
    }

    #[test]
    fn current_user_msi_capture_binds_new_root_without_prior_discovery() {
        let (mut project, reviewed) = reviewed_test_project();
        project.scenarios[0].steps = vec![ScenarioStep::InstallMsiForCurrentUser {
            timeout_seconds: 300,
        }];
        let old = compile_current_user_msi_install(&project, "first-run").unwrap();
        let old_wire = serde_json::to_value(&old).unwrap();
        assert!(old_wire.get("captureRootRelativePath").is_none());
        assert!(old_wire.get("reviewedEntryPoint").is_none());
        let capture =
            compile_current_user_msi_capture(&project, "first-run", r"Vendor\Product").unwrap();
        assert_eq!(capture.schema_version, CURRENT_USER_MSI_CAPTURE_VERSION);
        assert_eq!(capture.profile, CURRENT_USER_MSI_CAPTURE_PROFILE);
        assert!(
            capture.is_capture()
                && capture.is_current_user_capture()
                && capture.uses_current_user_install()
        );
        assert!(
            !capture.is_reviewed_capture()
                && !capture.is_generic_install_only()
                && !capture.is_current_user_msi()
        );
        assert_eq!(capture.install_arguments, old.install_arguments);
        assert!(capture.reviewed_entry_point.is_none() && capture.launch_path.is_empty());
        assert_ne!(
            capture.canonical_sha256().unwrap(),
            old.canonical_sha256().unwrap()
        );
        assert_eq!(
            serde_json::from_value::<CompiledMsiScenario>(serde_json::to_value(&capture).unwrap())
                .unwrap(),
            capture
        );
        for root in [
            "",
            r"C:\Users\AiwStandardUser\AppData\Local\Programs",
            r"Vendor\..",
            r"Vendor:stream",
            "Vendor/Other",
            "PROGRA~1",
            "CON",
        ] {
            assert!(
                compile_current_user_msi_capture(&project, "first-run", root).is_err(),
                "{root}"
            );
        }
        let mut wrong = capture.clone();
        wrong.install_arguments = generic_install_arguments(true);
        assert!(wrong.validate().is_err());
        let mut wrong = capture.clone();
        wrong.reviewed_entry_point = Some(reviewed);
        assert!(wrong.validate().is_err());
        let mut wrong = capture.clone();
        wrong.capture_root_relative_path = None;
        assert!(wrong.validate().is_err());
        let mut wrong = capture.clone();
        wrong.schema_version = CURRENT_USER_MSI_SCENARIO_VERSION.into();
        assert!(wrong.validate().is_err());
        project.scenarios[0].steps = vec![ScenarioStep::Install];
        assert!(compile_current_user_msi_capture(&project, "first-run", "Vendor").is_err());
    }

    #[test]
    fn current_user_msi_capture_requires_fresh_registration_exact_roster_cleanup_and_evidence() {
        use crate::MsiMachineProductState::Installed;
        let mut project = project();
        project.scenarios[0].steps = vec![ScenarioStep::InstallMsiForCurrentUser {
            timeout_seconds: 300,
        }];
        let bind = |operation| {
            crate::ImportedMsiGuestRequest::new(
                "fresh",
                "00112233-4455-6677-8899-aabbccddeeff",
                "b".repeat(64),
                "c".repeat(64),
                operation,
                "a".repeat(64),
                4096,
                "d".repeat(64),
            )
            .unwrap()
        };
        let old = bind(compile_current_user_msi_install(&project, "first-run").unwrap());
        let request =
            bind(compile_current_user_msi_capture(&project, "first-run", "Vendor").unwrap());
        assert_eq!(
            request.schema_version,
            crate::CURRENT_USER_MSI_CAPTURE_REQUEST_VERSION
        );
        assert_ne!(old.request_sha256, request.request_sha256);
        let discovery = current_user_discovery_fixture();
        let old_result =
            crate::ImportedMsiScenarioResult::discovered(&old, discovery.clone()).unwrap();
        assert!(
            serde_json::to_value(&old_result)
                .unwrap()
                .get("currentUserCapture")
                .is_none()
        );
        assert!(crate::ImportedMsiScenarioResult::discovered(&request, discovery.clone()).is_err());
        let payload = crate::MsiCapturedPayload {
            root_relative_path: "Vendor".into(),
            manifest: crate::assessment::assessment_exe_manifest(&"e".repeat(64), 123),
            archive_sha256: "f".repeat(64),
            archive_size_bytes: 512,
        };
        let observed = crate::CurrentUserMsiCaptureObservation {
            job_empty: true,
            process_session_id: 1,
            token_session_id: 1,
            agent_session_id: 1,
            installer_image_path: crate::CURRENT_USER_MSI_CLIENT_IMAGE_PATH.into(),
            root_absent_before: true,
            candidate_scan_complete: true,
            candidates: vec![crate::InstalledExeCandidate {
                relative_path: "payload.exe".into(),
                sha256: "e".repeat(64),
                size_bytes: 123,
                architecture: aiw_schema::ApplicationArchitecture::X64,
            }],
            account_cleanup: crate::assessment_observation::AssessmentAccountCleanup {
                environment_destroyed: Some(true),
                profile_unloaded: Some(true),
                account_deleted: Some(true),
                errors: vec![],
            },
        };
        let result = crate::ImportedMsiScenarioResult::current_user_captured(
            &request,
            discovery.clone(),
            payload,
            observed,
        )
        .unwrap();
        assert_eq!(
            result.schema_version,
            crate::CURRENT_USER_MSI_CAPTURE_RESULT_VERSION
        );
        assert!(result.validate_for_request(&request).is_ok());
        assert!(result.validate_for_request(&old).is_err());
        assert!(
            !result.successful(),
            "install capture is not a launched application assessment"
        );
        for change in 0..5 {
            let mut wrong = result.clone();
            let observed = wrong.current_user_capture.as_mut().unwrap();
            match change {
                0 => observed.job_empty = false,
                1 => observed.process_session_id = 2,
                2 => observed.token_session_id = 2,
                3 => observed.agent_session_id = 0,
                _ => observed.installer_image_path = r"C:\Windows\Temp\msiexec.exe".into(),
            }
            assert!(wrong.validate_for_request(&request).is_err());
        }
        let mut wrong = result.clone();
        {
            let observed = wrong.current_user_capture.as_mut().unwrap();
            observed.process_session_id = 0;
            observed.token_session_id = 0;
            observed.agent_session_id = 0;
        }
        assert!(wrong.validate_for_request(&request).is_err());
        let mut wrong = result.clone();
        wrong.current_user_capture = None;
        assert!(wrong.validate_for_request(&request).is_err());
        let mut wrong = result.clone();
        wrong
            .current_user_capture
            .as_mut()
            .unwrap()
            .root_absent_before = false;
        assert!(wrong.validate_for_request(&request).is_err());
        let mut wrong = result.clone();
        wrong
            .current_user_capture
            .as_mut()
            .unwrap()
            .candidate_scan_complete = false;
        assert!(wrong.validate_for_request(&request).is_err());
        let mut wrong = result.clone();
        wrong
            .current_user_capture
            .as_mut()
            .unwrap()
            .candidates
            .clear();
        assert!(wrong.validate_for_request(&request).is_err());
        let mut wrong = result.clone();
        wrong.current_user_capture.as_mut().unwrap().candidates[0].sha256 = "9".repeat(64);
        assert!(wrong.validate_for_request(&request).is_err());
        let mut wrong = result.clone();
        wrong
            .current_user_capture
            .as_mut()
            .unwrap()
            .account_cleanup
            .account_deleted = Some(false);
        assert!(wrong.validate_for_request(&request).is_err());
        let mut wrong = result.clone();
        wrong.captured_payload.as_mut().unwrap().root_relative_path = "Other".into();
        assert!(wrong.validate_for_request(&request).is_err());
        let mut wrong = result.clone();
        wrong.install_discovery.as_mut().unwrap().after_install = Installed;
        assert!(wrong.validate_for_request(&request).is_err());
        let mut wrong = result.clone();
        wrong
            .install_discovery
            .as_mut()
            .unwrap()
            .current_user
            .as_mut()
            .unwrap()
            .installer_token
            .is_elevated = true;
        assert!(wrong.validate_for_request(&request).is_err());
        let mut wrong = old_result.clone();
        wrong.current_user_capture = result.current_user_capture.clone();
        assert!(wrong.validate_for_request(&old).is_err());
        let mut log = aiw_evidence::EvidenceLog::new();
        log.append(aiw_evidence::EvidenceEvent {
            observed_utc: "2026-12-31T00:00:00Z".into(),
            kind: "importedMsiScenario".into(),
            source: "aiw-guest-agent".into(),
            payload: serde_json::to_value(&result).unwrap(),
        })
        .unwrap();
        let mut bytes = Vec::new();
        for record in log.records() {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        let root = log.manifest().unwrap().root_hash;
        crate::verify_msi_install_discovery(&bytes, &root, &request, &result).unwrap();
        assert!(
            crate::verify_msi_install_discovery(&bytes, &"0".repeat(64), &request, &result)
                .is_err()
        );
    }
    #[test]
    fn current_user_msi_installed_operator_binds_prior_capture_same_logon_and_receipt() {
        use crate::{
            CurrentUserMsiInstalledOperatorContract, CurrentUserMsiInstalledOperatorObservation,
            InstalledExeOperatorContract, InstalledExeOperatorObservation,
            assessment_observation::AssessmentAccountCleanup,
            operator_execution::OperatorProcessObservation,
        };
        let mut project = project();
        project.scenarios[0].steps = vec![ScenarioStep::InstallMsiForCurrentUser {
            timeout_seconds: 300,
        }];
        let prior = compile_current_user_msi_capture(&project, "first-run", "Vendor").unwrap();
        let discovery = current_user_discovery_fixture();
        let contract = CurrentUserMsiInstalledOperatorContract {
            intel_capture: None,
            root_relative_path: "Vendor".into(),
            source_product_code: discovery.product_code.clone(),
            source_project_revision_sha256: "b".repeat(64),
            source_installer_sha256: prior.application_sha256.clone(),
            operator: InstalledExeOperatorContract {
                source_run_id: "prior".into(),
                source_receipt_sha256: "c".repeat(64),
                source_evidence_root_hash: "d".repeat(64),
                source_guest_agent_sha256: "e".repeat(64),
                selected: crate::InstalledExeCandidate {
                    relative_path: "bin/tool.exe".into(),
                    sha256: "f".repeat(64),
                    size_bytes: 512,
                    architecture: ApplicationArchitecture::X64,
                },
                task: "Use and naturally close the app".into(),
                arguments: vec!["--literal".into()],
                window_wait_seconds: 30,
                operator_session_seconds: 120,
            },
        };
        project.scenarios[0]
            .steps
            .push(ScenarioStep::OperatorCheckpoint {
                prompt: contract.operator.task.clone(),
            });
        assert!(aiw_schema::validate_project_for_planning(&project).is_empty());
        let mut extra_step = project.clone();
        extra_step.scenarios[0].steps.push(ScenarioStep::Uninstall);
        assert!(!aiw_schema::validate_project_for_planning(&extra_step).is_empty());
        assert!(
            compile_current_user_msi_installed_operator(
                &extra_step,
                "first-run",
                "fresh",
                &contract,
            )
            .is_err()
        );
        let compiled =
            compile_current_user_msi_installed_operator(&project, "first-run", "fresh", &contract)
                .unwrap();
        assert_eq!(
            compiled.schema_version,
            CURRENT_USER_MSI_INSTALLED_OPERATOR_SCENARIO_VERSION
        );
        assert!(
            compiled.is_current_user_installed_operator()
                && compiled.uses_current_user_install()
                && compiled.uses_generic_installer()
        );
        assert!(
            !compiled.is_capture()
                && !compiled.is_generic_install_only()
                && !compiled.is_reviewed_launch()
        );
        assert_eq!(compiled.install_arguments, prior.install_arguments);
        assert!(compiled.launch_path.is_empty() && compiled.capture_root_relative_path.is_none());
        assert!(
            serde_json::to_value(&prior)
                .unwrap()
                .get("currentUserInstalledOperator")
                .is_none()
        );
        assert_ne!(
            compiled.canonical_sha256().unwrap(),
            prior.canonical_sha256().unwrap()
        );
        assert!(
            compile_current_user_msi_installed_operator(&project, "first-run", "prior", &contract)
                .is_err()
        );
        assert!(compile_current_user_msi_capture(&project, "first-run", "Vendor").is_err());
        let mut wrong = contract.clone();
        wrong.source_installer_sha256 = "9".repeat(64);
        assert!(
            compile_current_user_msi_installed_operator(&project, "first-run", "fresh", &wrong)
                .is_err()
        );
        let mut wrong = contract.clone();
        wrong.root_relative_path = r"C:\elsewhere".into();
        assert!(
            compile_current_user_msi_installed_operator(&project, "first-run", "fresh", &wrong)
                .is_err()
        );
        let mut wrong = prior.clone();
        wrong.current_user_installed_operator = Some(contract.clone());
        assert!(wrong.validate().is_err());
        let bind = |run, operation| {
            crate::ImportedMsiGuestRequest::new(
                run,
                "00112233-4455-6677-8899-aabbccddeeff",
                "b".repeat(64),
                "a".repeat(64),
                operation,
                "a".repeat(64),
                4096,
                "d".repeat(64),
            )
        };
        assert!(bind("prior", compiled.clone()).is_err());
        let request = bind("fresh", compiled).unwrap();
        let prior_request = bind("prior", prior).unwrap();
        assert_eq!(
            request.schema_version,
            crate::CURRENT_USER_MSI_INSTALLED_OPERATOR_REQUEST_VERSION
        );
        let user = discovery.current_user.as_ref().unwrap();
        let mut app_token = user.installer_token.clone();
        app_token.process_id = 43;
        let observation = CurrentUserMsiInstalledOperatorObservation {
            intel_client: None,
            installer_creation_time_100ns: "12345".into(),
            installer_authentication_id: "0000000000001234".into(),
            installer_image_path: crate::CURRENT_USER_MSI_CLIENT_IMAGE_PATH.into(),
            process_session_id: 1,
            token_session_id: 1,
            agent_session_id: 1,
            agent_user_sid: "S-1-5-21-1-2-3-1001".into(),
            job_empty: true,
            root_absent_before: true,
            candidate_scan_complete: true,
            operator: InstalledExeOperatorObservation {
                selected: Some(contract.operator.selected.clone()),
                authentication_id: Some("0000000000001234".into()),
                standard_context: None,
                process: Some(OperatorProcessObservation {
                    process_id: 43,
                    creation_time_100ns: "23456".into(),
                    process_session_id: 1,
                    token_session_id: 1,
                    image_sha256: contract.operator.selected.sha256.clone(),
                    image_size_bytes: contract.operator.selected.size_bytes,
                    token: app_token,
                    administrator_group_present: None,
                    wow64_architecture: None,
                }),
                window_observed: true,
                window_wow64_architecture: None,
                exit_code: Some(0),
                job_empty: Some(true),
                account_cleanup: AssessmentAccountCleanup::default(),
            },
            account_cleanup: AssessmentAccountCleanup {
                environment_destroyed: Some(true),
                profile_unloaded: Some(true),
                account_deleted: Some(true),
                errors: vec![],
            },
        };
        assert!(observation.same_logon_verified(&discovery));
        assert!(crate::ImportedMsiScenarioResult::discovered(&request, discovery.clone()).is_err());
        let result = crate::ImportedMsiScenarioResult::current_user_installed_operator(
            &request,
            discovery.clone(),
            observation,
        )
        .unwrap();
        assert_eq!(
            result.schema_version,
            crate::CURRENT_USER_MSI_INSTALLED_OPERATOR_RESULT_VERSION
        );
        assert!(result.successful() && result.captured_payload.is_none());
        assert!(result.validate_for_request(&prior_request).is_err());
        assert!(
            serde_json::to_value(
                &result
                    .current_user_installed_operator
                    .as_ref()
                    .unwrap()
                    .operator
            )
            .unwrap()
            .get("windowWow64Architecture")
            .is_none()
        );
        for change in 0..12 {
            let mut wrong = result.clone();
            let obs = wrong.current_user_installed_operator.as_mut().unwrap();
            match change {
                0 => obs.installer_authentication_id = "0000000000000000".into(),
                1 => obs.operator.authentication_id = Some("0000000000005678".into()),
                2 => obs.operator.process.as_mut().unwrap().token_session_id = 2,
                3 => obs.operator.process.as_mut().unwrap().token.is_elevated = true,
                4 => obs.account_cleanup.account_deleted = Some(false),
                5 => obs.operator.account_cleanup.account_deleted = Some(true),
                6 => obs.job_empty = false,
                7 => obs.root_absent_before = false,
                8 => obs.operator.window_observed = false,
                9 => obs.operator.selected.as_mut().unwrap().sha256 = "0".repeat(64),
                10 => {
                    obs.operator.window_wow64_architecture =
                        Some(crate::operator_execution::Wow64ArchitectureObservation {
                            process_machine: 0x014c,
                            native_machine: 0x8664,
                        })
                }
                _ => obs.installer_image_path = r"C:\temp\msiexec.exe".into(),
            }
            assert!(
                wrong.validate_for_request(&request).is_err(),
                "change {change}"
            );
            assert!(!wrong.successful(), "change {change}");
        }
        // Explicit Intel installed-context testing is distinct from the legacy
        // x64 closure and the original capture-only result. No archive is made.
        assert!(
            serde_json::to_value(&contract)
                .unwrap()
                .get("intelCapture")
                .is_none()
        );
        assert!(
            serde_json::to_value(result.current_user_installed_operator.as_ref().unwrap())
                .unwrap()
                .get("intelClient")
                .is_none()
        );
        let mut intel_project = project.clone();
        let ApplicationSource::Msi(source) = &mut intel_project.application else {
            unreachable!()
        };
        source.architecture = ApplicationArchitecture::X86;
        let mut intel_contract = contract.clone();
        intel_contract.intel_capture = Some(crate::IntelMsiCaptureContract {
            root_relative_path: contract.root_relative_path.clone(),
            installer_architecture: ApplicationArchitecture::X86,
            package_template: "Intel;1033".into(),
        });
        assert!(
            compile_current_user_msi_installed_operator(
                &intel_project,
                "first-run",
                "fresh",
                &contract
            )
            .is_err()
        );
        assert!(
            compile_current_user_msi_installed_operator(
                &project,
                "first-run",
                "fresh",
                &intel_contract
            )
            .is_err()
        );
        for architecture in [ApplicationArchitecture::X86, ApplicationArchitecture::X64] {
            intel_contract.operator.selected.architecture = architecture;
            let operation = compile_current_user_msi_installed_operator(
                &intel_project,
                "first-run",
                "fresh",
                &intel_contract,
            )
            .unwrap();
            assert_eq!(
                operation.schema_version,
                CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_SCENARIO_VERSION
            );
            assert!(
                !operation.is_capture() && operation.is_current_user_intel_installed_operator()
            );
            let mut downgraded = operation.clone();
            downgraded.schema_version = CURRENT_USER_MSI_INSTALLED_OPERATOR_SCENARIO_VERSION.into();
            assert!(downgraded.validate().is_err());
            let intel_request = bind("fresh", operation).unwrap();
            assert_eq!(
                intel_request.schema_version,
                crate::CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_REQUEST_VERSION
            );
            let mut observed = result.current_user_installed_operator.clone().unwrap();
            observed.intel_client = Some(crate::IntelMsiInstalledClientObservation {
                package_template: "Intel;1033".into(),
                client_architecture: ApplicationArchitecture::X64,
            });
            observed.operator.selected = Some(intel_contract.operator.selected.clone());
            if architecture == ApplicationArchitecture::X86 {
                let wow = crate::operator_execution::Wow64ArchitectureObservation {
                    process_machine: 0x014c,
                    native_machine: 0x8664,
                };
                observed
                    .operator
                    .process
                    .as_mut()
                    .unwrap()
                    .wow64_architecture = Some(wow.clone());
                observed.operator.window_wow64_architecture = Some(wow);
            }
            let intel_result = crate::ImportedMsiScenarioResult::current_user_installed_operator(
                &intel_request,
                discovery.clone(),
                observed,
            )
            .unwrap();
            assert_eq!(
                intel_result.schema_version,
                crate::CURRENT_USER_INTEL_MSI_INSTALLED_OPERATOR_RESULT_VERSION
            );
            assert!(intel_result.successful() && intel_result.captured_payload.is_none());
            assert!(intel_result.validate_for_request(&request).is_err());
            assert!(result.validate_for_request(&intel_request).is_err());
            for change in 0..5 {
                let mut wrong = intel_result.clone();
                let observation = wrong.current_user_installed_operator.as_mut().unwrap();
                match change {
                    0 => observation.intel_client = None,
                    1 => {
                        observation
                            .intel_client
                            .as_mut()
                            .unwrap()
                            .client_architecture = ApplicationArchitecture::X86
                    }
                    2 => {
                        observation.intel_client.as_mut().unwrap().package_template =
                            "Intel;1040".into()
                    }
                    3 => {
                        observation
                            .operator
                            .process
                            .as_mut()
                            .unwrap()
                            .wow64_architecture = if architecture == ApplicationArchitecture::X86 {
                            None
                        } else {
                            Some(crate::operator_execution::Wow64ArchitectureObservation {
                                process_machine: 0x014c,
                                native_machine: 0x8664,
                            })
                        }
                    }
                    _ => {
                        observation.operator.window_wow64_architecture =
                            if architecture == ApplicationArchitecture::X86 {
                                None
                            } else {
                                Some(crate::operator_execution::Wow64ArchitectureObservation {
                                    process_machine: 0x014c,
                                    native_machine: 0x8664,
                                })
                            }
                    }
                }
                assert!(
                    wrong.validate_for_request(&intel_request).is_err(),
                    "Intel installed test change {change}"
                );
            }
        }
        let mut mismatch = result.clone();
        mismatch.install_discovery.as_mut().unwrap().product_code =
            "{00000000-0000-0000-0000-000000000001}".into();
        assert!(mismatch.validate_for_request(&request).is_err());
        let mut log = aiw_evidence::EvidenceLog::new();
        log.append(aiw_evidence::EvidenceEvent {
            observed_utc: "2026-12-31T00:00:00Z".into(),
            kind: "importedMsiScenario".into(),
            source: "aiw-guest-agent".into(),
            payload: serde_json::to_value(&result).unwrap(),
        })
        .unwrap();
        let mut bytes = Vec::new();
        for record in log.records() {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        let root = log.manifest().unwrap().root_hash;
        crate::verify_msi_install_discovery(&bytes, &root, &request, &result).unwrap();
        assert!(
            crate::verify_msi_install_discovery(&bytes, &"0".repeat(64), &request, &result)
                .is_err()
        );
    }

    #[test]
    fn current_user_msi_evidence_rejects_scope_sid_and_candidate_drift() {
        use crate::MsiMachineProductState::Installed;
        let mut input = project();
        input.scenarios[0].steps = vec![ScenarioStep::InstallMsiForCurrentUser {
            timeout_seconds: 300,
        }];
        let bind = |operation| {
            crate::ImportedMsiGuestRequest::new(
                "fresh",
                "00112233-4455-6677-8899-aabbccddeeff",
                "b".repeat(64),
                "c".repeat(64),
                operation,
                "a".repeat(64),
                4096,
                "d".repeat(64),
            )
            .unwrap()
        };
        let request = bind(compile_imported_msi_scenario(&input, "first-run").unwrap());
        input.scenarios[0].steps = vec![ScenarioStep::Install];
        let machine_request = bind(compile_imported_msi_scenario(&input, "first-run").unwrap());
        let discovery = current_user_discovery_fixture();
        let publish =
            crate::ImportedMsiScenarioResult::discovered(&request, discovery.clone()).unwrap();
        assert!(publish.validate_for_request(&request).is_ok());
        assert!(publish.validate_for_request(&machine_request).is_err());
        for change in 0..5 {
            let mut drift = discovery.clone();
            match change {
                0 => {
                    drift
                        .current_user
                        .as_mut()
                        .unwrap()
                        .installer_token
                        .user_sid = "S-1-5-21-110-220-330-1002".into()
                }
                1 => {
                    drift
                        .current_user
                        .as_mut()
                        .unwrap()
                        .installer_token
                        .is_elevated = true
                }
                2 => drift.current_user.as_mut().unwrap().before = Installed,
                3 => drift.after_install = Installed,
                _ => drift.candidate_scan_complete = true,
            }
            assert!(crate::ImportedMsiScenarioResult::discovered(&request, drift).is_err());
        }
        let mut machine_discovery = discovery;
        machine_discovery.current_user = None;
        machine_discovery.after_install = Installed;
        let wrong =
            crate::ImportedMsiScenarioResult::discovered(&request, machine_discovery).unwrap();
        assert!(wrong.validate_for_request(&request).is_err());
    }

    #[test]
    fn discovery_duration_is_project_bound_and_preserves_the_original_digest() {
        let mut install = project();
        install.scenarios[0].steps.truncate(1);
        let plain = compile_imported_msi_scenario(&install, "first-run").unwrap();
        assert_eq!(
            plain.canonical_sha256().unwrap(),
            "c2f8287ba2b0e719b48d776f6aaea271226a3dc433da53b9c5196e147d6ef80d"
        );
        assert!(compile_generic_msi_install(&install, "first-run", 301, true).is_err());

        for seconds in [0, 300, 301, 900, 901] {
            install.scenarios[0].steps[0] = ScenarioStep::InstallMsiForDiscovery {
                timeout_seconds: seconds,
            };
            let compiled = compile_imported_msi_scenario(&install, "first-run");
            if !matches!(seconds, 301 | 900) {
                assert!(compiled.is_err(), "{seconds}");
                continue;
            }
            let compiled = compiled.unwrap();
            assert_eq!(compiled.install_timeout_seconds, seconds);
            assert_eq!(compiled.install_arguments, plain.install_arguments);
            assert_eq!(compiled.schema_version, EXTENDED_MSI_DISCOVERY_VERSION);
            let mut request = crate::ImportedMsiGuestRequest::new(
                "fresh",
                "00112233-4455-6677-8899-aabbccddeeff",
                "b".repeat(64),
                "c".repeat(64),
                compiled,
                "a".repeat(64),
                4096,
                "d".repeat(64),
            )
            .unwrap();
            request.scenario.install_timeout_seconds = 600;
            assert!(request.validate().is_err());
            request.scenario_sha256 = request.scenario.canonical_sha256().unwrap();
            assert_eq!(
                request.validate(),
                Err(crate::ImportedMsiRequestError::RequestHashMismatch)
            );
            request.scenario.schema_version = plain.schema_version.clone();
            assert!(request.scenario.validate().is_err());
        }
        let (mut launch, selection) = reviewed_test_project();
        launch.scenarios[0].steps[0] = ScenarioStep::InstallMsiForDiscovery {
            timeout_seconds: 900,
        };
        assert!(compile_reviewed_msi_launch(&launch, "first-run", "fresh", &selection).is_err());
        assert!(compile_imported_msi_scenario(&launch, "first-run").is_err());
    }

    #[test]
    fn guest_request_installer_limit_follows_the_compiled_profile() {
        let mut install = project();
        install.scenarios[0].steps.truncate(1);
        let (launch, selection) = reviewed_test_project();
        let profiles = [
            (
                compile_generic_msi_install(&install, "first-run", 300, true).unwrap(),
                512 * 1024 * 1024,
            ),
            (
                compile_reviewed_msi_launch(&launch, "first-run", "fresh", &selection).unwrap(),
                512 * 1024 * 1024,
            ),
            (
                compile_notepad_plus_plus_msi_scenario(&project(), "first-run").unwrap(),
                128 * 1024 * 1024,
            ),
        ];
        for (scenario, limit) in profiles {
            let request = |size_bytes| {
                crate::ImportedMsiGuestRequest::new(
                    "fresh",
                    "00112233-4455-6677-8899-aabbccddeeff",
                    "b".repeat(64),
                    "c".repeat(64),
                    scenario.clone(),
                    scenario.application_sha256.clone(),
                    size_bytes,
                    "d".repeat(64),
                )
            };
            request(limit).unwrap().validate().unwrap();
            assert_eq!(
                request(limit + 1),
                Err(crate::ImportedMsiRequestError::InvalidRequest)
            );
        }
    }

    #[test]
    fn reviewed_operator_artifact_binds_exact_contract_without_legacy_transfer() {
        let (mut project, reviewed) = reviewed_test_project();
        let file = |leaf: &str, digest: &str| aiw_schema::OperatorArtifactFile {
            leaf: leaf.into(),
            sha256: digest.repeat(64),
            size_bytes: 3,
        };
        let contract = aiw_schema::OperatorArtifactContract {
            input: Some(file("input.bin", "a")),
            output: file("output.dat", "b"),
        };
        project.scenarios[0].steps[3] = ScenarioStep::WaitForUserClose {
            timeout_seconds: 120,
        };
        project.scenarios[0].steps.insert(
            4,
            ScenarioStep::VerifyOperatorArtifact {
                contract: contract.clone(),
            },
        );
        let compiled =
            compile_reviewed_msi_launch(&project, "first-run", "fresh", &reviewed).unwrap();
        assert!(compiled.is_reviewed_operator_session());
        assert!(compiled.is_reviewed_operator_artifact());
        assert!(!compiled.requires_document_transfer());
        assert_eq!(compiled.operator_artifact, Some(contract.clone()));
        assert_eq!(
            compiled.staged_auxiliary_input().unwrap().leaf,
            OPERATOR_ARTIFACT_INPUT_FILE
        );
        assert!(compiled.effective_launch_arguments().is_empty());
        let mut altered = compiled.clone();
        altered.operator_artifact = None;
        assert!(altered.validate().is_err());
        for leaf in [
            "CONIN$",
            "CONOUT$.txt",
            "CON .txt",
            "LPT1 .txt",
            "out:stream",
            "..\\output",
        ] {
            let mut unsafe_file = contract.output.clone();
            unsafe_file.leaf = leaf.into();
            assert!(
                !unsafe_file.valid(),
                "unsafe operator leaf accepted: {leaf}"
            );
        }
        let mut alias = contract.clone();
        alias.output.leaf = "INPUT.BIN".into();
        project.scenarios[0].steps[4] = ScenarioStep::VerifyOperatorArtifact { contract: alias };
        assert!(compile_reviewed_msi_launch(&project, "first-run", "fresh", &reviewed).is_err());
        project.scenarios[0].steps[4] = ScenarioStep::VerifyOperatorArtifact { contract };
        project.scenarios[0].steps[3] = ScenarioStep::GracefulClose;
        assert!(compile_reviewed_msi_launch(&project, "first-run", "fresh", &reviewed).is_err());
    }

    #[test]
    fn reviewed_msi_plan_binds_exact_source_entry_and_closed_steps() {
        let (mut project, reviewed) = reviewed_test_project();
        let op = compile_reviewed_msi_launch(&project, "first-run", "fresh", &reviewed).unwrap();
        assert_eq!(op.launch_path, r"C:\Program Files\Vendor\Tool.exe");
        assert!(op.is_reviewed_launch());
        assert_eq!(op.graceful_close_timeout_seconds, 180);
        let mut previous = op.clone();
        previous.graceful_close_timeout_seconds = 15;
        assert_eq!(
            previous
                .recompile_reviewed_launch(&project, "fresh")
                .unwrap(),
            previous
        );
        previous.graceful_close_timeout_seconds = 181;
        assert!(
            previous
                .recompile_reviewed_launch(&project, "fresh")
                .is_err()
        );
        let bytes = serde_json::to_vec(&op).unwrap();
        assert_eq!(
            serde_json::from_slice::<CompiledMsiScenario>(&bytes).unwrap(),
            op
        );
        let mut operator_project = project.clone();
        operator_project.scenarios[0].steps[3] = ScenarioStep::WaitForUserClose {
            timeout_seconds: 60,
        };
        let operator =
            compile_reviewed_msi_launch(&operator_project, "first-run", "fresh", &reviewed)
                .unwrap();
        assert!(operator.is_reviewed_operator_session());
        assert!(operator.requires_standard_user());
        assert_eq!(operator.reviewed_entry_point, op.reviewed_entry_point);
        assert_eq!(operator.interactive_session_seconds, Some(60));
        assert_eq!(operator.graceful_close_timeout_seconds, 0);
        assert_ne!(
            operator.canonical_sha256().unwrap(),
            op.canonical_sha256().unwrap()
        );
        let mut auto_close_drift = operator.clone();
        auto_close_drift.graceful_close_timeout_seconds = GRACEFUL_CLOSE_TIMEOUT_SECONDS;
        assert!(auto_close_drift.validate().is_err());
        for timeout_seconds in [0, 29, 601] {
            operator_project.scenarios[0].steps[3] =
                ScenarioStep::WaitForUserClose { timeout_seconds };
            assert!(
                compile_reviewed_msi_launch(&operator_project, "first-run", "fresh", &reviewed)
                    .is_err()
            );
        }
        let operator_request = crate::ImportedMsiGuestRequest::new(
            "fresh",
            "00112233-4455-6677-8899-aabbccddeeff",
            "1".repeat(64),
            "2".repeat(64),
            operator,
            "a".repeat(64),
            1024,
            "3".repeat(64),
        )
        .unwrap();
        let mut changed = reviewed.clone();
        changed.source_receipt_sha256 = "f".repeat(64);
        let changed =
            compile_reviewed_msi_launch(&project, "first-run", "fresh", &changed).unwrap();
        assert_ne!(
            op.canonical_sha256().unwrap(),
            changed.canonical_sha256().unwrap()
        );
        assert!(compile_reviewed_msi_launch(&project, "first-run", "prior", &reviewed).is_err());
        let mut tampered = op.clone();
        tampered.launch_path = r"C:\Windows\System32\cmd.exe".into();
        assert!(tampered.validate().is_err());
        let ScenarioStep::Launch { arguments, .. } = &mut project.scenarios[0].steps[1] else {
            unreachable!()
        };
        arguments.push("unreviewed".into());
        assert!(compile_reviewed_msi_launch(&project, "first-run", "fresh", &reviewed).is_err());
        let request = crate::ImportedMsiGuestRequest::new(
            "fresh",
            "00112233-4455-6677-8899-aabbccddeeff",
            "1".repeat(64),
            "2".repeat(64),
            op,
            "a".repeat(64),
            1024,
            "3".repeat(64),
        )
        .unwrap();
        assert_eq!(
            request.schema_version,
            crate::REVIEWED_MSI_LAUNCH_REQUEST_VERSION
        );
        let mut legacy = request.clone();
        legacy.schema_version = crate::IMPORTED_MSI_GUEST_REQUEST_SCHEMA_VERSION.into();
        assert!(legacy.recompute_request_sha256().is_err());
        let mut reused = request.clone();
        reused.run_id = "prior".into();
        assert!(reused.recompute_request_sha256().is_err());
        let mut discovery = crate::MsiInstallDiscovery {
            product_code: reviewed.product_code.clone(),
            before_install: crate::MsiMachineProductState::NotRegistered,
            after_install: crate::MsiMachineProductState::Installed,
            candidates: vec![reviewed.candidate],
            candidate_scan_complete: true,
            reported_executable_outside_launch_root: false,
            current_user: None,
        };
        let result = crate::ImportedMsiScenarioResult::reviewed_launch(
            &request,
            discovery.clone(),
            42,
            0,
            true,
        )
        .unwrap();
        assert!(result.successful());
        assert!(result.graceful_close_requested);
        assert_eq!(
            crate::ImportedMsiScenarioResult::reviewed_launch(
                &request,
                discovery.clone(),
                42,
                0,
                false,
            ),
            Err(crate::ImportedMsiRequestError::InvalidResult),
        );
        let operator_result = crate::ImportedMsiScenarioResult::reviewed_launch(
            &operator_request,
            discovery.clone(),
            42,
            0,
            false,
        )
        .unwrap();
        assert!(operator_result.process_observed && operator_result.process_closed);
        assert!(!operator_result.graceful_close_requested);
        assert!(result.validate_for_request(&operator_request).is_err());
        assert!(operator_result.validate_for_request(&request).is_err());
        let mut unexpected_close = operator_result;
        unexpected_close.graceful_close_requested = true;
        assert!(
            unexpected_close
                .validate_for_request(&operator_request)
                .is_err()
        );
        assert!(crate::ImportedMsiScenarioResult::discovered(&request, discovery.clone()).is_err());
        discovery.candidates[0].sha256 = "1".repeat(64);
        assert!(
            crate::ImportedMsiScenarioResult::reviewed_launch(&request, discovery, 42, 0, true)
                .is_err()
        );
    }

    #[test]
    fn reviewed_document_requires_the_approved_file_natural_exit_and_exact_edit() {
        let (mut project, reviewed) = reviewed_test_project();
        let ScenarioStep::Launch { arguments, .. } = &mut project.scenarios[0].steps[1] else {
            unreachable!()
        };
        arguments.push(crate::STANDARD_USER_DOCUMENT_EXERCISE_PATH.into());
        let compile = |project: &Project| {
            compile_reviewed_msi_launch(project, "first-run", "fresh", &reviewed)
        };
        assert!(compile(&project).is_err()); // requested close cannot stand in for an edit
        project.scenarios[0].steps[3] = ScenarioStep::WaitForUserClose {
            timeout_seconds: 60,
        };
        let operation = compile(&project).unwrap();
        assert!(operation.is_reviewed_document_edit());
        assert!(!operation.requires_document_transfer());
        assert_eq!(
            operation.effective_launch_arguments(),
            [crate::STANDARD_USER_DOCUMENT_EXERCISE_PATH]
        );
        assert_eq!(
            operation
                .recompile_reviewed_launch(&project, "fresh")
                .unwrap(),
            operation
        );
        let contract = operation.document_exercise.clone().unwrap();
        let mut altered = operation.clone();
        altered.document_exercise.as_mut().unwrap().initial_sha256 =
            contract.expected_sha256.clone();
        assert!(altered.validate().is_err());
        let ScenarioStep::Launch { arguments, .. } = &mut project.scenarios[0].steps[1] else {
            unreachable!()
        };
        arguments.push("extra".into());
        assert!(compile(&project).is_err());

        let request = crate::ImportedMsiGuestRequest::new(
            "fresh",
            "00112233-4455-6677-8899-aabbccddeeff",
            "1".repeat(64),
            "2".repeat(64),
            operation,
            reviewed.installer_sha256.clone(),
            1024,
            "3".repeat(64),
        )
        .unwrap();
        let discovery = crate::MsiInstallDiscovery {
            product_code: reviewed.product_code,
            before_install: crate::MsiMachineProductState::NotRegistered,
            after_install: crate::MsiMachineProductState::Installed,
            candidates: vec![reviewed.candidate],
            candidate_scan_complete: true,
            reported_executable_outside_launch_root: false,
            current_user: None,
        };
        let edit = crate::ReviewedMsiDocumentEdit {
            initial_sha256: contract.initial_sha256,
            saved_sha256: contract.expected_sha256,
        };
        let result = crate::ImportedMsiScenarioResult::reviewed_launch_with_edit(
            &request,
            discovery,
            42,
            0,
            false,
            Some(edit.clone()),
        )
        .unwrap();
        assert!(result.successful());
        for failed in [
            crate::ImportedMsiScenarioResult {
                document_edit: None,
                ..result.clone()
            },
            crate::ImportedMsiScenarioResult {
                document_edit: Some(crate::ReviewedMsiDocumentEdit {
                    saved_sha256: edit.initial_sha256.clone(),
                    ..edit
                }),
                ..result.clone()
            },
            crate::ImportedMsiScenarioResult {
                process_observed: false,
                ..result.clone()
            },
            crate::ImportedMsiScenarioResult {
                process_closed: false,
                ..result.clone()
            },
            crate::ImportedMsiScenarioResult {
                graceful_close_requested: true,
                ..result.clone()
            },
        ] {
            assert!(!failed.successful());
            assert!(failed.validate_for_request(&request).is_err());
        }
        let mut changed_image = result;
        changed_image.install_discovery.as_mut().unwrap().candidates[0].sha256 = "0".repeat(64);
        assert!(changed_image.validate_for_request(&request).is_err());
    }

    fn project() -> Project {
        serde_json::from_value(serde_json::json!({
            "schemaVersion": "aiw.dev/v0alpha2",
            "kind": "AppIsolationProject",
            "metadata": {
                "name": "notepad-plus-plus",
                "displayName": "Notepad++ MSI scenario",
                "owner": "test"
            },
            "application": {
                "type": "msi",
                "path": "inputs/notepad-plus-plus.msi",
                "sha256": "a".repeat(64),
                "silentArguments": [],
                "entryPoints": [{
                    "id": "notepad-plus-plus",
                    "path": "notepad++.exe",
                    "arguments": []
                }],
                "architecture": "x64",
                "mayReboot": false
            },
            "isolationIntent": {
                "runtimeBoundary": "windowsSandbox",
                "network": "blocked",
                "allowClipboard": false,
                "allowHostFileAccess": false,
                "allowHostRegistryAccess": false,
                "requireDescendantCoverage": false
            },
            "candidates": [{"id": "baseline", "type": "unpackagedBaseline", "config": {"type": "baseline"}}],
            "scenarios": [{
                "id": "first-run",
                "description": "Install, launch, observe, and close Notepad++.",
                "required": true,
                "steps": [
                    {"type": "install"},
                    {"type": "launch", "entrypoint": "notepad-plus-plus", "arguments": []},
                    {"type": "waitForProcess", "image": "notepad++.exe", "timeoutSeconds": 30},
                    {"type": "gracefulClose"},
                    {"type": "expectExitCode", "value": 0}
                ]
            }],
            "assertions": {
                "requireEffectiveBackendMatch": false,
                "requireTargetTokenEvidence": false,
                "requireExpectedChildCoverage": false,
                "requireOfflineCanaryDenied": false,
                "failOnEvidenceTruncation": false
            }
        }))
        .unwrap()
    }

    #[test]
    fn compiles_the_fixed_notepad_plus_plus_profile() {
        let compiled = compile_notepad_plus_plus_msi_scenario(&project(), "first-run").unwrap();
        assert_eq!(compiled.profile, NOTEPAD_PLUS_PLUS_MSI_PROFILE);
        assert_eq!(compiled.installer_path, STAGED_INSTALLER_PATH);
        assert_eq!(
            compiled.install_timeout_seconds,
            CURRENT_INSTALL_TIMEOUT_SECONDS
        );
        assert_eq!(compiled.process_wait_timeout_seconds, 30);
        assert_eq!(
            compiled.graceful_close_timeout_seconds,
            GRACEFUL_CLOSE_TIMEOUT_SECONDS
        );
        assert!(compiled.requires_product_registration());
        let hash = compiled.canonical_sha256().unwrap();
        assert_eq!(hash.len(), 64);
        assert_eq!(compiled.canonical_sha256().unwrap(), hash);

        let mut changed = project();
        let ApplicationSource::Msi(application) = &mut changed.application else {
            unreachable!();
        };
        application.sha256 = "b".repeat(64);
        assert_ne!(
            compile_notepad_plus_plus_msi_scenario(&changed, "first-run")
                .unwrap()
                .canonical_sha256()
                .unwrap(),
            hash
        );
    }

    #[test]
    fn legacy_baseline_retains_its_original_deadline_and_observations() {
        let mut compiled = compile_notepad_plus_plus_msi_scenario(&project(), "first-run").unwrap();
        compiled.schema_version = LEGACY_COMPILED_MSI_SCENARIO_SCHEMA_VERSION.to_owned();
        compiled.profile = LEGACY_NOTEPAD_PLUS_PLUS_MSI_PROFILE.to_owned();
        compiled.install_timeout_seconds = INSTALL_TIMEOUT_SECONDS;
        compiled.validate().unwrap();
        assert!(compiled.requires_application_token());
        assert!(compiled.requires_application_exercise());
        assert!(compiled.requires_standard_user());
        assert!(compiled.requires_registry_observations());
        assert!(compiled.requires_product_registration());
        compiled.install_timeout_seconds = CURRENT_INSTALL_TIMEOUT_SECONDS;
        assert_eq!(
            compiled.validate(),
            Err(ScenarioCompileError::InvalidCompiledProfile)
        );
    }

    #[test]
    fn compiles_the_fixed_local_settings_profile() {
        let compiled =
            compile_notepad_plus_plus_msi_scenario(&local_settings_project(), "first-run").unwrap();
        assert_eq!(
            compiled.schema_version,
            COMPILED_MSI_LOCAL_SETTINGS_SCENARIO_SCHEMA_VERSION
        );
        assert_eq!(compiled.profile, NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_PROFILE);
        assert_eq!(
            compiled.install_timeout_seconds,
            CURRENT_INSTALL_TIMEOUT_SECONDS
        );
        assert_eq!(
            compiled.launch_arguments,
            vec![NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_ARGUMENT.to_owned()]
        );
        assert_eq!(
            compiled.effective_launch_arguments(),
            vec![
                NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_ARGUMENT.to_owned(),
                crate::STANDARD_USER_DOCUMENT_EXERCISE_PATH.to_owned(),
            ]
        );
        assert!(compiled.requires_local_settings());
        assert!(compiled.requires_application_token());
        assert!(compiled.requires_application_exercise());
        assert!(compiled.requires_standard_user());
        assert!(compiled.requires_registry_observations());
        assert!(compiled.requires_product_registration());
        assert!(!compiled.requires_document_transfer());
    }

    #[test]
    fn validates_legacy_local_settings_profile_with_its_original_deadline() {
        let mut compiled =
            compile_notepad_plus_plus_msi_scenario(&local_settings_project(), "first-run").unwrap();
        compiled.schema_version =
            LEGACY_COMPILED_MSI_LOCAL_SETTINGS_SCENARIO_SCHEMA_VERSION.to_owned();
        compiled.profile = LEGACY_NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_PROFILE.to_owned();
        compiled.install_timeout_seconds = INSTALL_TIMEOUT_SECONDS;

        compiled.validate().unwrap();
        assert!(compiled.requires_local_settings());
        assert!(compiled.requires_application_exercise());
    }

    #[test]
    fn current_local_settings_profile_rejects_legacy_deadline() {
        let mut compiled =
            compile_notepad_plus_plus_msi_scenario(&local_settings_project(), "first-run").unwrap();
        compiled.install_timeout_seconds = INSTALL_TIMEOUT_SECONDS;

        assert_eq!(
            compiled.validate(),
            Err(ScenarioCompileError::InvalidCompiledProfile)
        );
    }

    #[test]
    fn local_settings_rejects_unknown_extra_and_interactive_arguments() {
        for arguments in [
            vec!["-settingsDir=C:\\Users\\AiwStandardUser\\AppData\\Roaming\\Notepad++".to_owned()],
            vec![
                NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_ARGUMENT.to_owned(),
                "-pluginMessage=1".to_owned(),
            ],
        ] {
            let mut value = project();
            let ScenarioStep::Launch {
                arguments: target, ..
            } = &mut value.scenarios[0].steps[1]
            else {
                unreachable!();
            };
            *target = arguments;
            assert_eq!(
                compile_notepad_plus_plus_msi_scenario(&value, "first-run"),
                Err(ScenarioCompileError::UnsupportedScenario)
            );
        }

        let mut interactive = interactive_project();
        let ScenarioStep::Launch { arguments, .. } = &mut interactive.scenarios[0].steps[1] else {
            unreachable!();
        };
        *arguments = vec![NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_ARGUMENT.to_owned()];
        assert_eq!(
            compile_notepad_plus_plus_msi_scenario(&interactive, "interactive"),
            Err(ScenarioCompileError::UnsupportedScenario)
        );

        let mut compiled =
            compile_notepad_plus_plus_msi_scenario(&local_settings_project(), "first-run").unwrap();
        compiled.launch_arguments[0] =
            "-settingsDir=C:\\Users\\AiwStandardUser\\AppData\\Roaming\\Notepad++".to_owned();
        assert_eq!(
            compiled.validate(),
            Err(ScenarioCompileError::InvalidCompiledProfile)
        );
        compiled.launch_arguments = vec![
            NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_ARGUMENT.to_owned(),
            "-pluginMessage=1".to_owned(),
        ];
        assert_eq!(
            compiled.validate(),
            Err(ScenarioCompileError::InvalidCompiledProfile)
        );
    }

    #[test]
    fn local_settings_does_not_change_the_v6_compiled_hash() {
        let mut compiled = compile_notepad_plus_plus_msi_scenario(&project(), "first-run").unwrap();
        compiled.schema_version = LEGACY_COMPILED_MSI_SCENARIO_SCHEMA_VERSION.to_owned();
        compiled.profile = LEGACY_NOTEPAD_PLUS_PLUS_MSI_PROFILE.to_owned();
        compiled.install_timeout_seconds = INSTALL_TIMEOUT_SECONDS;
        assert_eq!(
            compiled.canonical_sha256().unwrap(),
            "20919d9d2a6de4de3723b567c25fc18e220f984b050fd3e8983d504f70b3bda8"
        );
    }

    #[test]
    fn compiles_the_bounded_interactive_document_profile() {
        let input = b"hello from the approved worker\r\n";
        let hash = hex::encode(Sha256::digest(input));
        let compiled = compile_notepad_plus_plus_msi_scenario_with_document(
            &interactive_project(),
            "interactive",
            &hash,
            input.len() as u64,
        )
        .unwrap();
        assert_eq!(
            compiled.profile,
            NOTEPAD_PLUS_PLUS_INTERACTIVE_DOCUMENT_PROFILE
        );
        assert!(compiled.requires_document_transfer());
        assert!(compiled.requires_standard_user());
        assert!(compiled.requires_application_token());
        assert_eq!(compiled.interactive_session_seconds, Some(60));
        assert_eq!(
            compiled.interactive_document.as_ref().unwrap().input_sha256,
            hash
        );
        assert_eq!(compiled.canonical_sha256().unwrap().len(), 64);
        assert_eq!(compiled.install_timeout_seconds, 300);
        assert_eq!(compiled.install_arguments[4], "/L*V");
        assert_eq!(
            compiled.install_arguments[5],
            INTERACTIVE_MSI_INSTALL_LOG_PATH
        );

        let mut changed = compiled.clone();
        changed.install_timeout_seconds = 120;
        assert!(changed.validate().is_err());
        changed = compiled.clone();
        changed.install_arguments[5] = r"C:\other.log".into();
        assert!(changed.validate().is_err());

        let mut historical = compiled;
        historical.schema_version = "aiw.dev/windows-sandbox-compiled-msi-scenario/v0alpha8".into();
        historical.profile = LEGACY_INTERACTIVE_DOCUMENT_PROFILE.into();
        historical.install_timeout_seconds = 120;
        historical.install_arguments.truncate(4);
        historical.validate().unwrap();
        assert!(historical.requires_document_transfer());
        assert!(historical.requires_standard_user());
        assert!(historical.requires_application_token());
        historical.install_timeout_seconds = 300;
        assert!(historical.validate().is_err());
    }

    #[test]
    fn rejects_unbounded_or_noninteractive_document_bindings() {
        let interactive = interactive_project();
        assert_eq!(
            compile_notepad_plus_plus_msi_scenario_with_document(
                &interactive,
                "interactive",
                &"0".repeat(64),
                MAX_INTERACTIVE_DOCUMENT_BYTES + 1,
            ),
            Err(ScenarioCompileError::UnsupportedScenario)
        );
        assert_eq!(
            compile_notepad_plus_plus_msi_scenario_with_document(
                &project(),
                "first-run",
                &"0".repeat(64),
                1,
            ),
            Err(ScenarioCompileError::UnsupportedScenario)
        );
    }

    fn interactive_project() -> Project {
        let mut value = project();
        value.scenarios[0].id = "interactive".to_owned();
        value.scenarios[0].steps = vec![
            ScenarioStep::Install,
            ScenarioStep::Launch {
                entrypoint: NOTEPAD_PLUS_PLUS_ENTRYPOINT_ID.to_owned(),
                arguments: Vec::new(),
            },
            ScenarioStep::WaitForProcess {
                image: NOTEPAD_PLUS_PLUS_PROCESS_IMAGE.to_owned(),
                timeout_seconds: 30,
            },
            ScenarioStep::WaitForUserClose {
                timeout_seconds: 60,
            },
            ScenarioStep::ExpectExitCode { value: 0 },
        ];
        value
    }

    fn local_settings_project() -> Project {
        let mut value = project();
        let ScenarioStep::Launch { arguments, .. } = &mut value.scenarios[0].steps[1] else {
            unreachable!();
        };
        *arguments = vec![NOTEPAD_PLUS_PLUS_LOCAL_SETTINGS_ARGUMENT.to_owned()];
        value
    }

    #[test]
    fn rejects_unreviewed_source_and_scenario_semantics() {
        let mut value = project();
        let ApplicationSource::Msi(application) = &mut value.application else {
            unreachable!();
        };
        application.silent_arguments.push("/passive".to_owned());
        assert_eq!(
            compile_notepad_plus_plus_msi_scenario(&value, "first-run"),
            Err(ScenarioCompileError::UnsupportedInstallerSemantics)
        );

        let mut value = project();
        value.scenarios[0].steps.pop();
        assert_eq!(
            compile_notepad_plus_plus_msi_scenario(&value, "first-run"),
            Err(ScenarioCompileError::UnsupportedScenario)
        );

        let mut value = project();
        let ScenarioStep::WaitForProcess {
            timeout_seconds, ..
        } = &mut value.scenarios[0].steps[2]
        else {
            unreachable!();
        };
        *timeout_seconds = MAX_PROCESS_WAIT_TIMEOUT_SECONDS + 1;
        assert_eq!(
            compile_notepad_plus_plus_msi_scenario(&value, "first-run"),
            Err(ScenarioCompileError::UnsupportedScenario)
        );

        let mut value = project();
        value.isolation_intent.network = NetworkIntent::Allowed;
        assert_eq!(
            compile_notepad_plus_plus_msi_scenario(&value, "first-run"),
            Err(ScenarioCompileError::UnsupportedProjectSemantics)
        );
    }

    #[test]
    fn validation_prevents_constructed_values_from_widening_the_profile() {
        let mut compiled = compile_notepad_plus_plus_msi_scenario(&project(), "first-run").unwrap();
        compiled.launch_arguments.push("--arbitrary".to_owned());
        assert_eq!(
            compiled.validate(),
            Err(ScenarioCompileError::InvalidCompiledProfile)
        );
        assert_eq!(
            compiled.canonical_sha256(),
            Err(ScenarioCompileError::InvalidCompiledProfile)
        );
    }

    #[test]
    fn rejects_ambiguous_project_authority() {
        let mut value = project();
        value.scenarios.push(value.scenarios[0].clone());
        assert_eq!(
            compile_notepad_plus_plus_msi_scenario(&value, "first-run"),
            Err(ScenarioCompileError::InvalidProject)
        );
        let mut value = project();
        let ApplicationSource::Msi(application) = &mut value.application else {
            unreachable!()
        };
        application
            .entry_points
            .push(application.entry_points[0].clone());
        assert_eq!(
            compile_notepad_plus_plus_msi_scenario(&value, "first-run"),
            Err(ScenarioCompileError::InvalidProject)
        );
    }

    #[test]
    fn retains_assessment_requirements_without_claiming_to_satisfy_them() {
        let mut value = project();
        value.isolation_intent.require_descendant_coverage = true;
        value.assertions = aiw_schema::Assertions::default();
        let before = value.clone();
        compile_notepad_plus_plus_msi_scenario(&value, "first-run").unwrap();
        assert_eq!(value, before);
    }

    #[test]
    fn strict_wire_rejects_unknown_command_fields() {
        let compiled = compile_notepad_plus_plus_msi_scenario(&project(), "first-run").unwrap();
        let mut value = serde_json::to_value(&compiled).unwrap();
        value["command"] = serde_json::json!("cmd.exe");
        assert!(serde_json::from_value::<CompiledMsiScenario>(value).is_err());
        let mut changed = compiled.clone();
        changed.process_wait_timeout_seconds += 1;
        assert_ne!(
            compiled.canonical_sha256().unwrap(),
            changed.canonical_sha256().unwrap()
        );
        changed.process_wait_timeout_seconds = 61;
        assert!(changed.canonical_sha256().is_err());
    }
}
