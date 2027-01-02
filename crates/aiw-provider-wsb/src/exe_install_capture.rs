//! Reviewed offline EXE installation and one newly-created payload
//! directory. A captured candidate is not an application launch, MSI
//! registration, installer conversion or compatibility/isolation verdict.
use aiw_probe::PortableContentEntryKind;
use aiw_schema::{
    ApplicationArchitecture, ApplicationSource, CandidateConfiguration, ExecutionProvider,
    NetworkIntent, Project, RuntimeBoundary, ScenarioStep,
};
use aiw_token::{ElevationType, IntegrityLevel, TokenEvidence, TokenType};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    InstalledCapturedPayload, StandardUserRuntimeContext,
    assessment_observation::AssessmentAccountCleanup,
};

pub const COMPILED_EXE_INSTALL_CAPTURE_SCHEMA: &str =
    "aiw.dev/compiled-exe-install-capture/v0alpha1";
pub const EXE_INSTALL_CAPTURE_REQUEST_SCHEMA: &str = "aiw.dev/exe-install-capture-request/v0alpha1";
pub const EXE_INSTALL_CAPTURE_OBSERVATION_SCHEMA: &str =
    "aiw.dev/exe-install-capture-observation/v0alpha1";
pub const EXE_INSTALL_CAPTURE_REQUEST_PATH: &str = r"C:\AIW\Tools\exe-install-capture-request.json";
pub const EXE_INSTALL_CAPTURE_RESULT_PATH: &str = r"C:\AIW\Output\scenario-result.json";
pub const EXE_INSTALL_CAPTURE_STAGED_SOURCE_PATH: &str = r"C:\AIW\Input\App\payload.exe";
pub const EXE_INSTALL_CAPTURE_LOCAL_INSTALLER_PATH: &str =
    r"C:\AIW\ExeInstallCapture\installer.exe";
pub const EXE_INSTALL_CAPTURE_EVENT: &str = "exeInstallCapture";
pub const COMPILED_INSTALLED_EXE_OPERATOR_SCHEMA: &str =
    "aiw.dev/compiled-exe-install-capture/v0alpha3";
pub const INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA: &str =
    "aiw.dev/exe-install-capture-request/v0alpha3";
pub const INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA: &str =
    "aiw.dev/exe-install-capture-observation/v0alpha3";
pub const COMPILED_MACHINE_MIXED_INSTALLED_EXE_OPERATOR_SCHEMA: &str =
    "aiw.dev/compiled-exe-install-capture/v0alpha7";
pub const MACHINE_MIXED_INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA: &str =
    "aiw.dev/exe-install-capture-request/v0alpha7";
pub const MACHINE_MIXED_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA: &str =
    "aiw.dev/exe-install-capture-observation/v0alpha7";
pub const COMPILED_CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_SCHEMA: &str =
    "aiw.dev/compiled-exe-install-capture/v0alpha8";
pub const CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA: &str =
    "aiw.dev/exe-install-capture-request/v0alpha8";
pub const CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA: &str =
    "aiw.dev/exe-install-capture-observation/v0alpha8";
pub const COMPILED_MACHINE_X86_EXE_INSTALL_CAPTURE_SCHEMA: &str =
    "aiw.dev/compiled-exe-install-capture/v0alpha5";
pub const MACHINE_X86_EXE_INSTALL_CAPTURE_REQUEST_SCHEMA: &str =
    "aiw.dev/exe-install-capture-request/v0alpha5";
pub const MACHINE_X86_EXE_INSTALL_CAPTURE_OBSERVATION_SCHEMA: &str =
    "aiw.dev/exe-install-capture-observation/v0alpha5";
pub const COMPILED_CURRENT_USER_INSTALLED_EXE_OPERATOR_SCHEMA: &str =
    "aiw.dev/compiled-exe-install-capture/v0alpha4";
pub const CURRENT_USER_INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA: &str =
    "aiw.dev/exe-install-capture-request/v0alpha4";
pub const CURRENT_USER_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA: &str =
    "aiw.dev/exe-install-capture-observation/v0alpha4";
pub const COMPILED_EXE_INSTALL_LOCATION_DISCOVERY_SCHEMA: &str =
    "aiw.dev/compiled-exe-install-capture/v0alpha6";
pub const EXE_INSTALL_LOCATION_DISCOVERY_REQUEST_SCHEMA: &str =
    "aiw.dev/exe-install-capture-request/v0alpha6";
pub const EXE_INSTALL_LOCATION_DISCOVERY_OBSERVATION_SCHEMA: &str =
    "aiw.dev/exe-install-capture-observation/v0alpha6";
pub const MAX_LOCATION_DISCOVERY_DEPTH: usize = 8;
pub const MAX_LOCATION_DISCOVERY_DIRECTORIES: usize = 4096;
pub const MAX_LOCATION_DISCOVERY_METADATA_ENTRIES: usize = 32_768;
pub const MAX_LOCATION_DISCOVERY_PHASE_SECONDS: u64 = 30;
pub const MAX_LOCATION_DISCOVERY_LOCATIONS: usize = 64;
pub const MAX_LOCATION_DISCOVERY_CANDIDATES: usize = 128;
pub const MAX_EXE_INSTALL_CAPTURE_SOURCE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_EXE_INSTALL_CAPTURE_REQUEST_BYTES: u64 = 128 * 1024;
pub const COMPILED_CURRENT_USER_EXE_INSTALL_CAPTURE_SCHEMA: &str =
    "aiw.dev/compiled-exe-install-capture/v0alpha2";
pub const CURRENT_USER_EXE_INSTALL_CAPTURE_REQUEST_SCHEMA: &str =
    "aiw.dev/exe-install-capture-request/v0alpha2";
pub const CURRENT_USER_EXE_INSTALL_CAPTURE_OBSERVATION_SCHEMA: &str =
    "aiw.dev/exe-install-capture-observation/v0alpha2";

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum ExeInstallCaptureScope {
    #[default]
    MachineProgramFiles,
    CurrentUserLocalAppDataPrograms,
    MachineProgramFilesX86,
    CurrentUserLocalAppDataProgramsMixedPe,
    MachineProgramFilesDiscovery,
}
impl ExeInstallCaptureScope {
    fn is_machine(&self) -> bool {
        *self == Self::MachineProgramFiles
    }
    pub fn is_current_user(self) -> bool {
        matches!(
            self,
            Self::CurrentUserLocalAppDataPrograms | Self::CurrentUserLocalAppDataProgramsMixedPe
        )
    }
    pub fn is_machine_x86(self) -> bool {
        self == Self::MachineProgramFilesX86
    }
    pub fn is_current_user_mixed_pe(self) -> bool {
        self == Self::CurrentUserLocalAppDataProgramsMixedPe
    }
    pub fn allows_mixed_pe(self) -> bool {
        self.is_machine_x86() || self.is_current_user_mixed_pe() || self.is_location_discovery()
    }
    pub fn supports_installed_operator(self) -> bool {
        matches!(
            self,
            Self::MachineProgramFiles
                | Self::MachineProgramFilesX86
                | Self::CurrentUserLocalAppDataPrograms
                | Self::CurrentUserLocalAppDataProgramsMixedPe
        )
    }
    pub fn is_location_discovery(self) -> bool {
        self == Self::MachineProgramFilesDiscovery
    }
    /// Presentation hint only. Guest must derive the current-user anchor
    /// from the actual measured user context, not from this string.
    pub fn root_anchor_hint(self) -> &'static str {
        match self {
            Self::MachineProgramFiles => r"C:\Program Files",
            Self::MachineProgramFilesX86 => r"C:\Program Files (x86)",
            Self::MachineProgramFilesDiscovery => r"C:\Program Files and C:\Program Files (x86)",
            Self::CurrentUserLocalAppDataPrograms
            | Self::CurrentUserLocalAppDataProgramsMixedPe => {
                r"C:\Users\AiwStandardUser\AppData\Local\Programs"
            }
        }
    }
    fn compiled_schema(self) -> &'static str {
        match self {
            Self::MachineProgramFiles => COMPILED_EXE_INSTALL_CAPTURE_SCHEMA,
            Self::MachineProgramFilesDiscovery => COMPILED_EXE_INSTALL_LOCATION_DISCOVERY_SCHEMA,
            Self::MachineProgramFilesX86 | Self::CurrentUserLocalAppDataProgramsMixedPe => {
                COMPILED_MACHINE_X86_EXE_INSTALL_CAPTURE_SCHEMA
            }
            Self::CurrentUserLocalAppDataPrograms => {
                COMPILED_CURRENT_USER_EXE_INSTALL_CAPTURE_SCHEMA
            }
        }
    }
    fn request_schema(self) -> &'static str {
        match self {
            Self::MachineProgramFiles => EXE_INSTALL_CAPTURE_REQUEST_SCHEMA,
            Self::MachineProgramFilesDiscovery => EXE_INSTALL_LOCATION_DISCOVERY_REQUEST_SCHEMA,
            Self::MachineProgramFilesX86 | Self::CurrentUserLocalAppDataProgramsMixedPe => {
                MACHINE_X86_EXE_INSTALL_CAPTURE_REQUEST_SCHEMA
            }
            Self::CurrentUserLocalAppDataPrograms => {
                CURRENT_USER_EXE_INSTALL_CAPTURE_REQUEST_SCHEMA
            }
        }
    }
    fn observation_schema(self) -> &'static str {
        match self {
            Self::MachineProgramFiles => EXE_INSTALL_CAPTURE_OBSERVATION_SCHEMA,
            Self::MachineProgramFilesDiscovery => EXE_INSTALL_LOCATION_DISCOVERY_OBSERVATION_SCHEMA,
            Self::MachineProgramFilesX86 | Self::CurrentUserLocalAppDataProgramsMixedPe => {
                MACHINE_X86_EXE_INSTALL_CAPTURE_OBSERVATION_SCHEMA
            }
            Self::CurrentUserLocalAppDataPrograms => {
                CURRENT_USER_EXE_INSTALL_CAPTURE_OBSERVATION_SCHEMA
            }
        }
    }
}

fn hash_ok(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}
fn id_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn arguments_ok(arguments: &[String]) -> bool {
    arguments.len() <= 128
        && arguments
            .iter()
            .all(|a| !a.chars().any(char::is_control) && a.len() <= 4096)
        && arguments
            .iter()
            .map(|a| a.encode_utf16().count() + 3)
            .sum::<usize>()
            <= 16000
}
pub(crate) fn authentication_id_ok(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && value != "0000000000000000"
}
pub(crate) fn account_cleanup_passed(cleanup: &AssessmentAccountCleanup) -> bool {
    cleanup.environment_destroyed == Some(true)
        && cleanup.profile_unloaded == Some(true)
        && cleanup.account_deleted == Some(true)
        && cleanup.errors.is_empty()
}
fn root_ok(root: &str) -> bool {
    !root.contains('/')
        && crate::assessment::safe_assessment_relative_path(&root.replace('\\', "/"))
}
fn canonical_hash<T: Serialize>(item: &T, field: &str) -> Result<String, String> {
    let mut value = serde_json::to_value(item).map_err(|e| e.to_string())?;
    value[field] = serde_json::Value::String(String::new());
    let bytes = aiw_evidence::canonical_json_bytes(&value).map_err(|e| e.to_string())?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledExeInstallCapture {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "ExeInstallCaptureScope::is_machine")]
    pub scope: ExeInstallCaptureScope,
    pub semantic_sha256: String,
    pub scenario_id: String,
    pub installer_sha256: String,
    pub installer_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer_architecture: Option<ApplicationArchitecture>,
    pub arguments: Vec<String>,
    pub root_relative_path: String,
    pub timeout_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<InstalledExeOperatorContract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installation_state_scope: Option<aiw_schema::OperatorStateScope>,
}

impl CompiledExeInstallCapture {
    pub fn installer_execution_architecture(&self) -> ApplicationArchitecture {
        self.installer_architecture
            .unwrap_or(ApplicationArchitecture::X64)
    }
    pub fn is_installed_operator(&self) -> bool {
        self.operator.is_some()
    }
    pub fn is_current_user_installed_operator(&self) -> bool {
        self.is_installed_operator() && self.scope.is_current_user()
    }
    pub fn is_machine_mixed_installed_operator(&self) -> bool {
        self.is_installed_operator() && self.scope.is_machine_x86()
    }
    pub fn is_current_user_mixed_installed_operator(&self) -> bool {
        self.is_installed_operator() && self.scope.is_current_user_mixed_pe()
    }
    pub fn compiled_schema(&self) -> &'static str {
        if self.is_current_user_mixed_installed_operator() {
            COMPILED_CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_SCHEMA
        } else if self.is_machine_mixed_installed_operator() {
            COMPILED_MACHINE_MIXED_INSTALLED_EXE_OPERATOR_SCHEMA
        } else if self.is_current_user_installed_operator() {
            COMPILED_CURRENT_USER_INSTALLED_EXE_OPERATOR_SCHEMA
        } else if self.is_installed_operator() {
            COMPILED_INSTALLED_EXE_OPERATOR_SCHEMA
        } else {
            self.scope.compiled_schema()
        }
    }
    fn request_schema(&self) -> &'static str {
        if self.is_current_user_mixed_installed_operator() {
            CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA
        } else if self.is_machine_mixed_installed_operator() {
            MACHINE_MIXED_INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA
        } else if self.is_current_user_installed_operator() {
            CURRENT_USER_INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA
        } else if self.is_installed_operator() {
            INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA
        } else {
            self.scope.request_schema()
        }
    }
    fn observation_schema(&self) -> &'static str {
        if self.is_current_user_mixed_installed_operator() {
            CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA
        } else if self.is_machine_mixed_installed_operator() {
            MACHINE_MIXED_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA
        } else if self.is_current_user_installed_operator() {
            CURRENT_USER_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA
        } else if self.is_installed_operator() {
            INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA
        } else {
            self.scope.observation_schema()
        }
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != self.compiled_schema()
            || !id_ok(&self.scenario_id)
            || !hash_ok(&self.installer_sha256)
            || !(1..=MAX_EXE_INSTALL_CAPTURE_SOURCE_BYTES).contains(&self.installer_size_bytes)
            || (if self.scope.allows_mixed_pe() {
                !matches!(
                    self.installer_architecture,
                    Some(ApplicationArchitecture::X86 | ApplicationArchitecture::X64)
                ) || (self.operator.is_some() && !self.scope.supports_installed_operator())
            } else {
                self.installer_architecture.is_some()
            })
            || !arguments_ok(&self.arguments)
            || (if self.scope.is_location_discovery() {
                !self.root_relative_path.is_empty()
            } else {
                !root_ok(&self.root_relative_path)
            })
            || !(30..=600).contains(&self.timeout_seconds)
            || !hash_ok(&self.semantic_sha256)
            || self.operator.as_ref().is_some_and(|contract| {
                !contract.valid_for_scope(&self.root_relative_path, self.scope)
            })
            || self.installation_state_scope.as_ref().is_some_and(|state| {
                !self.scope.is_current_user_mixed_pe()
                    || self.operator.is_some()
                    || !valid_installation_state_scope(state, &self.root_relative_path)
            })
            || canonical_hash(self, "semanticSha256")? != self.semantic_sha256
        {
            return Err("EXE installer capture has invalid or changed reviewed semantics".into());
        }
        if self.scope.is_current_user() {
            let command_line = aiw_windows_command_line::join_arguments(
                std::iter::once(EXE_INSTALL_CAPTURE_LOCAL_INSTALLER_PATH)
                    .chain(self.arguments.iter().map(String::as_str)),
            );
            if command_line.encode_utf16().count() + 1
                > aiw_windows_command_line::MAX_CREATE_PROCESS_WITH_LOGON_COMMAND_LINE_UNITS
            {
                return Err("Current-user installer arguments exceed the CreateProcessWithLogonW command-line limit (1024 UTF-16 units including terminator).".into());
            }
        }
        Ok(())
    }
}

/// Refuse overlapping reviewed payload and diagnostic filesystem subtrees.
fn valid_installation_state_scope(
    state: &aiw_schema::OperatorStateScope,
    capture_root: &str,
) -> bool {
    if !state.valid() {
        return false;
    }
    if let Some(file) = &state.filesystem
        && file.root == aiw_schema::OperatorStateFileRoot::LocalAppData
    {
        let observed = file.relative_path.to_ascii_lowercase();
        let captured = format!("Programs\\{capture_root}").to_ascii_lowercase();
        let overlaps = |a: &str, b: &str| {
            a == b || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('\\'))
        };
        if overlaps(&observed, &captured) || overlaps(&captured, &observed) {
            return false;
        }
    }
    true
}

/// Compile only an explicitly selected EXE installer operation. The existing
/// standalone-EXE and MSI compilers are unchanged and cannot consume this plan.
pub fn compile_exe_install_capture(
    project: &Project,
    scenario_id: &str,
    installer_size_bytes: u64,
    root_relative_path: &str,
    timeout_seconds: u32,
) -> Result<CompiledExeInstallCapture, String> {
    compile_exe_install_capture_with_scope(
        project,
        scenario_id,
        installer_size_bytes,
        root_relative_path,
        timeout_seconds,
        ExeInstallCaptureScope::MachineProgramFiles,
    )
}

/// Discovery installs once under an explicit reviewed machine scope, but has
/// no caller-selected filesystem destination or capture authority.
pub fn compile_exe_install_location_discovery(
    project: &Project,
    scenario_id: &str,
    installer_size_bytes: u64,
    timeout_seconds: u32,
) -> Result<CompiledExeInstallCapture, String> {
    compile_exe_install_capture_with_scope(
        project,
        scenario_id,
        installer_size_bytes,
        "",
        timeout_seconds,
        ExeInstallCaptureScope::MachineProgramFilesDiscovery,
    )
}

/// Current-user capture has the same source/argument contract and a distinct
/// closed scope commitment, never an arbitrary alternate directory.
pub fn compile_exe_install_capture_with_scope(
    project: &Project,
    scenario_id: &str,
    installer_size_bytes: u64,
    root_relative_path: &str,
    timeout_seconds: u32,
    scope: ExeInstallCaptureScope,
) -> Result<CompiledExeInstallCapture, String> {
    compile_exe_install_capture_operation(
        project,
        scenario_id,
        installer_size_bytes,
        root_relative_path,
        timeout_seconds,
        scope,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn compile_exe_install_capture_operation(
    project: &Project,
    scenario_id: &str,
    installer_size_bytes: u64,
    root_relative_path: &str,
    timeout_seconds: u32,
    scope: ExeInstallCaptureScope,
    operator: Option<InstalledExeOperatorContract>,
) -> Result<CompiledExeInstallCapture, String> {
    compile_exe_install_capture_with_state(
        project,
        scenario_id,
        installer_size_bytes,
        root_relative_path,
        timeout_seconds,
        scope,
        operator,
        None,
    )
}

/// Optional state scope is an exact reviewed capture parameter bound by the semantic hash.
#[allow(clippy::too_many_arguments)]
pub fn compile_exe_install_capture_with_state(
    project: &Project,
    scenario_id: &str,
    installer_size_bytes: u64,
    root_relative_path: &str,
    timeout_seconds: u32,
    scope: ExeInstallCaptureScope,
    operator: Option<InstalledExeOperatorContract>,
    installation_state_scope: Option<aiw_schema::OperatorStateScope>,
) -> Result<CompiledExeInstallCapture, String> {
    if !aiw_schema::validate_project_for_planning(project).is_empty() {
        return Err("EXE installer capture project is invalid".into());
    }
    let ApplicationSource::Exe(source) = &project.application else {
        return Err("Choose an EXE installer.".into());
    };
    let intent = &project.isolation_intent;
    let [provider] = project.execution_providers.as_slice() else {
        return Err("Choose one Windows Sandbox provider.".into());
    };
    let ExecutionProvider::WindowsSandbox(provider) = provider else {
        return Err("Choose Windows Sandbox.".into());
    };
    let [candidate] = project.candidates.as_slice() else {
        return Err("Choose one Windows Sandbox candidate.".into());
    };
    let [scenario] = project.scenarios.as_slice() else {
        return Err("Choose one reviewed install scenario.".into());
    };
    if source.path != "payload.exe"
        || (if scope.allows_mixed_pe() {
            !matches!(
                source.architecture,
                ApplicationArchitecture::X86 | ApplicationArchitecture::X64
            ) || (operator.is_some() && !scope.supports_installed_operator())
        } else {
            source.architecture != ApplicationArchitecture::X64
        })
        || source.expected_signer.is_some()
        || source.may_reboot
        || source.update_uninstall.is_some()
        || !source.entry_points.is_empty()
        || !arguments_ok(&source.silent_arguments)
        || intent.runtime_boundary != RuntimeBoundary::WindowsSandbox
        || intent.network != NetworkIntent::Blocked
        || intent.allow_clipboard
        || intent.allow_host_file_access
        || intent.allow_host_registry_access
        || !project.extensions.is_empty()
        || !project.secrets.is_empty()
        || project.analyst.is_some()
        || !candidate.extensions.is_empty()
        || candidate.experimental
        || !matches!(&candidate.config,CandidateConfiguration::WindowsSandbox{provider_id,network:NetworkIntent::Blocked} if provider_id==&provider.id)
        || scenario.id != scenario_id
        || match &operator {
            None => !matches!(scenario.steps.as_slice(), [ScenarioStep::Install]),
            Some(contract) => !matches!(scenario.steps.as_slice(),
                [ScenarioStep::Install, ScenarioStep::OperatorCheckpoint { prompt }]
                if prompt == &contract.task),
        }
    {
        return Err("EXE installer preparation requires one reviewed offline Sandbox installation, explicit arguments and only the requested installed-operator checkpoint, with no reboot, installer entry point or extra authority.".into());
    }
    let mut result = CompiledExeInstallCapture {
        schema_version: if operator.is_some() && scope.is_current_user_mixed_pe() {
            COMPILED_CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_SCHEMA
        } else if operator.is_some() && scope.is_machine_x86() {
            COMPILED_MACHINE_MIXED_INSTALLED_EXE_OPERATOR_SCHEMA
        } else if operator.is_some() && scope.is_current_user() {
            COMPILED_CURRENT_USER_INSTALLED_EXE_OPERATOR_SCHEMA
        } else if operator.is_some() {
            COMPILED_INSTALLED_EXE_OPERATOR_SCHEMA
        } else {
            scope.compiled_schema()
        }
        .into(),
        scope,
        semantic_sha256: String::new(),
        scenario_id: scenario_id.into(),
        installer_sha256: source.sha256.clone(),
        installer_architecture: scope.allows_mixed_pe().then_some(source.architecture),
        installer_size_bytes,
        arguments: source.silent_arguments.clone(),
        root_relative_path: root_relative_path.into(),
        timeout_seconds,
        operator,
        installation_state_scope,
    };
    result.semantic_sha256 = canonical_hash(&result, "semanticSha256")?;
    result.validate()?;
    Ok(result)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExeInstallCaptureGuestRequest {
    pub schema_version: String,
    pub run_id: String,
    pub sandbox_id: String,
    pub config_sha256: String,
    pub agent_sha256: String,
    pub project_revision_sha256: String,
    pub capture: CompiledExeInstallCapture,
    pub request_sha256: String,
}
impl ExeInstallCaptureGuestRequest {
    pub fn new(
        run_id: &str,
        sandbox_id: &str,
        config_sha256: &str,
        agent_sha256: &str,
        project_revision_sha256: &str,
        capture: CompiledExeInstallCapture,
    ) -> Result<Self, String> {
        let mut result = Self {
            schema_version: capture.request_schema().into(),
            run_id: run_id.into(),
            sandbox_id: sandbox_id.into(),
            config_sha256: config_sha256.into(),
            agent_sha256: agent_sha256.into(),
            project_revision_sha256: project_revision_sha256.into(),
            capture,
            request_sha256: String::new(),
        };
        result.request_sha256 = canonical_hash(&result, "requestSha256")?;
        result.validate()?;
        Ok(result)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != self.capture.request_schema()
            || !id_ok(&self.run_id)
            || self
                .capture
                .operator
                .as_ref()
                .is_some_and(|contract| contract.source_run_id == self.run_id)
            || !crate::is_canonical_uuid(&self.sandbox_id)
            || ![
                &self.config_sha256,
                &self.agent_sha256,
                &self.project_revision_sha256,
                &self.request_sha256,
            ]
            .into_iter()
            .all(|h| hash_ok(h))
            || canonical_hash(self, "requestSha256")? != self.request_sha256
        {
            return Err("EXE installer capture request binding differs".into());
        }
        self.capture.validate()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExeInstallerProcessObservation {
    pub process_id: u32,
    pub creation_time_100ns: String,
    pub process_session_id: u32,
    pub token_session_id: u32,
    pub agent_session_id: u32,
    pub agent_user_sid: String,
    pub image_sha256: String,
    pub image_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wow64_architecture: Option<crate::operator_execution::Wow64ArchitectureObservation>,
    pub token: TokenEvidence,
}
impl ExeInstallerProcessObservation {
    /// Historical machine profile; retained API for existing callers.
    pub fn validate_for(&self, capture: &CompiledExeInstallCapture) -> Result<(), String> {
        self.validate_for_with_context(capture, None)
    }

    /// Exact interactive root token and source bytes measured on held process
    /// handle before resume; never infer descendant token coverage.
    pub fn validate_for_with_context(
        &self,
        capture: &CompiledExeInstallCapture,
        context: Option<&StandardUserRuntimeContext>,
    ) -> Result<(), String> {
        let token = &self.token;
        let genuine_high = match token.integrity.level {
            IntegrityLevel::High => {
                token.integrity.rid == 12288 && token.integrity.sid == "S-1-16-12288"
            }
            IntegrityLevel::System => {
                token.integrity.rid == 16384 && token.integrity.sid == "S-1-16-16384"
            }
            _ => false,
        };
        if self.process_id == 0
            || self.process_id != token.process_id
            || !self
                .creation_time_100ns
                .parse::<u64>()
                .ok()
                .filter(|v| *v > 0)
                .is_some_and(|v| v.to_string() == self.creation_time_100ns)
            || self.agent_session_id == 0
            || self.process_session_id != self.agent_session_id
            || self.token_session_id != self.agent_session_id
            || self.agent_user_sid.is_empty()
            || self.image_sha256 != capture.installer_sha256
            || self.image_size_bytes != capture.installer_size_bytes
            || (if capture.installer_execution_architecture() == ApplicationArchitecture::X86 {
                !self.wow64_architecture.as_ref().is_some_and(
                    crate::operator_execution::Wow64ArchitectureObservation::is_i386_on_amd64,
                )
            } else {
                self.wow64_architecture.is_some()
            })
            || token.schema_version != aiw_token::TOKEN_EVIDENCE_SCHEMA_VERSION
            || token.token_type != TokenType::Primary
            || token.impersonation_level.is_some()
            || token.is_app_container
            || token.app_container_sid.is_some()
            || !token.capabilities.is_empty()
        {
            return Err(if capture.scope.is_current_user() {
                "Installer image, exact session or ordinary root token differs."
            } else {
                "Installer image, exact session or elevated root token differs."
            }
            .into());
        }
        if capture.scope.is_current_user() {
            let context = context
                .ok_or("Current-user installer has no measured ordinary account context.")?;
            context.validate_token(token)?;
            if !crate::assessment_observation::canonical_token_sid(&self.agent_user_sid)
                || self.agent_user_sid == context.user_sid
            {
                return Err(
                    "Current-user installer must use its distinct measured guest account.".into(),
                );
            }
        } else if context.is_some()
            || self.agent_user_sid != token.user_sid
            || !token.is_elevated
            || token.elevation_type == ElevationType::Limited
            || !genuine_high
        {
            return Err("Installer image, exact session or elevated root token differs.".into());
        }
        Ok(())
    }
}

/// Guest observed an x64 PE executable in the newly captured directory; the
/// host verifies the exact hash and manifest member, never assumes it launches.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstalledExeCandidate {
    pub relative_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub architecture: ApplicationArchitecture,
}

/// Validate a bounded complete source-neutral roster of measured x64 PE
/// candidates against the exact captured archive manifest. Native guest still
/// measures headers and holds files; host independently verifies ZIP bytes.
pub fn validate_installed_exe_candidates(
    payload: &InstalledCapturedPayload,
    candidates: &[InstalledExeCandidate],
) -> Result<(), String> {
    validate_installed_exe_candidates_for_scope(
        payload,
        candidates,
        ExeInstallCaptureScope::MachineProgramFiles,
    )
}

/// Capture scope never infers the payload architecture from the installer.
pub fn validate_installed_exe_candidates_for_scope(
    payload: &InstalledCapturedPayload,
    candidates: &[InstalledExeCandidate],
    scope: ExeInstallCaptureScope,
) -> Result<(), String> {
    if candidates.is_empty() || candidates.len() > crate::MAX_INSTALLED_CAPTURE_ENTRIES {
        return Err("Captured executable candidate count differs.".into());
    }
    let mut previous: Option<&str> = None;
    for candidate in candidates {
        if previous.is_some_and(|p| p >= candidate.relative_path.as_str())
            || !crate::assessment::safe_assessment_relative_path(&candidate.relative_path)
            || !candidate
                .relative_path
                .to_ascii_lowercase()
                .ends_with(".exe")
            || !hash_ok(&candidate.sha256)
            || candidate.size_bytes == 0
            || !(candidate.architecture == ApplicationArchitecture::X64
                || (scope.allows_mixed_pe()
                    && candidate.architecture == ApplicationArchitecture::X86))
            || !payload.manifest.entries.iter().any(|entry| {
                entry.relative_path == candidate.relative_path
                    && entry.kind == PortableContentEntryKind::File
                    && entry.size_bytes == candidate.size_bytes
                    && entry.sha256.as_deref() == Some(candidate.sha256.as_str())
            })
        {
            return Err(
                "Candidate roster is unsorted, malformed or differs from captured bytes.".into(),
            );
        }
        previous = Some(&candidate.relative_path);
    }
    Ok(())
}

/// Fixed independent Windows anchors, not caller-selected directories.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum InstalledLocationAnchor {
    ProgramFiles,
    ProgramFilesX86,
}
impl InstalledLocationAnchor {
    pub fn guest_path(self) -> &'static str {
        match self {
            Self::ProgramFiles => r"C:\Program Files",
            Self::ProgramFilesX86 => r"C:\Program Files (x86)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiscoveredInstallLocation {
    pub root_relative_path: String,
    pub absence_confirmed: bool,
    pub candidate_scan_complete: bool,
    pub candidates: Vec<InstalledExeCandidate>,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstalledLocationRootObservation {
    pub anchor: InstalledLocationAnchor,
    pub pre_scan_complete: bool,
    pub post_scan_complete: bool,
    pub locations: Vec<DiscoveredInstallLocation>,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallerLocationDiscovery {
    pub roots: Vec<InstalledLocationRootObservation>,
    pub locations_complete: bool,
}

fn discovery_diagnostic_ok(value: Option<&str>) -> bool {
    value.is_none_or(|text| !text.trim().is_empty() && text.len() <= 1024)
}

impl InstallerLocationDiscovery {
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.roots.as_slice(), [first, second]
            if first.anchor == InstalledLocationAnchor::ProgramFiles
            && second.anchor == InstalledLocationAnchor::ProgramFilesX86)
        {
            return Err("Location discovery must retain both fixed anchors in order.".into());
        }
        let mut locations = 0usize;
        let mut candidates = 0usize;
        for root in &self.roots {
            if !discovery_diagnostic_ok(root.diagnostic.as_deref())
                || ((!root.pre_scan_complete || !root.post_scan_complete)
                    && (root.diagnostic.is_none() || self.locations_complete))
            {
                return Err("Incomplete location discovery requires a bounded diagnostic.".into());
            }
            let mut previous: Option<&str> = None;
            let mut paths = Vec::<String>::new();
            for location in &root.locations {
                locations += 1;
                candidates += location.candidates.len();
                if locations > MAX_LOCATION_DISCOVERY_LOCATIONS
                    || candidates > MAX_LOCATION_DISCOVERY_CANDIDATES
                    || !root_ok(&location.root_relative_path)
                    || location.root_relative_path.split('\\').count()
                        > MAX_LOCATION_DISCOVERY_DEPTH
                    || previous.is_some_and(|prior| prior >= location.root_relative_path.as_str())
                    || !discovery_diagnostic_ok(location.diagnostic.as_deref())
                    || ((!location.absence_confirmed || !location.candidate_scan_complete)
                        && location.diagnostic.is_none())
                {
                    return Err(
                        "Discovered location is malformed, unsorted or exceeds its bounds.".into(),
                    );
                }
                let folded = location.root_relative_path.to_ascii_lowercase();
                if paths.iter().any(|path| {
                    path == &folded
                        || folded
                            .strip_prefix(path)
                            .is_some_and(|rest| rest.starts_with('\\'))
                        || path
                            .strip_prefix(&folded)
                            .is_some_and(|rest| rest.starts_with('\\'))
                }) {
                    return Err("Discovered locations contain overlapping or aliased paths.".into());
                }
                paths.push(folded);
                previous = Some(&location.root_relative_path);
                let mut previous_candidate: Option<&str> = None;
                let mut candidate_names = std::collections::BTreeSet::new();
                for candidate in &location.candidates {
                    if previous_candidate
                        .is_some_and(|prior| prior >= candidate.relative_path.as_str())
                        || !candidate_names.insert(candidate.relative_path.to_ascii_lowercase())
                        || !crate::assessment::safe_assessment_relative_path(
                            &candidate.relative_path,
                        )
                        || !candidate
                            .relative_path
                            .to_ascii_lowercase()
                            .ends_with(".exe")
                        || !hash_ok(&candidate.sha256)
                        || !(1..=MAX_EXE_INSTALL_CAPTURE_SOURCE_BYTES)
                            .contains(&candidate.size_bytes)
                        || !matches!(
                            candidate.architecture,
                            ApplicationArchitecture::X64 | ApplicationArchitecture::X86
                        )
                    {
                        return Err(
                            "Discovered executable metadata is malformed or aliased.".into()
                        );
                    }
                    previous_candidate = Some(&candidate.relative_path);
                }
            }
        }
        Ok(())
    }

    /// A complete independently confirmed location can seed a different fresh
    /// known-root capture review. Incomplete unrelated branches do not negate
    /// the exact location proof; the wider search remains explicitly partial.
    pub fn capture_scope_for_location(
        &self,
        anchor: InstalledLocationAnchor,
        relative_path: &str,
        installer_architecture: ApplicationArchitecture,
    ) -> Result<ExeInstallCaptureScope, String> {
        self.validate()?;
        let location = self
            .roots
            .iter()
            .find(|root| root.anchor == anchor)
            .and_then(|root| {
                root.locations.iter().find(|location| {
                    location.root_relative_path == relative_path
                        && location.absence_confirmed
                        && location.candidate_scan_complete
                })
            })
            .filter(|location| !location.candidates.is_empty())
            .ok_or("Choose a complete, exactly measured newly discovered location.")?;
        match anchor {
            InstalledLocationAnchor::ProgramFilesX86
                if matches!(installer_architecture, ApplicationArchitecture::X86 | ApplicationArchitecture::X64) =>
                Ok(ExeInstallCaptureScope::MachineProgramFilesX86),
            InstalledLocationAnchor::ProgramFiles
                if installer_architecture == ApplicationArchitecture::X64
                    && location.candidates.iter().any(|candidate| candidate.architecture == ApplicationArchitecture::X64) =>
                Ok(ExeInstallCaptureScope::MachineProgramFiles),
            _ => Err("The existing known-root capture route does not support this installer/location architecture combination.".into()),
        }
    }
}

/// A fresh installed-context test, never authority to run the prior ZIP.
/// All source receipt identities and the selected measured candidate are
/// carried from the independently verified prior capture by the host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstalledExeOperatorContract {
    pub source_run_id: String,
    pub source_receipt_sha256: String,
    pub source_evidence_root_hash: String,
    pub source_guest_agent_sha256: String,
    pub selected: InstalledExeCandidate,
    pub task: String,
    pub arguments: Vec<String>,
    pub window_wait_seconds: u32,
    pub operator_session_seconds: u32,
}

impl InstalledExeOperatorContract {
    pub fn valid_for_root(&self, root_relative_path: &str) -> bool {
        self.valid_for_scope(
            root_relative_path,
            ExeInstallCaptureScope::MachineProgramFiles,
        )
    }
    pub fn valid_for_scope(&self, root_relative_path: &str, scope: ExeInstallCaptureScope) -> bool {
        let selected = &self.selected;
        if !scope.supports_installed_operator()
            || !root_ok(root_relative_path)
            || !id_ok(&self.source_run_id)
            || !hash_ok(&self.source_receipt_sha256)
            || !hash_ok(&self.source_evidence_root_hash)
            || !hash_ok(&self.source_guest_agent_sha256)
            || !crate::assessment::safe_assessment_relative_path(&selected.relative_path)
            || !selected
                .relative_path
                .to_ascii_lowercase()
                .ends_with(".exe")
            || !hash_ok(&selected.sha256)
            || selected.size_bytes == 0
            || selected.size_bytes > crate::MAX_INSTALLED_CAPTURE_BYTES
            || !(selected.architecture == ApplicationArchitecture::X64
                || (scope.allows_mixed_pe()
                    && selected.architecture == ApplicationArchitecture::X86))
            || self.task.trim().is_empty()
            || self.task.trim() != self.task
            || self.task.len() > 512
            || self.task.chars().any(char::is_control)
            || !arguments_ok(&self.arguments)
            || !(1..=60).contains(&self.window_wait_seconds)
            || !(30..=600).contains(&self.operator_session_seconds)
        {
            return false;
        }
        let path = format!(
            r"{}\{}\{}",
            scope.root_anchor_hint(),
            root_relative_path,
            selected.relative_path.replace('/', "\\")
        );
        let command_line = aiw_windows_command_line::join_arguments(
            std::iter::once(path.as_str()).chain(self.arguments.iter().map(String::as_str)),
        );
        command_line.encode_utf16().count()
            < aiw_windows_command_line::MAX_CREATE_PROCESS_WITH_LOGON_COMMAND_LINE_UNITS
    }
}

/// The separately measured ordinary app root in the fresh installed context,
/// not the elevated install root or a portable copy. Outside-job behavior and
/// task completion are not inferred from these lifecycle facts.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstalledExeOperatorObservation {
    pub selected: Option<InstalledExeCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication_id: Option<String>,
    pub standard_context: Option<StandardUserRuntimeContext>,
    pub process: Option<crate::operator_execution::OperatorProcessObservation>,
    pub window_observed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_wow64_architecture: Option<crate::operator_execution::Wow64ArchitectureObservation>,
    pub exit_code: Option<i32>,
    pub job_empty: Option<bool>,
    pub account_cleanup: AssessmentAccountCleanup,
}

impl InstalledExeOperatorObservation {
    pub fn empty() -> Self {
        Self::default()
    }
    fn passed(&self) -> bool {
        self.complete_app()
            && self.standard_context.is_some()
            && account_cleanup_passed(&self.account_cleanup)
    }
    pub(crate) fn complete_app(&self) -> bool {
        self.selected.is_some()
            && self.process.is_some()
            && self.window_observed
            && self.selected.as_ref().is_some_and(|selected| {
                if selected.architecture == ApplicationArchitecture::X86 {
                    self.process.as_ref().and_then(|process| process.wow64_architecture.as_ref())
                        .is_some_and(crate::operator_execution::Wow64ArchitectureObservation::is_i386_on_amd64)
                        && self.window_wow64_architecture.as_ref().is_some_and(crate::operator_execution::Wow64ArchitectureObservation::is_i386_on_amd64)
                } else {
                    selected.architecture == ApplicationArchitecture::X64 && self.window_wow64_architecture.is_none()
                }
            })
            && self.exit_code == Some(0)
            && self.job_empty == Some(true)
    }

    fn validate_for(
        &self,
        contract: &InstalledExeOperatorContract,
        install: &ExeInstallCaptureObservation,
    ) -> Result<(), String> {
        if self
            .selected
            .as_ref()
            .is_some_and(|selected| selected != &contract.selected || !install.complete_install())
            || self.standard_context.is_some() && self.selected.is_none()
            || ((self.window_observed || self.job_empty.is_some() || self.exit_code.is_some())
                && self.process.is_none())
            || (self.exit_code.is_some() && !self.window_observed)
        {
            return Err("installed operator stage or selected executable differs from fresh verified installation".into());
        }
        let measured_x86 = ((install.schema_version
            == MACHINE_MIXED_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA
            && install.scope.is_machine_x86())
            || (install.schema_version
                == CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA
                && install.scope.is_current_user_mixed_pe()))
            && contract.selected.architecture == ApplicationArchitecture::X86;
        if (measured_x86
            && self.window_observed
            && !self.window_wow64_architecture.as_ref().is_some_and(
                crate::operator_execution::Wow64ArchitectureObservation::is_i386_on_amd64,
            ))
            || ((!measured_x86 || !self.window_observed)
                && self.window_wow64_architecture.is_some())
        {
            return Err(
                "Installed application window architecture differs from the reviewed profile."
                    .into(),
            );
        }
        let shared_user = install.scope.is_current_user();
        if shared_user {
            if self.standard_context.is_some()
                || self.account_cleanup != AssessmentAccountCleanup::default()
                || self.authentication_id.is_some() != self.process.is_some()
                || self.authentication_id.as_ref().is_some_and(|value| {
                    !authentication_id_ok(value)
                        || Some(value) != install.installer_authentication_id.as_ref()
                })
            {
                return Err("Current-user installed application must reuse the measured installer logon and one final shared cleanup.".into());
            }
        } else if self.authentication_id.is_some() {
            return Err(
                "Machine installed operator observation does not declare a shared logon.".into(),
            );
        }
        let app_context = if shared_user {
            install.standard_context.as_ref()
        } else {
            self.standard_context.as_ref()
        };
        if let Some(context) = app_context.filter(|_| !shared_user || self.selected.is_some()) {
            context.validate()?;
            if install
                .process
                .as_ref()
                .is_none_or(|installer| installer.agent_user_sid == context.user_sid)
            {
                return Err(
                    "installed operator ordinary account is not distinct from setup agent".into(),
                );
            }
        }
        if let Some(process) = &self.process {
            let context = app_context.ok_or("installed app process lacks measured user context")?;
            let installer = install
                .process
                .as_ref()
                .ok_or("installed app process lacks measured installer session")?;
            context.validate_token(&process.token)?;
            if self.selected.is_none()
                || process.process_id == 0
                || process.token.process_id != process.process_id
                || !process
                    .creation_time_100ns
                    .parse::<u64>()
                    .ok()
                    .filter(|v| *v > 0)
                    .is_some_and(|v| v.to_string() == process.creation_time_100ns)
                || (process.process_id == installer.process_id
                    && process.creation_time_100ns == installer.creation_time_100ns)
                || process.process_session_id == 0
                || process.process_session_id != installer.agent_session_id
                || process.token_session_id != process.process_session_id
                || process.image_size_bytes != contract.selected.size_bytes
                || process.image_sha256 != contract.selected.sha256
                || process.administrator_group_present.is_some()
                || (if measured_x86 {
                    !process.wow64_architecture.as_ref().is_some_and(
                        crate::operator_execution::Wow64ArchitectureObservation::is_i386_on_amd64,
                    )
                } else {
                    process.wow64_architecture.is_some()
                })
            {
                return Err(
                    "installed ordinary root process, image, architecture, token or session differs".into(),
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExeInstallCaptureObservation {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "ExeInstallCaptureScope::is_machine")]
    pub scope: ExeInstallCaptureScope,
    pub request_sha256: String,
    pub semantic_sha256: String,
    pub source_staged: bool,
    pub root_absent_before: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer_authentication_id: Option<String>,
    pub process: Option<ExeInstallerProcessObservation>,
    pub exit_code: Option<i32>,
    pub job_empty: Option<bool>,
    pub candidate_scan_complete: bool,
    pub captured_payload: Option<InstalledCapturedPayload>,
    pub candidates: Vec<InstalledExeCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_discovery: Option<InstallerLocationDiscovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard_context: Option<StandardUserRuntimeContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_cleanup: Option<AssessmentAccountCleanup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<InstalledExeOperatorObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installation_state: Option<crate::OperatorStateObservation>,
    pub error: Option<String>,
}
impl ExeInstallCaptureObservation {
    pub fn empty(request: &ExeInstallCaptureGuestRequest) -> Self {
        Self {
            schema_version: request.capture.observation_schema().into(),
            scope: request.capture.scope,
            request_sha256: request.request_sha256.clone(),
            semantic_sha256: request.capture.semantic_sha256.clone(),
            source_staged: false,
            root_absent_before: false,
            installer_authentication_id: None,
            process: None,
            exit_code: None,
            job_empty: None,
            candidate_scan_complete: false,
            captured_payload: None,
            candidates: vec![],
            location_discovery: None,
            standard_context: None,
            account_cleanup: None,
            operator: request
                .capture
                .operator
                .as_ref()
                .map(|_| InstalledExeOperatorObservation::empty()),
            installation_state: request
                .capture
                .installation_state_scope
                .clone()
                .map(crate::OperatorStateObservation::new),
            error: None,
        }
    }
    /// Keep the established functional evidence bound. Only the optional
    /// diagnostic may be omitted when it would exceed that bound; the request
    /// still records what was reviewed and Results reports it as unavailable.
    pub fn fit_installation_state(&mut self, max_bytes: u64) -> Result<(), String> {
        if self.installation_state.is_some()
            && serde_json::to_vec(self).map_err(|e| e.to_string())?.len() as u64 + 1 > max_bytes
        {
            self.installation_state = None;
        }
        Ok(())
    }
    fn complete_install(&self) -> bool {
        self.source_staged
            && self.root_absent_before
            && self.process.is_some()
            && self.exit_code == Some(0)
            && self.job_empty == Some(true)
            && self.candidate_scan_complete
    }
    fn current_user_installed_schema_matches(&self) -> bool {
        match self.scope {
            ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms => {
                self.schema_version == CURRENT_USER_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA
            }
            ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe => {
                self.schema_version == CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA
            }
            _ => false,
        }
    }
    /// Shared measured standard-user account and logon facts, independent of
    /// successful exit or cleanup. Callers still verify receipt and request.
    pub fn current_user_same_logon_verified(&self) -> bool {
        if !self.current_user_installed_schema_matches() {
            return false;
        }
        let (Some(context), Some(installer), Some(operator)) =
            (&self.standard_context, &self.process, &self.operator)
        else {
            return false;
        };
        let Some(app) = &operator.process else {
            return false;
        };
        self.installer_authentication_id.as_ref().is_some_and(|id| {
            authentication_id_ok(id) && operator.authentication_id.as_ref() == Some(id)
        }) && context.validate_token(&installer.token).is_ok()
            && context.validate_token(&app.token).is_ok()
            && installer.agent_user_sid != context.user_sid
            && installer.agent_session_id != 0
            && installer.process_session_id == installer.agent_session_id
            && installer.token_session_id == installer.agent_session_id
            && app.process_session_id == installer.agent_session_id
            && app.token_session_id == installer.agent_session_id
    }
    pub fn has_captured_archive(&self) -> bool {
        self.passed() && self.captured_payload.is_some()
    }
    pub fn passed(&self) -> bool {
        if self.scope.is_location_discovery() {
            return self.error.is_none()
                && self.source_staged
                && self.process.is_some()
                && self.exit_code == Some(0)
                && self.job_empty == Some(true)
                && self.location_discovery.is_some()
                && !self.root_absent_before
                && !self.candidate_scan_complete
                && self.captured_payload.is_none()
                && self.candidates.is_empty()
                && self.operator.is_none();
        }
        if let Some(operator) = &self.operator {
            return self.error.is_none()
                && self.complete_install()
                && (if self.scope.is_current_user() {
                    self.current_user_installed_schema_matches()
                        && self.standard_context.is_some()
                        && self
                            .account_cleanup
                            .as_ref()
                            .is_some_and(account_cleanup_passed)
                        && self.current_user_same_logon_verified()
                        && operator.standard_context.is_none()
                        && operator.account_cleanup == AssessmentAccountCleanup::default()
                        && operator.complete_app()
                } else {
                    ((self.scope == ExeInstallCaptureScope::MachineProgramFiles
                        && self.schema_version == INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA)
                        || (self.scope.is_machine_x86()
                            && self.schema_version
                                == MACHINE_MIXED_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA))
                        && operator.passed()
                })
                && self.captured_payload.is_none()
                && self.candidates.is_empty();
        }
        self.error.is_none()
            && self.complete_install()
            && self.captured_payload.is_some()
            && !self.candidates.is_empty()
            && (!self.scope.is_current_user()
                || (self.standard_context.is_some()
                    && self
                        .account_cleanup
                        .as_ref()
                        .is_some_and(account_cleanup_passed)))
    }
    pub fn validate_for(&self, request: &ExeInstallCaptureGuestRequest) -> Result<(), String> {
        request.validate()?;
        if self.schema_version != request.capture.observation_schema()
            || self.scope != request.capture.scope
            || (!self.scope.is_current_user()
                && (self.standard_context.is_some() || self.account_cleanup.is_some()))
            || (if request.capture.is_current_user_installed_operator() {
                self.installer_authentication_id.is_some() != self.process.is_some()
                    || self
                        .installer_authentication_id
                        .as_deref()
                        .is_some_and(|id| !authentication_id_ok(id))
            } else {
                self.installer_authentication_id.is_some()
            })
            || self.request_sha256 != request.request_sha256
            || self.semantic_sha256 != request.capture.semantic_sha256
            || self
                .error
                .as_ref()
                .is_some_and(|e| e.trim().is_empty() || e.len() > 4096)
        {
            return Err("EXE installer capture observation binding differs".into());
        }
        match (
            &request.capture.installation_state_scope,
            &self.installation_state,
        ) {
            (Some(scope), Some(state)) => {
                state.validate(scope)?;
                if (state.before.is_some()
                    && (self.standard_context.is_none() || !self.source_staged))
                    || (self.process.is_some() && state.before.is_none())
                    || (state.after.is_some()
                        && (self.process.is_none()
                            || self.exit_code != Some(0)
                            || self.job_empty != Some(true)))
                {
                    return Err(
                        "Installation state phases differ from measured installer lifecycle."
                            .into(),
                    );
                }
            }
            // An opted-in scope with no observation is explicitly unavailable.
            // The optional diagnostic must never invalidate an otherwise valid
            // near-limit capture solely by expanding its evidence size.
            (_, None) => {}
            (None, Some(_)) => return Err("Installation state differs from reviewed scope.".into()),
        }
        if let Some(context) = &self.standard_context {
            context.validate()?;
        }
        if let Some(process) = &self.process {
            if !self.source_staged
                || (!self.scope.is_location_discovery() && !self.root_absent_before)
            {
                return Err("Installer launched before source or new root verification.".into());
            }
            process.validate_for_with_context(&request.capture, self.standard_context.as_ref())?;
        } else if self.exit_code.is_some() || self.job_empty.is_some() {
            return Err("Installer exit/job observation lacks exact process identity.".into());
        }
        if self.scope.is_location_discovery() {
            if self.root_absent_before
                || self.candidate_scan_complete
                || self.captured_payload.is_some()
                || !self.candidates.is_empty()
                || self.operator.is_some()
                || (self.error.is_none() && !self.passed())
            {
                return Err("Location discovery cannot carry capture or operator evidence.".into());
            }
            if let Some(discovery) = &self.location_discovery {
                discovery.validate()?;
                if self.process.is_none()
                    || self.exit_code != Some(0)
                    || self.job_empty != Some(true)
                {
                    return Err(
                        "Post-install location discovery requires a settled successful installer."
                            .into(),
                    );
                }
            }
            return Ok(());
        }
        if self.location_discovery.is_some() {
            return Err(
                "Location discovery observations require the explicit discovery scope.".into(),
            );
        }
        match (&self.operator, &request.capture.operator) {
            (Some(operator), Some(contract)) => {
                operator.validate_for(contract, self)?;
                if self.captured_payload.is_some()
                    || !self.candidates.is_empty()
                    || (!self.passed() && self.error.is_none())
                {
                    return Err("installed operator assessment must retain measured facts and diagnostics only, never a capture/archive".into());
                }
                return Ok(());
            }
            (None, None) => {}
            _ => {
                return Err("installed operator observation differs from reviewed contract".into());
            }
        }
        if self.passed() {
            let payload = self
                .captured_payload
                .as_ref()
                .expect("passed requires capture");
            payload.validate().map_err(|e| e.to_string())?;
            if payload.root_relative_path != request.capture.root_relative_path
                || self.candidates.len() > crate::MAX_INSTALLED_CAPTURE_ENTRIES
            {
                return Err("Captured root or candidate count differs.".into());
            }
            validate_installed_exe_candidates_for_scope(payload, &self.candidates, self.scope)?;
        } else if self.error.is_none()
            || self.captured_payload.is_some()
            || !self.candidates.is_empty()
        {
            return Err("Incomplete installer observation must carry a diagnostic and no captured payload/candidates.".into());
        }
        Ok(())
    }
}

pub fn verify_exe_install_capture_evidence(
    bytes: &[u8],
    root: &str,
    request: &ExeInstallCaptureGuestRequest,
    result: &ExeInstallCaptureObservation,
) -> Result<(), String> {
    result.validate_for(request)?;
    let records = crate::application_token::verified_application_records(bytes, root)?;
    if records.len() != 1
        || records[0].kind != EXE_INSTALL_CAPTURE_EVENT
        || records[0].source != "aiw-guest-agent"
        || records[0].payload != serde_json::to_value(result).map_err(|e| e.to_string())?
    {
        return Err("EXE installer capture differs from receipt-bound evidence.".into());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aiw_token::IntegrityEvidence;

    pub(crate) fn fixture_project() -> Project {
        serde_json::from_value(serde_json::json!({
            "schemaVersion":aiw_schema::PROJECT_SCHEMA_VERSION,"kind":aiw_schema::PROJECT_KIND,
            "metadata":{"name":"exe-capture","displayName":"EXE capture","owner":"test"},
            "application":{"type":"exe","path":"payload.exe","sha256":"a".repeat(64),"architecture":"x64","silentArguments":["/literal","argument with spaces"]},
            "isolationIntent":{"runtimeBoundary":"windowsSandbox","network":"blocked","requireDescendantCoverage":false},
            "executionProviders":[{"type":"windowsSandbox","id":"sandbox","version":"0.8.114.0","executableSha256":"b".repeat(64)}],
            "candidates":[{"type":"isolationSession","id":"sandbox","config":{"type":"windowsSandbox","providerId":"sandbox","network":"blocked"}}],
            "scenarios":[{"id":"capture","description":"Reviewed install only","required":true,"steps":[{"type":"install"}]}]
        })).unwrap()
    }
    pub(crate) fn fixture_capture() -> CompiledExeInstallCapture {
        compile_exe_install_capture(&fixture_project(), "capture", 1024, r"Vendor\Product", 300)
            .unwrap()
    }
    pub(crate) fn fixture_installed_operator() -> CompiledExeInstallCapture {
        let mut project = fixture_project();
        let contract = InstalledExeOperatorContract {
            source_run_id: "prior-capture".into(),
            source_receipt_sha256: "1".repeat(64),
            source_evidence_root_hash: "2".repeat(64),
            source_guest_agent_sha256: "3".repeat(64),
            selected: InstalledExeCandidate {
                relative_path: "bin/tool.exe".into(),
                sha256: "e".repeat(64),
                size_bytes: 123,
                architecture: ApplicationArchitecture::X64,
            },
            task: "Open and naturally close the existing installed app".into(),
            arguments: vec!["--literal".into(), "argument with space".into()],
            window_wait_seconds: 30,
            operator_session_seconds: 120,
        };
        project.scenarios[0]
            .steps
            .push(ScenarioStep::OperatorCheckpoint {
                prompt: contract.task.clone(),
            });
        compile_exe_install_capture_operation(
            &project,
            "capture",
            1024,
            r"Vendor\Product",
            300,
            ExeInstallCaptureScope::MachineProgramFiles,
            Some(contract),
        )
        .unwrap()
    }

    #[test]
    fn installed_operator_contract_binds_prior_selection_and_requires_new_machine_review() {
        let old = fixture_capture();
        let capture = fixture_installed_operator();
        assert_eq!(
            capture.schema_version,
            COMPILED_INSTALLED_EXE_OPERATOR_SCHEMA
        );
        assert_eq!(capture.installer_sha256, old.installer_sha256);
        assert_eq!(capture.arguments, old.arguments);
        assert_eq!(capture.root_relative_path, old.root_relative_path);
        assert_ne!(capture.semantic_sha256, old.semantic_sha256);
        assert!(
            serde_json::to_value(&old)
                .unwrap()
                .get("operator")
                .is_none()
        );
        let contract = capture.operator.as_ref().unwrap().clone();
        let mut project = fixture_project();
        project.scenarios[0]
            .steps
            .push(ScenarioStep::OperatorCheckpoint {
                prompt: contract.task.clone(),
            });
        assert!(
            compile_exe_install_capture(&project, "capture", 1024, r"Vendor\Product", 300).is_err()
        );
        let current_user = compile_exe_install_capture_operation(
            &project,
            "capture",
            1024,
            r"Vendor\Product",
            300,
            ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms,
            Some(contract.clone()),
        )
        .unwrap();
        assert!(current_user.is_current_user_installed_operator());
        assert_eq!(
            current_user.schema_version,
            COMPILED_CURRENT_USER_INSTALLED_EXE_OPERATOR_SCHEMA
        );
        let mixed = compile_exe_install_capture_operation(
            &project,
            "capture",
            1024,
            r"Vendor\Product",
            300,
            ExeInstallCaptureScope::MachineProgramFilesX86,
            Some(contract.clone()),
        )
        .unwrap();
        assert!(mixed.is_machine_mixed_installed_operator());
        assert_eq!(
            mixed.schema_version,
            COMPILED_MACHINE_MIXED_INSTALLED_EXE_OPERATOR_SCHEMA
        );
        let mut mislabeled = mixed.clone();
        mislabeled.schema_version = COMPILED_MACHINE_X86_EXE_INSTALL_CAPTURE_SCHEMA.into();
        mislabeled.semantic_sha256 = canonical_hash(&mislabeled, "semanticSha256").unwrap();
        assert!(mislabeled.validate().is_err());
        let user_mixed = compile_exe_install_capture_operation(
            &project,
            "capture",
            1024,
            r"Vendor\Product",
            300,
            ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe,
            Some(contract.clone()),
        )
        .unwrap();
        assert!(user_mixed.is_current_user_mixed_installed_operator());
        assert_eq!(
            user_mixed.schema_version,
            COMPILED_CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_SCHEMA
        );
        let mut mislabeled_user_mixed = user_mixed.clone();
        mislabeled_user_mixed.schema_version =
            COMPILED_CURRENT_USER_INSTALLED_EXE_OPERATOR_SCHEMA.into();
        mislabeled_user_mixed.semantic_sha256 =
            canonical_hash(&mislabeled_user_mixed, "semanticSha256").unwrap();
        assert!(mislabeled_user_mixed.validate().is_err());
        assert!(
            compile_exe_install_capture_operation(
                &project,
                "capture",
                1024,
                r"Vendor\Product",
                300,
                ExeInstallCaptureScope::MachineProgramFilesDiscovery,
                Some(contract.clone())
            )
            .is_err()
        );
        assert_ne!(current_user.semantic_sha256, capture.semantic_sha256);
        let mut wrong = current_user.clone();
        wrong.schema_version = COMPILED_INSTALLED_EXE_OPERATOR_SCHEMA.into();
        wrong.semantic_sha256 = canonical_hash(&wrong, "semanticSha256").unwrap();
        assert!(wrong.validate().is_err());
        for path in [
            "../other.exe",
            "C:/other.exe",
            "tool.dll",
            "tool.exe:ads",
            "SHORT~1.EXE",
        ] {
            let mut changed = capture.clone();
            changed.operator.as_mut().unwrap().selected.relative_path = path.into();
            changed.semantic_sha256 = canonical_hash(&changed, "semanticSha256").unwrap();
            assert!(changed.validate().is_err(), "{path}");
        }
        let mut changed = capture.clone();
        changed
            .operator
            .as_mut()
            .unwrap()
            .arguments
            .push("x".repeat(1024));
        changed.semantic_sha256 = canonical_hash(&changed, "semanticSha256").unwrap();
        assert!(changed.validate().is_err());
        let mut changed = capture.clone();
        changed.operator.as_mut().unwrap().source_receipt_sha256 = "3".repeat(64);
        assert!(changed.validate().is_err());
        let request = ExeInstallCaptureGuestRequest::new(
            "fresh-run",
            "12345678-1234-abcd-9876-1234567890ab",
            &"b".repeat(64),
            &"c".repeat(64),
            &"d".repeat(64),
            capture.clone(),
        )
        .unwrap();
        assert_eq!(
            request.schema_version,
            INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA
        );
        assert_ne!(request.agent_sha256, contract.source_guest_agent_sha256);
        assert_eq!(
            request
                .capture
                .operator
                .as_ref()
                .unwrap()
                .source_guest_agent_sha256,
            contract.source_guest_agent_sha256
        );
        assert_eq!(
            serde_json::from_value::<ExeInstallCaptureGuestRequest>(
                serde_json::to_value(&request).unwrap()
            )
            .unwrap(),
            request
        );
        assert!(
            ExeInstallCaptureGuestRequest::new(
                &contract.source_run_id,
                "12345678-1234-abcd-9876-1234567890ab",
                &"b".repeat(64),
                &"c".repeat(64),
                &"d".repeat(64),
                capture,
            )
            .is_err()
        );
    }

    #[test]
    fn installed_operator_receipt_requires_two_distinct_measured_roots_and_cleanup_without_archive()
    {
        let capture = fixture_installed_operator();
        let selected = capture.operator.as_ref().unwrap().selected.clone();
        let request = ExeInstallCaptureGuestRequest::new(
            "fresh-run",
            "12345678-1234-abcd-9876-1234567890ab",
            &"b".repeat(64),
            &"c".repeat(64),
            &"d".repeat(64),
            capture,
        )
        .unwrap();
        let mut result = ExeInstallCaptureObservation::empty(&request);
        result.error = Some("Install did not begin".into());
        result.validate_for(&request).unwrap();
        result.source_staged = true;
        result.root_absent_before = true;
        let admin = "S-1-5-21-1-2-3-1000";
        let mut token = TokenEvidence {
            schema_version: aiw_token::TOKEN_EVIDENCE_SCHEMA_VERSION.into(),
            process_id: 15,
            token_type: TokenType::Primary,
            impersonation_level: None,
            is_app_container: false,
            app_container_sid: None,
            user_sid: admin.into(),
            integrity: IntegrityEvidence {
                rid: 12288,
                sid: "S-1-16-12288".into(),
                level: IntegrityLevel::High,
            },
            elevation_type: ElevationType::Full,
            is_elevated: true,
            capabilities: vec![],
            restricted_sid_count: 0,
        };
        result.process = Some(ExeInstallerProcessObservation {
            process_id: 15,
            creation_time_100ns: "100".into(),
            process_session_id: 1,
            token_session_id: 1,
            agent_session_id: 1,
            agent_user_sid: admin.into(),
            image_sha256: request.capture.installer_sha256.clone(),
            image_size_bytes: request.capture.installer_size_bytes,
            wow64_architecture: None,
            token: token.clone(),
        });
        result.exit_code = Some(0);
        result.job_empty = Some(true);
        result.candidate_scan_complete = true;
        result.error = None;
        let user = "S-1-5-21-1-2-3-1001";
        token.process_id = 42;
        token.user_sid = user.into();
        token.integrity = IntegrityEvidence {
            rid: 8192,
            sid: "S-1-16-8192".into(),
            level: IntegrityLevel::Medium,
        };
        token.elevation_type = ElevationType::Default;
        token.is_elevated = false;
        result.operator = Some(InstalledExeOperatorObservation {
            authentication_id: None,
            selected: Some(selected.clone()),
            standard_context: Some(StandardUserRuntimeContext {
                user_sid: user.into(),
                profile_path: crate::STANDARD_USER_PROFILE_PATH.into(),
                roaming_app_data: r"C:\Users\AiwStandardUser\AppData\Roaming".into(),
                local_app_data: r"C:\Users\AiwStandardUser\AppData\Local".into(),
                administrators_enabled: false,
            }),
            process: Some(crate::operator_execution::OperatorProcessObservation {
                process_id: 42,
                creation_time_100ns: "200".into(),
                process_session_id: 1,
                token_session_id: 1,
                image_sha256: selected.sha256.clone(),
                image_size_bytes: selected.size_bytes,
                token,
                wow64_architecture: None,
                administrator_group_present: None,
            }),
            window_observed: true,
            window_wow64_architecture: None,
            exit_code: Some(0),
            job_empty: Some(true),
            account_cleanup: AssessmentAccountCleanup {
                environment_destroyed: Some(true),
                profile_unloaded: Some(true),
                account_deleted: Some(true),
                errors: vec![],
            },
        });
        assert!(result.passed());
        result.validate_for(&request).unwrap();
        assert!(result.captured_payload.is_none() && result.candidates.is_empty());
        // Each measured installer PE and selected application PE is independent.
        use crate::operator_execution::Wow64ArchitectureObservation;
        let wow64 = Wow64ArchitectureObservation {
            process_machine: 0x014c,
            native_machine: 0x8664,
        };
        assert!(
            serde_json::to_value(result.operator.as_ref().unwrap())
                .unwrap()
                .get("windowWow64Architecture")
                .is_none()
        );
        for installer_arch in [ApplicationArchitecture::X86, ApplicationArchitecture::X64] {
            for selected_arch in [ApplicationArchitecture::X86, ApplicationArchitecture::X64] {
                let mut project = fixture_project();
                let ApplicationSource::Exe(source) = &mut project.application else {
                    unreachable!()
                };
                source.architecture = installer_arch;
                let mut contract = request.capture.operator.as_ref().unwrap().clone();
                contract.selected.architecture = selected_arch;
                project.scenarios[0]
                    .steps
                    .push(ScenarioStep::OperatorCheckpoint {
                        prompt: contract.task.clone(),
                    });
                let compiled = compile_exe_install_capture_operation(
                    &project,
                    "capture",
                    1024,
                    r"Vendor\Product",
                    300,
                    ExeInstallCaptureScope::MachineProgramFilesX86,
                    Some(contract.clone()),
                )
                .unwrap();
                let mixed_request = ExeInstallCaptureGuestRequest::new(
                    "mixed-installed",
                    &request.sandbox_id,
                    &request.config_sha256,
                    &request.agent_sha256,
                    &request.project_revision_sha256,
                    compiled,
                )
                .unwrap();
                assert_eq!(
                    mixed_request.schema_version,
                    MACHINE_MIXED_INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA
                );
                let mut mixed = result.clone();
                mixed.scope = mixed_request.capture.scope;
                mixed.schema_version =
                    MACHINE_MIXED_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA.into();
                mixed.request_sha256 = mixed_request.request_sha256.clone();
                mixed.semantic_sha256 = mixed_request.capture.semantic_sha256.clone();
                mixed.process.as_mut().unwrap().wow64_architecture =
                    (installer_arch == ApplicationArchitecture::X86).then_some(wow64.clone());
                let app = mixed.operator.as_mut().unwrap();
                app.selected = Some(contract.selected);
                app.process.as_mut().unwrap().wow64_architecture =
                    (selected_arch == ApplicationArchitecture::X86).then_some(wow64.clone());
                app.window_wow64_architecture =
                    (selected_arch == ApplicationArchitecture::X86).then_some(wow64.clone());
                assert!(mixed.passed() && !mixed.has_captured_archive());
                mixed.validate_for(&mixed_request).unwrap();
                assert!(mixed.validate_for(&request).is_err());
                let mut wrong = mixed.clone();
                wrong.operator.as_mut().unwrap().window_wow64_architecture =
                    (selected_arch != ApplicationArchitecture::X86).then_some(wow64.clone());
                assert!(!wrong.passed() && wrong.validate_for(&mixed_request).is_err());
                let mut wrong = mixed.clone();
                wrong
                    .operator
                    .as_mut()
                    .unwrap()
                    .process
                    .as_mut()
                    .unwrap()
                    .wow64_architecture =
                    (selected_arch != ApplicationArchitecture::X86).then_some(wow64.clone());
                assert!(wrong.validate_for(&mixed_request).is_err());
                let mut wrong = mixed.clone();
                wrong.process.as_mut().unwrap().wow64_architecture =
                    (installer_arch != ApplicationArchitecture::X86).then_some(wow64.clone());
                assert!(wrong.validate_for(&mixed_request).is_err());
                let mut wrong = mixed.clone();
                wrong
                    .operator
                    .as_mut()
                    .unwrap()
                    .account_cleanup
                    .account_deleted = Some(false);
                assert!(!wrong.passed() && wrong.validate_for(&mixed_request).is_err());
            }
        }
        for variant in 0..7 {
            let mut wrong = result.clone();
            let app = wrong.operator.as_mut().unwrap();
            match variant {
                0 => app.selected.as_mut().unwrap().sha256 = "9".repeat(64),
                1 => app.process.as_mut().unwrap().token.is_elevated = true,
                2 => app.process.as_mut().unwrap().token_session_id = 2,
                3 => app.account_cleanup.account_deleted = None,
                4 => app.job_empty = Some(false),
                5 => {
                    app.process.as_mut().unwrap().wow64_architecture =
                        Some(crate::operator_execution::Wow64ArchitectureObservation {
                            process_machine: 0x014c,
                            native_machine: 0x8664,
                        });
                }
                _ => app.window_observed = false,
            }
            assert!(wrong.validate_for(&request).is_err(), "variant {variant}");
        }
        // V4 repeats the reviewed fresh current-user install, then uses the
        // same actual ordinary account and logon; one final cleanup on the
        // outer observation, not an independent app-account teardown.
        let contract = request.capture.operator.clone().unwrap();
        let mut project = fixture_project();
        project.scenarios[0]
            .steps
            .push(ScenarioStep::OperatorCheckpoint {
                prompt: contract.task.clone(),
            });
        let user_capture = compile_exe_install_capture_operation(
            &project,
            "capture",
            1024,
            r"Vendor\Product",
            300,
            ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms,
            Some(contract),
        )
        .unwrap();
        let user_request = ExeInstallCaptureGuestRequest::new(
            "fresh-user-operator",
            "00112233-4455-6677-8899-aabbccddeeff",
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            user_capture,
        )
        .unwrap();
        assert_eq!(
            user_request.schema_version,
            CURRENT_USER_INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA
        );
        let mut user_result = result.clone();
        let user_empty = ExeInstallCaptureObservation::empty(&user_request);
        user_result.schema_version = user_empty.schema_version;
        user_result.scope = user_empty.scope;
        user_result.request_sha256 = user_empty.request_sha256;
        user_result.semantic_sha256 = user_empty.semantic_sha256;
        let application = user_result.operator.as_mut().unwrap();
        user_result.standard_context = application.standard_context.take();
        user_result.account_cleanup = Some(std::mem::take(&mut application.account_cleanup));
        let install_token = &mut user_result.process.as_mut().unwrap().token;
        *install_token = application.process.as_ref().unwrap().token.clone();
        install_token.process_id = 15;
        user_result.installer_authentication_id = Some("0000000000000001".into());
        application.authentication_id = user_result.installer_authentication_id.clone();
        assert!(user_result.current_user_same_logon_verified());
        assert!(user_result.passed());
        user_result.validate_for(&user_request).unwrap();
        for invalid in 0..9 {
            let mut drift = user_result.clone();
            match invalid {
                0 => drift.installer_authentication_id = None,
                1 => {
                    drift.operator.as_mut().unwrap().authentication_id =
                        Some("0000000000000002".into())
                }
                2 => drift.operator.as_mut().unwrap().authentication_id = None,
                3 => {
                    drift
                        .operator
                        .as_mut()
                        .unwrap()
                        .process
                        .as_mut()
                        .unwrap()
                        .token
                        .user_sid = "S-1-5-21-1-2-3-1002".into()
                }
                4 => {
                    drift.operator.as_mut().unwrap().standard_context =
                        drift.standard_context.clone()
                }
                5 => {
                    drift.operator.as_mut().unwrap().account_cleanup =
                        drift.account_cleanup.clone().unwrap()
                }
                6 => drift.account_cleanup.as_mut().unwrap().account_deleted = None,
                7 => {
                    drift
                        .operator
                        .as_mut()
                        .unwrap()
                        .process
                        .as_mut()
                        .unwrap()
                        .wow64_architecture =
                        Some(crate::operator_execution::Wow64ArchitectureObservation {
                            process_machine: 0x014c,
                            native_machine: 0x8664,
                        })
                }
                _ => drift.process.as_mut().unwrap().token.is_elevated = true,
            }
            assert!(
                !drift.passed() || drift.validate_for(&user_request).is_err(),
                "v4 accepted invalid {invalid}"
            );
            assert!(
                drift.validate_for(&user_request).is_err(),
                "v4 accepted invalid {invalid}"
            );
        }
        // V8 combines the same-account V4 contract with independent mixed PE
        // admission and window facts. No new archive or independent app cleanup.
        for installer_arch in [ApplicationArchitecture::X86, ApplicationArchitecture::X64] {
            for selected_arch in [ApplicationArchitecture::X86, ApplicationArchitecture::X64] {
                let mut project = project.clone();
                let ApplicationSource::Exe(source) = &mut project.application else {
                    unreachable!()
                };
                source.architecture = installer_arch;
                let mut contract = user_request.capture.operator.as_ref().unwrap().clone();
                contract.selected.architecture = selected_arch;
                let compiled = compile_exe_install_capture_operation(
                    &project,
                    "capture",
                    1024,
                    r"Vendor\Product",
                    300,
                    ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe,
                    Some(contract.clone()),
                )
                .unwrap();
                let mixed_request = ExeInstallCaptureGuestRequest::new(
                    "mixed-user",
                    &user_request.sandbox_id,
                    &user_request.config_sha256,
                    &user_request.agent_sha256,
                    &user_request.project_revision_sha256,
                    compiled,
                )
                .unwrap();
                assert_eq!(
                    mixed_request.schema_version,
                    CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_REQUEST_SCHEMA
                );
                let mut mixed = user_result.clone();
                mixed.scope = mixed_request.capture.scope;
                mixed.schema_version =
                    CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_OBSERVATION_SCHEMA.into();
                mixed.request_sha256 = mixed_request.request_sha256.clone();
                mixed.semantic_sha256 = mixed_request.capture.semantic_sha256.clone();
                mixed.process.as_mut().unwrap().wow64_architecture =
                    (installer_arch == ApplicationArchitecture::X86).then_some(wow64.clone());
                let app = mixed.operator.as_mut().unwrap();
                app.selected = Some(contract.selected);
                app.process.as_mut().unwrap().wow64_architecture =
                    (selected_arch == ApplicationArchitecture::X86).then_some(wow64.clone());
                app.window_wow64_architecture =
                    (selected_arch == ApplicationArchitecture::X86).then_some(wow64.clone());
                assert!(
                    mixed.passed()
                        && mixed.current_user_same_logon_verified()
                        && !mixed.has_captured_archive()
                );
                mixed.validate_for(&mixed_request).unwrap();
                assert!(mixed.validate_for(&user_request).is_err());
                for invalid in 0..7 {
                    let mut wrong = mixed.clone();
                    match invalid {
                        0 => {
                            wrong.process.as_mut().unwrap().wow64_architecture = (installer_arch
                                != ApplicationArchitecture::X86)
                                .then_some(wow64.clone())
                        }
                        1 => {
                            wrong
                                .operator
                                .as_mut()
                                .unwrap()
                                .process
                                .as_mut()
                                .unwrap()
                                .wow64_architecture = (selected_arch
                                != ApplicationArchitecture::X86)
                                .then_some(wow64.clone())
                        }
                        2 => {
                            wrong.operator.as_mut().unwrap().window_wow64_architecture =
                                (selected_arch != ApplicationArchitecture::X86)
                                    .then_some(wow64.clone())
                        }
                        3 => {
                            wrong.operator.as_mut().unwrap().authentication_id =
                                Some("0000000000000002".into())
                        }
                        4 => {
                            wrong
                                .operator
                                .as_mut()
                                .unwrap()
                                .account_cleanup
                                .account_deleted = Some(true)
                        }
                        5 => wrong.process.as_mut().unwrap().token.is_elevated = true,
                        _ => wrong.account_cleanup.as_mut().unwrap().account_deleted = None,
                    }
                    assert!(
                        wrong.validate_for(&mixed_request).is_err(),
                        "v8 accepted invalid {invalid}"
                    );
                }
            }
        }
        let mut user_failed = user_result.clone();
        let app = user_failed.operator.as_mut().unwrap();
        app.authentication_id = None;
        app.process = None;
        app.selected = None;
        app.exit_code = None;
        app.job_empty = None;
        app.window_observed = false;
        user_failed.error = Some("Selected application not available".into());
        assert!(!user_failed.passed());
        user_failed.validate_for(&user_request).unwrap();
        // A known pre-creation platform refusal may still retain the exact
        // selected candidate and verified sole installer-account cleanup;
        // no app process, LUID, window, natural exit or job fact is invented.
        let mut refused = user_failed.clone();
        refused.operator.as_mut().unwrap().selected =
            user_result.operator.as_ref().unwrap().selected.clone();
        refused.error = Some("Primary process creation refused before a child existed".into());
        assert!(!refused.passed());
        assert!(!refused.current_user_same_logon_verified());
        refused.validate_for(&user_request).unwrap();
        let legacy_wire = serde_json::to_value(&result).unwrap();
        assert!(legacy_wire.get("installerAuthenticationId").is_none());
        assert!(legacy_wire["operator"].get("authenticationId").is_none());
        let mut failed = result.clone();
        failed.operator.as_mut().unwrap().exit_code = None;
        failed.operator.as_mut().unwrap().window_observed = false;
        failed.error = Some("No owned window".into());
        assert!(!failed.passed());
        failed.validate_for(&request).unwrap();
        let mut extra = result.clone();
        extra.candidates.push(selected);
        assert!(extra.validate_for(&request).is_err());
        let mut omitted = result.clone();
        omitted.operator = None;
        assert!(omitted.validate_for(&request).is_err());
    }
    fn request() -> ExeInstallCaptureGuestRequest {
        ExeInstallCaptureGuestRequest::new(
            "new-run",
            "12345678-1234-abcd-9876-1234567890ab",
            &"b".repeat(64),
            &"c".repeat(64),
            &"d".repeat(64),
            fixture_capture(),
        )
        .unwrap()
    }

    #[test]
    fn exe_install_capture_compiler_binds_exact_arguments_bytes_root_and_deadline() {
        let project = fixture_project();
        let capture = fixture_capture();
        assert_eq!(capture.arguments, ["/literal", "argument with spaces"]);
        assert_eq!(capture.root_relative_path, r"Vendor\Product");
        assert_eq!(capture.installer_size_bytes, 1024);
        assert_eq!(
            capture,
            serde_json::from_value::<CompiledExeInstallCapture>(
                serde_json::to_value(&capture).unwrap()
            )
            .unwrap()
        );
        for root in [
            "",
            "..",
            "Vendor\\..",
            "Vendor/Other",
            "C:\\Program Files\\Product",
            "Vendor\\",
            "Vendor:alt",
            "PROGRA~1",
            "CON",
        ] {
            assert!(
                compile_exe_install_capture(&project, "capture", 1024, root, 300).is_err(),
                "{root}"
            );
        }
        for (size, seconds) in [
            (0, 300),
            (MAX_EXE_INSTALL_CAPTURE_SOURCE_BYTES + 1, 300),
            (1024, 29),
            (1024, 601),
        ] {
            assert!(
                compile_exe_install_capture(&project, "capture", size, "Vendor", seconds).is_err()
            );
        }
        let mut changed = capture.clone();
        changed.arguments.push("/other".into());
        assert!(changed.validate().is_err());
        let mut changed = capture.clone();
        changed.root_relative_path = "Other".into();
        assert!(changed.validate().is_err());
        let mut changed = capture.clone();
        changed.timeout_seconds = 301;
        assert!(changed.validate().is_err());
        let changed =
            compile_exe_install_capture(&project, "capture", 1025, "Vendor", 300).unwrap();
        assert_ne!(capture.semantic_sha256, changed.semantic_sha256);
        let mut project = project;
        let ApplicationSource::Exe(source) = &mut project.application else {
            unreachable!()
        };
        source.silent_arguments.push("bad\0argument".into());
        assert!(compile_exe_install_capture(&project, "capture", 1024, "Vendor", 300).is_err());
        let mut project = fixture_project();
        project.scenarios[0].steps.push(ScenarioStep::Uninstall);
        assert!(compile_exe_install_capture(&project, "capture", 1024, "Vendor", 300).is_err());
        let mut project = fixture_project();
        project.isolation_intent.network = NetworkIntent::Allowed;
        assert!(compile_exe_install_capture(&project, "capture", 1024, "Vendor", 300).is_err());
        let manifest = crate::assessment::assessment_exe_manifest(
            &capture.installer_sha256,
            capture.installer_size_bytes,
        );
        assert!(
            crate::operator_session::compile_operator_session(
                &fixture_project(),
                "capture",
                &manifest
            )
            .is_err()
        );
    }

    #[test]
    fn exe_install_capture_requires_exact_fresh_process_job_and_measured_payload() {
        let request = request();
        let mut wrong = request.clone();
        wrong.capture.arguments.push("drift".into());
        assert!(wrong.validate().is_err());
        let mut result = ExeInstallCaptureObservation::empty(&request);
        assert!(result.validate_for(&request).is_err());
        result.error = Some("Installer did not start.".into());
        result.validate_for(&request).unwrap();
        result.source_staged = true;
        result.root_absent_before = true;
        result.error = None;
        result.process = Some(ExeInstallerProcessObservation {
            process_id: 15,
            creation_time_100ns: "12345".into(),
            process_session_id: 1,
            token_session_id: 1,
            agent_session_id: 1,
            agent_user_sid: "S-1-5-21-1-2-3-1000".into(),
            image_sha256: request.capture.installer_sha256.clone(),
            image_size_bytes: request.capture.installer_size_bytes,
            wow64_architecture: None,
            token: TokenEvidence {
                schema_version: aiw_token::TOKEN_EVIDENCE_SCHEMA_VERSION.into(),
                process_id: 15,
                token_type: TokenType::Primary,
                impersonation_level: None,
                is_app_container: false,
                app_container_sid: None,
                user_sid: "S-1-5-21-1-2-3-1000".into(),
                integrity: IntegrityEvidence {
                    rid: 12288,
                    sid: "S-1-16-12288".into(),
                    level: IntegrityLevel::High,
                },
                elevation_type: ElevationType::Full,
                is_elevated: true,
                capabilities: vec![],
                restricted_sid_count: 0,
            },
        });
        result.exit_code = Some(0);
        result.job_empty = Some(true);
        result.candidate_scan_complete = true;
        result.captured_payload = Some(InstalledCapturedPayload {
            root_relative_path: request.capture.root_relative_path.clone(),
            manifest: crate::assessment::assessment_exe_manifest(&"e".repeat(64), 123),
            archive_sha256: "f".repeat(64),
            archive_size_bytes: 512,
        });
        result.candidates.push(InstalledExeCandidate {
            relative_path: "payload.exe".into(),
            sha256: "e".repeat(64),
            size_bytes: 123,
            architecture: ApplicationArchitecture::X64,
        });
        assert!(result.passed());
        result.validate_for(&request).unwrap();
        // Location discovery is separately typed and does not authorize capture
        // or installed application execution even with a complete PE roster.
        let discovery =
            compile_exe_install_location_discovery(&fixture_project(), "capture", 1024, 300)
                .unwrap();
        let discovery_request = ExeInstallCaptureGuestRequest::new(
            "discovery-run",
            &request.sandbox_id,
            &request.config_sha256,
            &request.agent_sha256,
            &request.project_revision_sha256,
            discovery.clone(),
        )
        .unwrap();
        assert_eq!(
            discovery_request.schema_version,
            EXE_INSTALL_LOCATION_DISCOVERY_REQUEST_SCHEMA
        );
        assert_ne!(discovery.semantic_sha256, request.capture.semantic_sha256);
        assert!(discovery.root_relative_path.is_empty() && discovery.operator.is_none());
        assert!(
            compile_exe_install_capture_with_scope(
                &fixture_project(),
                "capture",
                1024,
                "not-allowed",
                300,
                ExeInstallCaptureScope::MachineProgramFilesDiscovery
            )
            .is_err()
        );
        let mut observed = ExeInstallCaptureObservation::empty(&discovery_request);
        observed.source_staged = true;
        observed.process = result.process.clone();
        observed.exit_code = Some(0);
        observed.job_empty = Some(true);
        assert!(observed.validate_for(&discovery_request).is_err());
        let mut location = DiscoveredInstallLocation {
            root_relative_path: r"Vendor\Product".into(),
            absence_confirmed: true,
            candidate_scan_complete: true,
            candidates: result.candidates.clone(),
            diagnostic: None,
        };
        let roots = vec![
            InstalledLocationRootObservation {
                anchor: InstalledLocationAnchor::ProgramFiles,
                pre_scan_complete: false,
                post_scan_complete: false,
                locations: vec![location.clone()],
                diagnostic: Some("An unrelated branch could not be measured.".into()),
            },
            InstalledLocationRootObservation {
                anchor: InstalledLocationAnchor::ProgramFilesX86,
                pre_scan_complete: true,
                post_scan_complete: true,
                locations: vec![],
                diagnostic: None,
            },
        ];
        let locations = InstallerLocationDiscovery {
            roots,
            locations_complete: false,
        };
        observed.location_discovery = Some(locations.clone());
        assert!(observed.passed() && !observed.has_captured_archive());
        observed.validate_for(&discovery_request).unwrap();
        assert_eq!(
            locations
                .capture_scope_for_location(
                    InstalledLocationAnchor::ProgramFiles,
                    &location.root_relative_path,
                    ApplicationArchitecture::X64
                )
                .unwrap(),
            ExeInstallCaptureScope::MachineProgramFiles
        );
        assert!(
            locations
                .capture_scope_for_location(
                    InstalledLocationAnchor::ProgramFiles,
                    &location.root_relative_path,
                    ApplicationArchitecture::X86
                )
                .is_err()
        );
        assert!(
            locations
                .capture_scope_for_location(
                    InstalledLocationAnchor::ProgramFiles,
                    "Vendor",
                    ApplicationArchitecture::X64
                )
                .is_err()
        );
        let mut incomplete = locations.clone();
        incomplete.locations_complete = true;
        assert!(incomplete.validate().is_err());
        incomplete.locations_complete = false;
        incomplete.roots[0].locations[0].absence_confirmed = false;
        incomplete.roots[0].locations[0].diagnostic = Some("Unconfirmed".into());
        incomplete.validate().unwrap();
        assert!(
            incomplete
                .capture_scope_for_location(
                    InstalledLocationAnchor::ProgramFiles,
                    &location.root_relative_path,
                    ApplicationArchitecture::X64
                )
                .is_err()
        );
        location.root_relative_path.push_str("\\bin");
        incomplete.roots[0].locations.push(location);
        assert!(incomplete.validate().is_err());
        let mut bad = observed.clone();
        bad.captured_payload = result.captured_payload.clone();
        assert!(bad.validate_for(&discovery_request).is_err());
        let mut bad = observed.clone();
        bad.job_empty = Some(false);
        assert!(bad.validate_for(&discovery_request).is_err());
        let mut bad = result.clone();
        bad.location_discovery = Some(locations);
        assert!(bad.validate_for(&request).is_err());
        // Installer architecture is explicit and independent from the payload
        // candidate. A 64-bit bootstrapper may install x86; both are measured.
        assert!(
            serde_json::to_value(&request.capture)
                .unwrap()
                .get("installerArchitecture")
                .is_none()
        );
        assert!(
            serde_json::to_value(&result.process)
                .unwrap()
                .get("wow64Architecture")
                .is_none()
        );
        for arch in [ApplicationArchitecture::X86, ApplicationArchitecture::X64] {
            let mut project = fixture_project();
            let ApplicationSource::Exe(source) = &mut project.application else {
                unreachable!()
            };
            source.architecture = arch;
            let compiled = compile_exe_install_capture_with_scope(
                &project,
                "capture",
                1024,
                r"Vendor\Product",
                300,
                ExeInstallCaptureScope::MachineProgramFilesX86,
            )
            .unwrap();
            assert_eq!(compiled.installer_execution_architecture(), arch);
            assert_eq!(
                compiled.schema_version,
                COMPILED_MACHINE_X86_EXE_INSTALL_CAPTURE_SCHEMA
            );
            assert_ne!(compiled.semantic_sha256, request.capture.semantic_sha256);
            let wire = serde_json::to_value(&compiled).unwrap();
            assert_eq!(wire["scope"], "machineProgramFilesX86");
            assert_eq!(
                wire["installerArchitecture"],
                serde_json::to_value(arch).unwrap()
            );
            let mut missing = compiled.clone();
            missing.installer_architecture = None;
            missing.semantic_sha256 = canonical_hash(&missing, "semanticSha256").unwrap();
            assert!(missing.validate().is_err());
            let mut legacy = compiled.clone();
            legacy.scope = ExeInstallCaptureScope::MachineProgramFiles;
            legacy.schema_version = COMPILED_EXE_INSTALL_CAPTURE_SCHEMA.into();
            legacy.semantic_sha256 = canonical_hash(&legacy, "semanticSha256").unwrap();
            assert!(legacy.validate().is_err());
            let new_request = ExeInstallCaptureGuestRequest::new(
                &request.run_id,
                &request.sandbox_id,
                &request.config_sha256,
                &request.agent_sha256,
                &request.project_revision_sha256,
                compiled,
            )
            .unwrap();
            assert_eq!(
                new_request.schema_version,
                MACHINE_X86_EXE_INSTALL_CAPTURE_REQUEST_SCHEMA
            );
            let mut observed = result.clone();
            observed.schema_version = MACHINE_X86_EXE_INSTALL_CAPTURE_OBSERVATION_SCHEMA.into();
            observed.scope = ExeInstallCaptureScope::MachineProgramFilesX86;
            observed.request_sha256 = new_request.request_sha256.clone();
            observed.semantic_sha256 = new_request.capture.semantic_sha256.clone();
            observed.candidates[0].architecture = ApplicationArchitecture::X86;
            let pair = crate::operator_execution::Wow64ArchitectureObservation {
                process_machine: 0x014c,
                native_machine: 0x8664,
            };
            if arch == ApplicationArchitecture::X86 {
                assert!(observed.validate_for(&new_request).is_err());
                observed.process.as_mut().unwrap().wow64_architecture = Some(pair.clone());
                observed.validate_for(&new_request).unwrap();
                let mut unsupported = observed.clone();
                unsupported.candidates[0].architecture = ApplicationArchitecture::Arm64;
                assert!(unsupported.validate_for(&new_request).is_err());
                observed
                    .process
                    .as_mut()
                    .unwrap()
                    .wow64_architecture
                    .as_mut()
                    .unwrap()
                    .native_machine = 0x014c;
                assert!(observed.validate_for(&new_request).is_err());
            } else {
                observed.validate_for(&new_request).unwrap();
                observed.process.as_mut().unwrap().wow64_architecture = Some(pair);
                assert!(observed.validate_for(&new_request).is_err());
            }
        }
        let mut log = aiw_evidence::EvidenceLog::new();
        log.append(aiw_evidence::EvidenceEvent {
            observed_utc: "2026-08-19T00:00:00Z".into(),
            kind: EXE_INSTALL_CAPTURE_EVENT.into(),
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
        verify_exe_install_capture_evidence(&bytes, &root, &request, &result).unwrap();
        assert!(
            verify_exe_install_capture_evidence(&bytes, &"0".repeat(64), &request, &result)
                .is_err()
        );
        let mut wrong = result.clone();
        wrong.process.as_mut().unwrap().image_sha256 = "9".repeat(64);
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.process.as_mut().unwrap().token_session_id = 2;
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.process.as_mut().unwrap().token.is_elevated = false;
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.root_absent_before = false;
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.job_empty = Some(false);
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.candidate_scan_complete = false;
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.candidates[0].sha256 = "9".repeat(64);
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.candidates.push(wrong.candidates[0].clone());
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.captured_payload.as_mut().unwrap().root_relative_path = "Other".into();
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.error = Some("timeout".into());
        assert!(wrong.validate_for(&request).is_err());
        let mut failed = result.clone();
        failed.error = Some("Installer exceeded deadline.".into());
        failed.exit_code = None;
        failed.candidate_scan_complete = false;
        failed.candidates.clear();
        failed.captured_payload = None;
        failed.validate_for(&request).unwrap();
        assert!(!failed.passed());
    }

    #[test]
    fn machine_exe_capture_v1_wire_shape_and_hash_remain_exact() {
        let capture = fixture_capture();
        let legacy = serde_json::json!({
            "schemaVersion":COMPILED_EXE_INSTALL_CAPTURE_SCHEMA,
            "semanticSha256":"",
            "scenarioId":"capture",
            "installerSha256":"a".repeat(64),
            "installerSizeBytes":1024,
            "arguments":["/literal","argument with spaces"],
            "rootRelativePath":r"Vendor\Product",
            "timeoutSeconds":300
        });
        assert_eq!(
            capture.semantic_sha256,
            canonical_hash(&legacy, "semanticSha256").unwrap()
        );
        let mut expected = legacy;
        expected["semanticSha256"] = serde_json::json!(capture.semantic_sha256);
        assert_eq!(serde_json::to_value(&capture).unwrap(), expected);
        assert_eq!(
            serde_json::from_value::<CompiledExeInstallCapture>(expected).unwrap(),
            capture
        );
        let request = request();
        let expected = serde_json::json!({
            "schemaVersion":EXE_INSTALL_CAPTURE_REQUEST_SCHEMA,"runId":request.run_id,"sandboxId":request.sandbox_id,
            "configSha256":request.config_sha256,"agentSha256":request.agent_sha256,"projectRevisionSha256":request.project_revision_sha256,
            "capture":capture,"requestSha256":""
        });
        assert_eq!(
            request.request_sha256,
            canonical_hash(&expected, "requestSha256").unwrap()
        );
        let mut expected = expected;
        expected["requestSha256"] = serde_json::json!(request.request_sha256);
        assert_eq!(serde_json::to_value(&request).unwrap(), expected);
        let observation = ExeInstallCaptureObservation::empty(&request);
        let expected = format!(
            r#"{{"schemaVersion":"{}","requestSha256":"{}","semanticSha256":"{}","sourceStaged":false,"rootAbsentBefore":false,"process":null,"exitCode":null,"jobEmpty":null,"candidateScanComplete":false,"capturedPayload":null,"candidates":[],"error":null}}"#,
            EXE_INSTALL_CAPTURE_OBSERVATION_SCHEMA,
            request.request_sha256,
            request.capture.semantic_sha256
        );
        assert_eq!(serde_json::to_string(&observation).unwrap(), expected);
        assert_eq!(
            serde_json::from_str::<ExeInstallCaptureObservation>(&expected).unwrap(),
            observation
        );
        assert_eq!(
            capture,
            compile_exe_install_capture_with_scope(
                &fixture_project(),
                "capture",
                1024,
                r"Vendor\Product",
                300,
                ExeInstallCaptureScope::MachineProgramFiles
            )
            .unwrap()
        );
    }

    fn current_user_request() -> ExeInstallCaptureGuestRequest {
        let capture = compile_exe_install_capture_with_scope(
            &fixture_project(),
            "capture",
            1024,
            r"Vendor\Product",
            300,
            ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms,
        )
        .unwrap();
        ExeInstallCaptureGuestRequest::new(
            "new-run",
            "12345678-1234-abcd-9876-1234567890ab",
            &"b".repeat(64),
            &"c".repeat(64),
            &"d".repeat(64),
            capture,
        )
        .unwrap()
    }

    #[test]
    fn installation_state_is_opt_in_bound_and_capture_only() {
        use aiw_schema::{OperatorStateFileRoot, OperatorStateFileScope, OperatorStateScope};
        let scope = ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe;
        let build = |selected_scope, state| {
            compile_exe_install_capture_with_state(
                &fixture_project(),
                "capture",
                1024,
                r"Vendor\Product",
                300,
                selected_scope,
                None,
                state,
            )
        };
        let old = build(scope, None).unwrap();
        assert_eq!(
            old,
            compile_exe_install_capture_with_scope(
                &fixture_project(),
                "capture",
                1024,
                r"Vendor\Product",
                300,
                scope,
            )
            .unwrap()
        );
        assert!(
            serde_json::to_value(&old)
                .unwrap()
                .get("installationStateScope")
                .is_none()
        );
        let state = OperatorStateScope {
            filesystem: Some(OperatorStateFileScope {
                root: OperatorStateFileRoot::LocalAppData,
                relative_path: r"Vendor\Settings".into(),
            }),
            registry_software_subtree: Some(r"Vendor\Settings".into()),
        };
        let opted_in = build(scope, Some(state.clone())).unwrap();
        assert_ne!(old.semantic_sha256, opted_in.semantic_sha256);
        assert_eq!(old.schema_version, opted_in.schema_version);
        let make_request = |capture| {
            ExeInstallCaptureGuestRequest::new(
                "new-run",
                "12345678-1234-abcd-9876-1234567890ab",
                &"b".repeat(64),
                &"c".repeat(64),
                &"d".repeat(64),
                capture,
            )
            .unwrap()
        };
        let old_request = make_request(old);
        let request = make_request(opted_in.clone());
        assert_ne!(old_request.request_sha256, request.request_sha256);
        let mut tampered = opted_in.clone();
        tampered.installation_state_scope = None;
        assert!(tampered.validate().is_err());
        for unsupported in [
            ExeInstallCaptureScope::MachineProgramFiles,
            ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms,
        ] {
            assert!(build(unsupported, Some(state.clone())).is_err());
        }
        for relative_path in [
            "",
            r"..\Settings",
            "Programs",
            r"PROGRAMS\Vendor",
            r"Programs\Vendor\Product",
            r"Programs\Vendor\Product\sub",
        ] {
            let mut invalid = state.clone();
            invalid.filesystem.as_mut().unwrap().relative_path = relative_path.into();
            assert!(build(scope, Some(invalid)).is_err(), "{relative_path}");
        }
        let mut incomplete = ExeInstallCaptureObservation::empty(&request);
        incomplete.error = Some("Stopped before ordinary user setup".into());
        assert!(incomplete.validate_for(&request).is_ok());
        assert!(!incomplete.passed());
        assert!(
            incomplete
                .installation_state
                .as_ref()
                .unwrap()
                .changes()
                .unwrap()
                .is_none()
        );
        assert!(
            serde_json::to_value(ExeInstallCaptureObservation::empty(&old_request))
                .unwrap()
                .get("installationState")
                .is_none()
        );
        assert!(incomplete.validate_for(&old_request).is_err());
        let diagnostic_bytes = serde_json::to_vec(&incomplete).unwrap().len() as u64 + 1;
        let mut without = incomplete.clone();
        without.installation_state = None;
        let base_bytes = serde_json::to_vec(&without).unwrap().len() as u64 + 1;
        assert!(diagnostic_bytes > base_bytes);
        incomplete.fit_installation_state(base_bytes).unwrap();
        assert_eq!(incomplete, without);
        assert!(incomplete.validate_for(&request).is_ok());
        assert!(!incomplete.passed());
    }

    #[test]
    fn current_user_exe_capture_binds_distinct_scope_and_exact_ordinary_token_cleanup() {
        let request = current_user_request();
        assert_eq!(
            request.schema_version,
            CURRENT_USER_EXE_INSTALL_CAPTURE_REQUEST_SCHEMA
        );
        assert_eq!(
            request.capture.schema_version,
            COMPILED_CURRENT_USER_EXE_INSTALL_CAPTURE_SCHEMA
        );
        assert_ne!(
            request.capture.semantic_sha256,
            fixture_capture().semantic_sha256
        );
        let wire = serde_json::to_value(&request).unwrap();
        assert_eq!(wire["capture"]["scope"], "currentUserLocalAppDataPrograms");
        assert_eq!(
            serde_json::from_value::<ExeInstallCaptureGuestRequest>(wire).unwrap(),
            request
        );
        assert_eq!(
            request.capture.scope.root_anchor_hint(),
            r"C:\Users\AiwStandardUser\AppData\Local\Programs"
        );
        for bad in [
            "",
            r"C:\Users\AiwStandardUser\AppData\Local\Programs",
            r"Vendor\..",
            r"Vendor:stream",
        ] {
            assert!(
                compile_exe_install_capture_with_scope(
                    &fixture_project(),
                    "capture",
                    1024,
                    bad,
                    300,
                    ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms
                )
                .is_err()
            );
        }
        let mut wrong = request.capture.clone();
        wrong.schema_version = COMPILED_EXE_INSTALL_CAPTURE_SCHEMA.into();
        wrong.semantic_sha256 = canonical_hash(&wrong, "semanticSha256").unwrap();
        assert!(wrong.validate().is_err());
        let mut wrong = request.clone();
        wrong.schema_version = EXE_INSTALL_CAPTURE_REQUEST_SCHEMA.into();
        wrong.request_sha256 = canonical_hash(&wrong, "requestSha256").unwrap();
        assert!(wrong.validate().is_err());
        let user = "S-1-5-21-1-2-3-1001";
        let context = StandardUserRuntimeContext {
            user_sid: user.into(),
            profile_path: crate::STANDARD_USER_PROFILE_PATH.into(),
            roaming_app_data: r"C:\Users\AiwStandardUser\AppData\Roaming".into(),
            local_app_data: r"C:\Users\AiwStandardUser\AppData\Local".into(),
            administrators_enabled: false,
        };
        let mut result = ExeInstallCaptureObservation::empty(&request);
        assert_eq!(
            result.schema_version,
            CURRENT_USER_EXE_INSTALL_CAPTURE_OBSERVATION_SCHEMA
        );
        assert_eq!(
            serde_json::to_value(&result).unwrap()["scope"],
            "currentUserLocalAppDataPrograms"
        );
        result.source_staged = true;
        result.root_absent_before = true;
        result.standard_context = Some(context.clone());
        result.process = Some(ExeInstallerProcessObservation {
            process_id: 15,
            creation_time_100ns: "12345".into(),
            process_session_id: 1,
            token_session_id: 1,
            agent_session_id: 1,
            agent_user_sid: "S-1-5-21-1-2-3-1000".into(),
            image_sha256: request.capture.installer_sha256.clone(),
            image_size_bytes: request.capture.installer_size_bytes,
            wow64_architecture: None,
            token: TokenEvidence {
                schema_version: aiw_token::TOKEN_EVIDENCE_SCHEMA_VERSION.into(),
                process_id: 15,
                token_type: TokenType::Primary,
                impersonation_level: None,
                is_app_container: false,
                app_container_sid: None,
                user_sid: user.into(),
                integrity: IntegrityEvidence {
                    rid: 8192,
                    sid: "S-1-16-8192".into(),
                    level: IntegrityLevel::Medium,
                },
                elevation_type: ElevationType::Default,
                is_elevated: false,
                capabilities: vec![],
                restricted_sid_count: 0,
            },
        });
        result.exit_code = Some(0);
        result.job_empty = Some(true);
        result.candidate_scan_complete = true;
        result.captured_payload = Some(InstalledCapturedPayload {
            root_relative_path: request.capture.root_relative_path.clone(),
            manifest: crate::assessment::assessment_exe_manifest(&"e".repeat(64), 123),
            archive_sha256: "f".repeat(64),
            archive_size_bytes: 512,
        });
        result.candidates.push(InstalledExeCandidate {
            relative_path: "payload.exe".into(),
            sha256: "e".repeat(64),
            size_bytes: 123,
            architecture: ApplicationArchitecture::X64,
        });
        assert!(!result.passed());
        assert!(result.validate_for(&request).is_err());
        result.account_cleanup = Some(AssessmentAccountCleanup {
            environment_destroyed: Some(true),
            profile_unloaded: Some(true),
            account_deleted: Some(true),
            errors: vec![],
        });
        assert!(result.passed());
        result.validate_for(&request).unwrap();
        assert!(
            serde_json::to_value(&request.capture)
                .unwrap()
                .get("installerArchitecture")
                .is_none()
        );
        for arch in [ApplicationArchitecture::X86, ApplicationArchitecture::X64] {
            let mut project = fixture_project();
            let ApplicationSource::Exe(source) = &mut project.application else {
                unreachable!()
            };
            source.architecture = arch;
            let scope = ExeInstallCaptureScope::CurrentUserLocalAppDataProgramsMixedPe;
            let compiled = compile_exe_install_capture_with_scope(
                &project,
                "capture",
                1024,
                &request.capture.root_relative_path,
                300,
                scope,
            )
            .unwrap();
            assert!(compiled.scope.is_current_user() && compiled.scope.allows_mixed_pe());
            assert!(!compiled.scope.is_machine_x86());
            assert_eq!(compiled.installer_execution_architecture(), arch);
            assert_eq!(
                compiled.schema_version,
                COMPILED_MACHINE_X86_EXE_INSTALL_CAPTURE_SCHEMA
            );
            assert_eq!(
                compiled.scope.root_anchor_hint(),
                request.capture.scope.root_anchor_hint()
            );
            assert_ne!(compiled.semantic_sha256, request.capture.semantic_sha256);
            let mut wrong = compiled.clone();
            wrong.scope = ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms;
            wrong.semantic_sha256 = canonical_hash(&wrong, "semanticSha256").unwrap();
            assert!(wrong.validate().is_err());
            let new_request = ExeInstallCaptureGuestRequest::new(
                &request.run_id,
                &request.sandbox_id,
                &request.config_sha256,
                &request.agent_sha256,
                &request.project_revision_sha256,
                compiled,
            )
            .unwrap();
            assert_eq!(
                new_request.schema_version,
                MACHINE_X86_EXE_INSTALL_CAPTURE_REQUEST_SCHEMA
            );
            let wire = serde_json::to_value(&new_request).unwrap();
            assert_eq!(
                wire["capture"]["scope"],
                "currentUserLocalAppDataProgramsMixedPe"
            );
            assert_eq!(
                wire["capture"]["installerArchitecture"],
                serde_json::to_value(arch).unwrap()
            );
            let mut observed = result.clone();
            observed.schema_version = MACHINE_X86_EXE_INSTALL_CAPTURE_OBSERVATION_SCHEMA.into();
            observed.scope = scope;
            observed.request_sha256 = new_request.request_sha256.clone();
            observed.semantic_sha256 = new_request.capture.semantic_sha256.clone();
            observed.candidates[0].architecture = ApplicationArchitecture::X86;
            let pair = crate::operator_execution::Wow64ArchitectureObservation {
                process_machine: 0x014c,
                native_machine: 0x8664,
            };
            if arch == ApplicationArchitecture::X86 {
                assert!(observed.validate_for(&new_request).is_err());
                observed.process.as_mut().unwrap().wow64_architecture = Some(pair.clone());
            }
            observed.validate_for(&new_request).unwrap();
            assert!(observed.validate_for(&request).is_err());
            // Opt-in diagnostic is independently reviewed and never gates the
            // unchanged proven capture. Reuse a real-shaped positive prefix.
            let state_scope = aiw_schema::OperatorStateScope {
                filesystem: Some(aiw_schema::OperatorStateFileScope {
                    root: aiw_schema::OperatorStateFileRoot::LocalAppData,
                    relative_path: "Settings".into(),
                }),
                registry_software_subtree: None,
            };
            let diag_capture = compile_exe_install_capture_with_state(
                &project,
                "capture",
                1024,
                &request.capture.root_relative_path,
                300,
                scope,
                None,
                Some(state_scope.clone()),
            )
            .unwrap();
            let diag_request = ExeInstallCaptureGuestRequest::new(
                &request.run_id,
                &request.sandbox_id,
                &request.config_sha256,
                &request.agent_sha256,
                &request.project_revision_sha256,
                diag_capture,
            )
            .unwrap();
            let mut diag = observed.clone();
            diag.request_sha256 = diag_request.request_sha256.clone();
            diag.semantic_sha256 = diag_request.capture.semantic_sha256.clone();
            let phase = crate::OperatorStatePhase {
                filesystem: Some(crate::OperatorFilesystemObservation {
                    root_present: Some(false),
                    snapshot: crate::ApplicationFilesystemSnapshot {
                        entries: vec![],
                        issues: vec![],
                    },
                }),
                registry: None,
            };
            let mut state = crate::OperatorStateObservation::new(state_scope);
            state.before = Some(phase.clone());
            state.after = Some(phase);
            diag.installation_state = Some(state);
            assert!(diag.passed());
            diag.validate_for(&diag_request).unwrap();
            let mut wrong = diag.clone();
            wrong.installation_state.as_mut().unwrap().before = None;
            assert!(wrong.validate_for(&diag_request).is_err());
            let mut wrong = diag.clone();
            wrong.exit_code = Some(1);
            wrong.error = Some("install failed".into());
            wrong.captured_payload = None;
            wrong.candidates.clear();
            assert!(wrong.validate_for(&diag_request).is_err());
            wrong.installation_state.as_mut().unwrap().after = None;
            wrong.validate_for(&diag_request).unwrap();
            assert!(!wrong.passed());
            let mut no_diagnostic = diag.clone();
            no_diagnostic.installation_state = None;
            let base_limit = serde_json::to_vec(&no_diagnostic).unwrap().len() as u64 + 1;
            diag.fit_installation_state(base_limit).unwrap();
            assert_eq!(diag, no_diagnostic);
            assert!(diag.passed());
            diag.validate_for(&diag_request).unwrap();
            let mut wrong = observed.clone();
            wrong.account_cleanup = None;
            assert!(!wrong.passed() && wrong.validate_for(&new_request).is_err());
            let mut wrong = observed.clone();
            wrong.standard_context = None;
            assert!(wrong.validate_for(&new_request).is_err());
            let mut wrong = observed.clone();
            wrong.process.as_mut().unwrap().token.is_elevated = true;
            assert!(wrong.validate_for(&new_request).is_err());
            let mut wrong = observed.clone();
            wrong.process.as_mut().unwrap().wow64_architecture =
                if arch == ApplicationArchitecture::X86 {
                    None
                } else {
                    Some(pair)
                };
            assert!(wrong.validate_for(&new_request).is_err());
            let mut wrong = observed.clone();
            wrong.scope = ExeInstallCaptureScope::MachineProgramFilesX86;
            assert!(wrong.validate_for(&new_request).is_err());
            let contract = fixture_installed_operator().operator.unwrap();
            let mut operator_project = project.clone();
            operator_project.scenarios[0]
                .steps
                .push(ScenarioStep::OperatorCheckpoint {
                    prompt: contract.task.clone(),
                });
            let operator = compile_exe_install_capture_operation(
                &operator_project,
                "capture",
                1024,
                &request.capture.root_relative_path,
                300,
                scope,
                Some(contract),
            )
            .unwrap();
            assert!(operator.is_current_user_mixed_installed_operator());
            assert_eq!(
                operator.schema_version,
                COMPILED_CURRENT_USER_MIXED_INSTALLED_EXE_OPERATOR_SCHEMA
            );
            assert_eq!(operator.installer_execution_architecture(), arch);
            assert!(new_request.capture.operator.is_none());
            assert_ne!(
                operator.semantic_sha256,
                new_request.capture.semantic_sha256
            );
        }
        assert!(result.validate_for(&super::tests::request()).is_err());
        let mut wrong = result.clone();
        wrong.scope = ExeInstallCaptureScope::MachineProgramFiles;
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.process.as_mut().unwrap().token.is_elevated = true;
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.process.as_mut().unwrap().token.user_sid = "S-1-5-21-1-2-3-1002".into();
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.process.as_mut().unwrap().agent_user_sid = user.into();
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.process.as_mut().unwrap().token_session_id = 2;
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.standard_context.as_mut().unwrap().local_app_data =
            r"C:\Users\Other\AppData\Local".into();
        assert!(wrong.validate_for(&request).is_err());
        let mut wrong = result.clone();
        wrong.account_cleanup.as_mut().unwrap().profile_unloaded = Some(false);
        assert!(!wrong.passed());
        assert!(wrong.validate_for(&request).is_err());
        // A failed cleanup is evidence, not a successful capture.
        wrong.error = Some("Profile cleanup failed.".into());
        wrong.captured_payload = None;
        wrong.candidates.clear();
        wrong.validate_for(&request).unwrap();
        assert!(!wrong.passed());
    }

    #[test]
    fn current_user_exe_capture_exact_quoted_command_line_limit() {
        use aiw_windows_command_line::{
            MAX_CREATE_PROCESS_WITH_LOGON_COMMAND_LINE_UNITS as LIMIT, join_arguments,
        };
        let mut project = fixture_project();
        let ApplicationSource::Exe(source) = &mut project.application else {
            unreachable!()
        };
        // Includes a literal quote, a quoted trailing slash, and a non-BMP
        // character, so naive byte/character counts would be wrong.
        source.silent_arguments = vec![
            "quoted \"literal\"".into(),
            "path with space\\".into(),
            "\u{1f600}".into(),
            "x".into(),
        ];
        let command_units = |arguments: &[String]| {
            join_arguments(
                std::iter::once(EXE_INSTALL_CAPTURE_LOCAL_INSTALLER_PATH)
                    .chain(arguments.iter().map(String::as_str)),
            )
            .encode_utf16()
            .count()
                + 1
        };
        let fill = LIMIT - command_units(&source.silent_arguments) + 1;
        *source.silent_arguments.last_mut().unwrap() = "x".repeat(fill);
        assert_eq!(command_units(&source.silent_arguments), LIMIT);
        compile_exe_install_capture_with_scope(
            &project,
            "capture",
            1024,
            "Vendor",
            300,
            ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms,
        )
        .unwrap();
        let ApplicationSource::Exe(source) = &mut project.application else {
            unreachable!()
        };
        source.silent_arguments.last_mut().unwrap().push('x');
        assert_eq!(command_units(&source.silent_arguments), LIMIT + 1);
        let error = compile_exe_install_capture_with_scope(
            &project,
            "capture",
            1024,
            "Vendor",
            300,
            ExeInstallCaptureScope::CurrentUserLocalAppDataPrograms,
        )
        .unwrap_err();
        assert!(error.contains("CreateProcessWithLogonW"));
        // Legacy machine capture retains its earlier argv limit.
        compile_exe_install_capture(&project, "capture", 1024, "Vendor", 300).unwrap();
    }
}
