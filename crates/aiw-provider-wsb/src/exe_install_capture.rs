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
}
impl ExeInstallCaptureScope {
    fn is_machine(&self) -> bool {
        !self.is_current_user()
    }
    pub fn is_current_user(self) -> bool {
        self == Self::CurrentUserLocalAppDataPrograms
    }
    /// Presentation hint only. Guest must derive the current-user anchor
    /// from the actual measured user context, not from this string.
    pub fn root_anchor_hint(self) -> &'static str {
        match self {
            Self::MachineProgramFiles => r"C:\Program Files",
            Self::CurrentUserLocalAppDataPrograms => {
                r"C:\Users\AiwStandardUser\AppData\Local\Programs"
            }
        }
    }
    fn compiled_schema(self) -> &'static str {
        match self {
            Self::MachineProgramFiles => COMPILED_EXE_INSTALL_CAPTURE_SCHEMA,
            Self::CurrentUserLocalAppDataPrograms => {
                COMPILED_CURRENT_USER_EXE_INSTALL_CAPTURE_SCHEMA
            }
        }
    }
    fn request_schema(self) -> &'static str {
        match self {
            Self::MachineProgramFiles => EXE_INSTALL_CAPTURE_REQUEST_SCHEMA,
            Self::CurrentUserLocalAppDataPrograms => {
                CURRENT_USER_EXE_INSTALL_CAPTURE_REQUEST_SCHEMA
            }
        }
    }
    fn observation_schema(self) -> &'static str {
        match self {
            Self::MachineProgramFiles => EXE_INSTALL_CAPTURE_OBSERVATION_SCHEMA,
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
    pub arguments: Vec<String>,
    pub root_relative_path: String,
    pub timeout_seconds: u32,
}

impl CompiledExeInstallCapture {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != self.scope.compiled_schema()
            || !id_ok(&self.scenario_id)
            || !hash_ok(&self.installer_sha256)
            || !(1..=MAX_EXE_INSTALL_CAPTURE_SOURCE_BYTES).contains(&self.installer_size_bytes)
            || !arguments_ok(&self.arguments)
            || !root_ok(&self.root_relative_path)
            || !(30..=600).contains(&self.timeout_seconds)
            || !hash_ok(&self.semantic_sha256)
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
        return Err("Choose one install-only scenario.".into());
    };
    if source.path != "payload.exe"
        || source.architecture != ApplicationArchitecture::X64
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
        || !matches!(scenario.steps.as_slice(), [ScenarioStep::Install])
    {
        return Err("EXE installer capture requires one ordinary offline install-only Sandbox operation, explicit arguments and no reboot, entry point or extra authority.".into());
    }
    let mut result = CompiledExeInstallCapture {
        schema_version: scope.compiled_schema().into(),
        scope,
        semantic_sha256: String::new(),
        scenario_id: scenario_id.into(),
        installer_sha256: source.sha256.clone(),
        installer_size_bytes,
        arguments: source.silent_arguments.clone(),
        root_relative_path: root_relative_path.into(),
        timeout_seconds,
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
            schema_version: capture.scope.request_schema().into(),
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
        if self.schema_version != self.capture.scope.request_schema()
            || !id_ok(&self.run_id)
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
            || candidate.architecture != ApplicationArchitecture::X64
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
    pub process: Option<ExeInstallerProcessObservation>,
    pub exit_code: Option<i32>,
    pub job_empty: Option<bool>,
    pub candidate_scan_complete: bool,
    pub captured_payload: Option<InstalledCapturedPayload>,
    pub candidates: Vec<InstalledExeCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard_context: Option<StandardUserRuntimeContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_cleanup: Option<AssessmentAccountCleanup>,
    pub error: Option<String>,
}
impl ExeInstallCaptureObservation {
    pub fn empty(request: &ExeInstallCaptureGuestRequest) -> Self {
        Self {
            schema_version: request.capture.scope.observation_schema().into(),
            scope: request.capture.scope,
            request_sha256: request.request_sha256.clone(),
            semantic_sha256: request.capture.semantic_sha256.clone(),
            source_staged: false,
            root_absent_before: false,
            process: None,
            exit_code: None,
            job_empty: None,
            candidate_scan_complete: false,
            captured_payload: None,
            candidates: vec![],
            standard_context: None,
            account_cleanup: None,
            error: None,
        }
    }
    pub fn passed(&self) -> bool {
        self.error.is_none()
            && self.source_staged
            && self.root_absent_before
            && self.process.is_some()
            && self.exit_code == Some(0)
            && self.job_empty == Some(true)
            && self.candidate_scan_complete
            && self.captured_payload.is_some()
            && !self.candidates.is_empty()
            && (!self.scope.is_current_user()
                || (self.standard_context.is_some()
                    && self.account_cleanup.as_ref().is_some_and(|cleanup| {
                        cleanup.environment_destroyed == Some(true)
                            && cleanup.profile_unloaded == Some(true)
                            && cleanup.account_deleted == Some(true)
                            && cleanup.errors.is_empty()
                    })))
    }
    pub fn validate_for(&self, request: &ExeInstallCaptureGuestRequest) -> Result<(), String> {
        request.validate()?;
        if self.schema_version != request.capture.scope.observation_schema()
            || self.scope != request.capture.scope
            || (!self.scope.is_current_user()
                && (self.standard_context.is_some() || self.account_cleanup.is_some()))
            || self.request_sha256 != request.request_sha256
            || self.semantic_sha256 != request.capture.semantic_sha256
            || self
                .error
                .as_ref()
                .is_some_and(|e| e.trim().is_empty() || e.len() > 4096)
        {
            return Err("EXE installer capture observation binding differs".into());
        }
        if let Some(context) = &self.standard_context {
            context.validate()?;
        }
        if let Some(process) = &self.process {
            if !self.source_staged || !self.root_absent_before {
                return Err("Installer launched before source or new root verification.".into());
            }
            process.validate_for_with_context(&request.capture, self.standard_context.as_ref())?;
        } else if self.exit_code.is_some() || self.job_empty.is_some() {
            return Err("Installer exit/job observation lacks exact process identity.".into());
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
            validate_installed_exe_candidates(payload, &self.candidates)?;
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
