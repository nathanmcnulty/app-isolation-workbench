//! Receipt-bound interactive operator observations. This is not the signed
//! SYSTEM0 application-assessment transport or an application-function verdict.
use crate::{
    StandardUserRuntimeContext, assessment::AssessmentMode,
    assessment_observation::AssessmentAccountCleanup, operator_session::CompiledOperatorSession,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const OPERATOR_SESSION_REQUEST_SCHEMA: &str =
    "aiw.dev/portable-operator-session-request/v0alpha1";
pub const RESTRICTED_OPERATOR_SESSION_REQUEST_SCHEMA: &str =
    "aiw.dev/portable-operator-session-request/v0alpha2";
pub const RESTRICTED_OPERATOR_SESSION_OBSERVATION_SCHEMA: &str =
    "aiw.dev/portable-operator-session-observation/v0alpha2";
pub const OPERATOR_SESSION_OBSERVATION_SCHEMA: &str =
    "aiw.dev/portable-operator-session-observation/v0alpha1";
pub const OPERATOR_ARTIFACT_SESSION_REQUEST_SCHEMA: &str =
    "aiw.dev/portable-operator-session-request/v0alpha3";
pub const RESTRICTED_OPERATOR_ARTIFACT_SESSION_REQUEST_SCHEMA: &str =
    "aiw.dev/portable-operator-session-request/v0alpha4";
pub const OPERATOR_ARTIFACT_SESSION_OBSERVATION_SCHEMA: &str =
    "aiw.dev/portable-operator-session-observation/v0alpha3";
pub const RESTRICTED_OPERATOR_ARTIFACT_SESSION_OBSERVATION_SCHEMA: &str =
    "aiw.dev/portable-operator-session-observation/v0alpha4";
pub const X86_OPERATOR_SESSION_REQUEST_SCHEMA: &str =
    "aiw.dev/portable-operator-session-request/v0alpha7";
pub const X86_OPERATOR_SESSION_OBSERVATION_SCHEMA: &str =
    "aiw.dev/portable-operator-session-observation/v0alpha7";
pub const OPERATOR_STATE_SESSION_REQUEST_SCHEMA: &str =
    "aiw.dev/portable-operator-session-request/v0alpha5";
pub const RESTRICTED_OPERATOR_STATE_SESSION_REQUEST_SCHEMA: &str =
    "aiw.dev/portable-operator-session-request/v0alpha6";
pub const OPERATOR_STATE_SESSION_OBSERVATION_SCHEMA: &str =
    "aiw.dev/portable-operator-session-observation/v0alpha5";
pub const RESTRICTED_OPERATOR_STATE_SESSION_OBSERVATION_SCHEMA: &str =
    "aiw.dev/portable-operator-session-observation/v0alpha6";

pub fn operator_result_max_bytes(session: &CompiledOperatorSession) -> u64 {
    if session.state_scope.is_some() {
        1024 * 1024
    } else {
        64 * 1024
    }
}

pub const OPERATOR_SESSION_REQUEST_PATH: &str = r"C:\AIW\Tools\operator-session-request.json";
pub const OPERATOR_SESSION_RESULT_PATH: &str = r"C:\AIW\Output\operator-session-result.json";
pub const OPERATOR_SESSION_EVENT: &str = "portableOperatorSession";

fn request_schema(session: &CompiledOperatorSession) -> &'static str {
    if session.architecture == aiw_schema::ApplicationArchitecture::X86 {
        return X86_OPERATOR_SESSION_REQUEST_SCHEMA;
    }
    if session.state_scope.is_some() {
        return if session.is_restricted() {
            RESTRICTED_OPERATOR_STATE_SESSION_REQUEST_SCHEMA
        } else {
            OPERATOR_STATE_SESSION_REQUEST_SCHEMA
        };
    }
    match (session.is_restricted(), session.operator_artifact.is_some()) {
        (false, false) => OPERATOR_SESSION_REQUEST_SCHEMA,
        (true, false) => RESTRICTED_OPERATOR_SESSION_REQUEST_SCHEMA,
        (false, true) => OPERATOR_ARTIFACT_SESSION_REQUEST_SCHEMA,
        (true, true) => RESTRICTED_OPERATOR_ARTIFACT_SESSION_REQUEST_SCHEMA,
    }
}
fn observation_schema(session: &CompiledOperatorSession) -> &'static str {
    if session.architecture == aiw_schema::ApplicationArchitecture::X86 {
        return X86_OPERATOR_SESSION_OBSERVATION_SCHEMA;
    }
    if session.state_scope.is_some() {
        return if session.is_restricted() {
            RESTRICTED_OPERATOR_STATE_SESSION_OBSERVATION_SCHEMA
        } else {
            OPERATOR_STATE_SESSION_OBSERVATION_SCHEMA
        };
    }
    match (session.is_restricted(), session.operator_artifact.is_some()) {
        (false, false) => OPERATOR_SESSION_OBSERVATION_SCHEMA,
        (true, false) => RESTRICTED_OPERATOR_SESSION_OBSERVATION_SCHEMA,
        (false, true) => OPERATOR_ARTIFACT_SESSION_OBSERVATION_SCHEMA,
        (true, true) => RESTRICTED_OPERATOR_ARTIFACT_SESSION_OBSERVATION_SCHEMA,
    }
}
fn valid_profile_sid(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("S-1-15-2-") else {
        return false;
    };
    rest.split('-').count() == 7
        && rest
            .split('-')
            .all(|part| part.parse::<u32>().is_ok_and(|rid| rid.to_string() == part))
}

/// Shared worker/receipt verifier for the exact visible operator root token.
/// Ordinary v1 retains its original checks; Classic requires the actual held
/// low-integrity AppContainer and fresh derived profile SID, no capabilities
/// or administrator group. The user account and raw token remain separate.
pub fn validate_operator_token(
    session: &CompiledOperatorSession,
    context: &StandardUserRuntimeContext,
    token: &aiw_token::TokenEvidence,
    profile_sid: Option<&str>,
    administrator_group_present: Option<bool>,
) -> Result<(), String> {
    use aiw_token::{ElevationType, IntegrityLevel, TokenType};
    if !session.is_restricted() {
        if profile_sid.is_some() || administrator_group_present.is_some() {
            return Err("ordinary operator has unexpected restricted-profile observations".into());
        }
        return context.validate_token(token);
    }
    context.validate()?;
    let expected = profile_sid
        .filter(|sid| valid_profile_sid(sid))
        .ok_or("missing valid derived AppContainer profile SID")?;
    if token.schema_version != aiw_token::TOKEN_EVIDENCE_SCHEMA_VERSION
        || token.user_sid != context.user_sid
        || token.token_type != TokenType::Primary
        || token.impersonation_level.is_some()
        || !token.is_app_container
        || token.app_container_sid.as_deref() != Some(expected)
        || !token.capabilities.is_empty()
        || token.is_elevated
        || token.elevation_type != ElevationType::Default
        || token.integrity.level != IntegrityLevel::Low
        || token.integrity.rid != 4096
        || token.integrity.sid != "S-1-16-4096"
        || administrator_group_present != Some(false)
    {
        return Err(
            "token is not the expected ordinary user's zero-capability Low AppContainer root"
                .into(),
        );
    }
    Ok(())
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorSessionGuestRequest {
    pub schema_version: String,
    pub run_id: String,
    pub sandbox_id: String,
    pub config_sha256: String,
    pub agent_sha256: String,
    pub project_revision_sha256: String,
    pub session: CompiledOperatorSession,
    pub request_sha256: String,
}
impl OperatorSessionGuestRequest {
    pub fn new(
        run_id: &str,
        sandbox_id: &str,
        config_sha256: &str,
        agent_sha256: &str,
        project_revision_sha256: &str,
        session: CompiledOperatorSession,
    ) -> Result<Self, String> {
        let mut result = Self {
            schema_version: request_schema(&session).into(),
            run_id: run_id.into(),
            sandbox_id: sandbox_id.into(),
            config_sha256: config_sha256.into(),
            agent_sha256: agent_sha256.into(),
            project_revision_sha256: project_revision_sha256.into(),
            session,
            request_sha256: String::new(),
        };
        result.request_sha256 = result.hash()?;
        result.validate()?;
        Ok(result)
    }
    fn hash(&self) -> Result<String, String> {
        let mut value = serde_json::to_value(self).map_err(|e| e.to_string())?;
        value["requestSha256"] = serde_json::Value::String(String::new());
        let bytes = aiw_evidence::canonical_json_bytes(&value).map_err(|e| e.to_string())?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != request_schema(&self.session)
            || !valid_id(&self.run_id)
            || !crate::is_canonical_uuid(&self.sandbox_id)
            || ![
                &self.config_sha256,
                &self.agent_sha256,
                &self.project_revision_sha256,
                &self.request_sha256,
            ]
            .into_iter()
            .all(|h| valid_hash(h))
            || self.hash()? != self.request_sha256
        {
            return Err("operator session request binding differs".into());
        }
        self.session
            .validate()
            .map_err(|e| format!("operator session plan refused: {e:?}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Wow64ArchitectureObservation {
    pub process_machine: u16,
    pub native_machine: u16,
}
impl Wow64ArchitectureObservation {
    pub fn is_i386_on_amd64(&self) -> bool {
        self.process_machine == 0x014c && self.native_machine == 0x8664
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorProcessObservation {
    pub process_id: u32,
    pub creation_time_100ns: String,
    pub process_session_id: u32,
    pub token_session_id: u32,
    pub image_sha256: String,
    pub image_size_bytes: u64,
    pub token: aiw_token::TokenEvidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub administrator_group_present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wow64_architecture: Option<Wow64ArchitectureObservation>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorObservationProfile {
    pub mode: AssessmentMode,
    pub artifact_required: bool,
    pub state_requested: bool,
}
impl OperatorObservationProfile {
    fn for_session(session: &CompiledOperatorSession) -> Option<Self> {
        (session.architecture == aiw_schema::ApplicationArchitecture::X86).then_some(Self {
            mode: session.mode,
            artifact_required: session.operator_artifact.is_some(),
            state_requested: session.state_scope.is_some(),
        })
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorSessionObservation {
    pub schema_version: String,
    pub request_sha256: String,
    pub source_manifest_sha256: String,
    pub semantic_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_profile: Option<OperatorObservationProfile>,
    pub source_staged: bool,
    pub agent_session_id: Option<u32>,
    pub standard_context: Option<StandardUserRuntimeContext>,
    pub process: Option<OperatorProcessObservation>,
    pub window_observed: bool,
    /// Natural root exit after observing the owned visible application window.
    pub exit_code: Option<i32>,
    pub job_empty: Option<bool>,
    pub account_cleanup: AssessmentAccountCleanup,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_cleanup: Option<bool>,
    /// Present only when the retained output matched the reviewed contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_artifact: Option<aiw_schema::OperatorArtifactContract>,
    /// Bounded sampled job-member evidence; omitted by historical collectors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampled_job_members: Option<crate::SampledJobMembers>,
    /// Optional diagnostic snapshots only, bound to the reviewed user scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<crate::OperatorStateObservation>,
    pub error: Option<String>,
}
impl OperatorSessionObservation {
    pub fn empty(request: &OperatorSessionGuestRequest) -> Self {
        Self {
            schema_version: observation_schema(&request.session).into(),
            request_sha256: request.request_sha256.clone(),
            source_manifest_sha256: request.session.portable_manifest_sha256.clone(),
            semantic_sha256: request.session.semantic_sha256.clone(),
            operator_profile: OperatorObservationProfile::for_session(&request.session),
            source_staged: false,
            agent_session_id: None,
            standard_context: None,
            process: None,
            window_observed: false,
            exit_code: None,
            job_empty: None,
            account_cleanup: Default::default(),
            profile_sid: None,
            profile_cleanup: None,
            operator_artifact: None,
            sampled_job_members: None,
            state: request
                .session
                .state_scope
                .clone()
                .map(crate::OperatorStateObservation::new),
            error: None,
        }
    }
    pub fn passed(&self) -> bool {
        self.error.is_none()
            && self.source_staged
            && self.agent_session_id.is_some_and(|id| id != 0)
            && self.standard_context.is_some()
            && self.process.is_some()
            && self.window_observed
            && self.exit_code == Some(0)
            && self.job_empty == Some(true)
            && self.account_cleanup.environment_destroyed == Some(true)
            && self.account_cleanup.profile_unloaded == Some(true)
            && self.account_cleanup.account_deleted == Some(true)
            && self.account_cleanup.errors.is_empty()
            && match self.schema_version.as_str() {
                X86_OPERATOR_SESSION_OBSERVATION_SCHEMA => {
                    self.has_measured_wow64()
                        && self.operator_profile.as_ref().is_some_and(|profile| {
                            (if profile.artifact_required {
                                self.operator_artifact.as_ref().is_some_and(|a| a.valid())
                            } else {
                                self.operator_artifact.is_none()
                            }) && (if profile.state_requested {
                                self.state.as_ref().is_some_and(|state| {
                                    state.before.is_some() && state.after.is_some()
                                })
                            } else {
                                self.state.is_none()
                            }) && match profile.mode {
                                AssessmentMode::Ordinary => {
                                    self.profile_sid.is_none() && self.profile_cleanup.is_none()
                                }
                                AssessmentMode::ClassicAppContainer => {
                                    self.profile_sid.as_deref().is_some_and(valid_profile_sid)
                                        && self.profile_cleanup == Some(true)
                                }
                            }
                        })
                }
                OPERATOR_SESSION_OBSERVATION_SCHEMA => self.operator_artifact.is_none(),
                RESTRICTED_OPERATOR_SESSION_OBSERVATION_SCHEMA => {
                    self.operator_artifact.is_none()
                        && self.profile_sid.as_deref().is_some_and(valid_profile_sid)
                        && self.profile_cleanup == Some(true)
                }
                OPERATOR_ARTIFACT_SESSION_OBSERVATION_SCHEMA => {
                    self.operator_artifact.as_ref().is_some_and(|a| a.valid())
                }
                RESTRICTED_OPERATOR_ARTIFACT_SESSION_OBSERVATION_SCHEMA => {
                    self.operator_artifact.as_ref().is_some_and(|a| a.valid())
                        && self.profile_sid.as_deref().is_some_and(valid_profile_sid)
                        && self.profile_cleanup == Some(true)
                }
                OPERATOR_STATE_SESSION_OBSERVATION_SCHEMA => {
                    self.state.is_some()
                        && self.operator_artifact.as_ref().is_none_or(|a| a.valid())
                }
                RESTRICTED_OPERATOR_STATE_SESSION_OBSERVATION_SCHEMA => {
                    self.state.is_some()
                        && self.operator_artifact.as_ref().is_none_or(|a| a.valid())
                        && self.profile_sid.as_deref().is_some_and(valid_profile_sid)
                        && self.profile_cleanup == Some(true)
                }
                _ => false,
            }
    }
    fn has_measured_wow64(&self) -> bool {
        self.process
            .as_ref()
            .and_then(|process| process.wow64_architecture.as_ref())
            .is_some_and(Wow64ArchitectureObservation::is_i386_on_amd64)
    }
    pub fn validate_for(&self, request: &OperatorSessionGuestRequest) -> Result<(), String> {
        request.validate()?;
        if self.schema_version != observation_schema(&request.session)
            || self.request_sha256 != request.request_sha256
            || self.source_manifest_sha256 != request.session.portable_manifest_sha256
            || self.semantic_sha256 != request.session.semantic_sha256
            || self.operator_profile != OperatorObservationProfile::for_session(&request.session)
            || self
                .error
                .as_ref()
                .is_some_and(|e| e.is_empty() || e.len() > 2048)
            || (!request.session.is_restricted()
                && (self.profile_sid.is_some() || self.profile_cleanup.is_some()))
            || self
                .profile_sid
                .as_deref()
                .is_some_and(|sid| !valid_profile_sid(sid))
            || (self.profile_sid.is_some() && self.standard_context.is_none())
            || (self.profile_cleanup.is_some() && self.standard_context.is_none())
            || self.operator_artifact.as_ref().is_some_and(|artifact| {
                Some(artifact) != request.session.operator_artifact.as_ref() || !self.passed()
            })
            || self.passed()
                && self.operator_artifact.as_ref() != request.session.operator_artifact.as_ref()
            || self.agent_session_id == Some(0)
            || (self.exit_code.is_some() && !self.window_observed)
            || ((self.window_observed || self.job_empty.is_some()) && self.process.is_none())
        {
            return Err("operator session observation binding or stage ordering differs".into());
        }
        if let Some(context) = &self.standard_context {
            context.validate()?;
        }
        if let Some(process) = &self.process {
            let context = self
                .standard_context
                .as_ref()
                .ok_or("missing ordinary user context")?;
            validate_operator_token(
                &request.session,
                context,
                &process.token,
                self.profile_sid.as_deref(),
                process.administrator_group_present,
            )?;
            if !self.source_staged
                || process.process_id == 0
                || process.process_id != process.token.process_id
                || !process
                    .creation_time_100ns
                    .parse::<u64>()
                    .ok()
                    .filter(|v| *v > 0)
                    .is_some_and(|v| v.to_string() == process.creation_time_100ns)
                || Some(process.process_session_id) != self.agent_session_id
                || process.token_session_id != process.process_session_id
                || process.image_sha256 != request.session.sha256
                || process.image_size_bytes != request.session.size_bytes
                || match request.session.architecture {
                    aiw_schema::ApplicationArchitecture::X86 => !process
                        .wow64_architecture
                        .as_ref()
                        .is_some_and(Wow64ArchitectureObservation::is_i386_on_amd64),
                    aiw_schema::ApplicationArchitecture::X64 => {
                        process.wow64_architecture.is_some()
                    }
                    _ => true,
                }
            {
                return Err(
                    "operator target identity, lifetime, token, or interactive session differs"
                        .into(),
                );
            }
        }
        if let Some(members) = &self.sampled_job_members {
            let root = self
                .process
                .as_ref()
                .ok_or("sampled job members lack an admitted root process")?;
            members.validate_for(root, request)?;
        }
        match (&self.state, &request.session.state_scope) {
            (Some(state), Some(scope)) => {
                state.validate(scope)?;
                if self.passed() && (state.before.is_none() || state.after.is_none())
                    || state.before.is_some()
                        && (!self.source_staged || self.standard_context.is_none())
                    || state.after.is_some()
                        && (!self.window_observed
                            || self.exit_code != Some(0)
                            || self.job_empty != Some(true)
                            || self.process.is_none())
                {
                    return Err("operator state phases lack their measured lifecycle facts".into());
                }
            }
            (None, None) => {}
            _ => return Err("operator state observation differs from reviewed scope".into()),
        }
        if !self.passed() && self.error.is_none() {
            return Err("incomplete operator observation lacks a diagnostic".into());
        }
        Ok(())
    }
}

pub fn verify_operator_session_evidence(
    bytes: &[u8],
    root: &str,
    request: &OperatorSessionGuestRequest,
    result: &OperatorSessionObservation,
) -> Result<(), String> {
    result.validate_for(request)?;
    let records = crate::application_token::verified_application_records(bytes, root)?;
    if records.len() != 1
        || records[0].kind != OPERATOR_SESSION_EVENT
        || records[0].source != "aiw-guest-agent"
        || records[0].payload != serde_json::to_value(result).map_err(|e| e.to_string())?
    {
        return Err("operator session result differs from receipt-bound evidence".into());
    }
    Ok(())
}
