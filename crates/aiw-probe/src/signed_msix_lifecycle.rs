//! A portable candidate's closed, app-neutral lifecycle test handoff.
//! A request is reviewed data and does not itself prove execution or isolation.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub const SIGNED_MSIX_LIFECYCLE_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle/v1";
pub const SIGNED_MSIX_INTERNET_CLIENT_LIFECYCLE_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle/v4";
pub const SIGNED_MSIX_INTERNET_CLIENT_RESULT_SCHEMA: &str =
    "aiw.dev/signed-msix-lifecycle-result/v4";
const INTERNET_CLIENT_CAPABILITY_SID: &str = "S-1-15-3-1";

fn deserialize_internet_client_opt_in<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<bool, D::Error> {
    if bool::deserialize(deserializer)? {
        Ok(true)
    } else {
        Err(serde::de::Error::custom(
            "Internet client must be explicitly true or omitted.",
        ))
    }
}
pub const SIGNED_MSIX_OPERATOR_LIFECYCLE_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle/v2";
pub const SIGNED_MSIX_ARTIFACT_LIFECYCLE_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle/v3";
pub const SIGNED_MSIX_LIFECYCLE_RESULT_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle-result/v1";
pub const SIGNED_MSIX_OPERATOR_RESULT_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle-result/v2";
pub const SIGNED_MSIX_ARTIFACT_RESULT_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle-result/v3";
pub const SIGNED_MSIX_STATE_LIFECYCLE_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle/v5";
pub const SIGNED_MSIX_STATE_RESULT_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle-result/v5";
pub const SIGNED_MSIX_OPERATOR_INPUT_FILE: &str = "operator-input.bin";
pub const SIGNED_MSIX_OPERATOR_OUTPUT_FILE: &str = "operator-output.bin";
pub const SIGNED_MSIX_OPERATOR_CANDIDATE_FILE: &str = "operator-output-candidate.bin";
pub const SIGNED_MSIX_ARTIFACT_DATA_SUBPATH: &str = r"LocalState\AIW\Scenario";
pub const SIGNED_MSIX_WINDOW_WAIT_SECONDS: u32 = 30;

/// An explicit bounded operator task; text is descriptive, never executed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedMsixOperatorUse {
    pub timeout_seconds: u32,
    pub task: String,
}

impl SignedMsixOperatorUse {
    pub fn validate(&self) -> Result<(), String> {
        if !(30..=600).contains(&self.timeout_seconds)
            || self.task.is_empty()
            || self.task.trim() != self.task
            || self.task.chars().count() > 256
            || self.task.chars().any(char::is_control)
        {
            return Err(
                "Choose 30 to 600 seconds and a single-line operator task (up to 256 characters)."
                    .into(),
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedMsixPayload {
    pub source: String,
    pub destination: String,
    pub size: u64,
    pub sha256: String,
}

/// Read-only projection of the exact native V1/V2 plan, used only after the
/// PowerShell verifier has authenticated the retained record and archive.
/// Field names/order match the fixed plan contract. Never serialize this
/// projection to recreate a plan pin or replace retained receipt bytes.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableMsixV1Plan {
    pub schema: String,
    pub source_package: String,
    pub source_package_sha256: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub architecture: String,
    pub full_trust: bool,
    #[serde(default, deserialize_with = "deserialize_internet_client_opt_in")]
    pub internet_client: bool,
    pub executable: String,
    pub payload: Vec<SignedMsixPayload>,
    pub manifest_sha256: String,
    pub logo_sha256: String,
    pub verification_engine: String,
    pub verification_engine_sha256: String,
    pub make_appx_sha256: String,
    pub output: String,
}

/// Fields the host matches against the retained Review/Build receipts.
/// This projection is not signature verification or an alternate verdict.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedMsixProofBinding {
    pub status: String,
    pub verified: bool,
    pub plan_sha256: String,
    pub unsigned_sha256: String,
    pub signed_sha256: String,
    pub content_sha256: String,
    #[serde(default, deserialize_with = "deserialize_internet_client_opt_in")]
    pub internet_client: bool,
}

/// Additional verified fields consumed only when preparing a worker handoff.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedMsixCertificateProof {
    pub signer_certificate_sha256: String,
    pub timestamp_certificate_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedMsixLifecycleRequest {
    pub schema: String,
    pub worker_uuid: String,
    pub plan_sha256: String,
    pub unsigned_sha256: String,
    pub signed_sha256: String,
    pub content_sha256: String,
    pub package_name: String,
    pub publisher: String,
    pub version: String,
    pub architecture: String,
    pub full_trust: bool,
    #[serde(
        default,
        skip_serializing_if = "std::ops::Not::not",
        deserialize_with = "deserialize_internet_client_opt_in"
    )]
    pub internet_client: bool,
    pub executable: String,
    pub manifest_sha256: String,
    pub logo_sha256: String,
    pub signer_certificate_sha256: String,
    pub timestamp_certificate_sha256: String,
    pub payload: Vec<SignedMsixPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_use: Option<SignedMsixOperatorUse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_artifact: Option<aiw_schema::OperatorArtifactContract>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_package_state_scope"
    )]
    pub package_state_scope: Option<PackageStateScope>,
}

/// A single reviewed folder beneath the exact installed package's LocalState.
/// This is not a filesystem grant or an assertion of broader containment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageStateScope {
    pub relative_path: String,
}
fn deserialize_package_state_scope<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PackageStateScope>, D::Error> {
    PackageStateScope::deserialize(deserializer).map(Some)
}

impl PackageStateScope {
    pub fn valid(&self) -> bool {
        valid_state_path(&self.relative_path, 256)
    }
}

fn valid_state_path(value: &str, max_length: usize) -> bool {
    safe_path(value)
        && value.len() <= max_length
        && value.split('/').count() <= 8
        && value.split('/').all(|part| {
            let stem = part
                .split('.')
                .next()
                .unwrap_or("")
                .trim_end_matches(' ')
                .to_ascii_uppercase();
            part.len() <= 255
                && !part.starts_with(' ')
                && !matches!(
                    stem.as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                )
        })
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PackageStateStatus {
    Complete,
    Absent,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageStateFile {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageStateSnapshot {
    pub status: PackageStateStatus,
    pub files: Vec<PackageStateFile>,
}
impl PackageStateSnapshot {
    fn valid(&self) -> bool {
        if self.status != PackageStateStatus::Complete {
            return self.files.is_empty();
        }
        let mut paths = BTreeSet::new();
        self.files.len() <= 64
            && self.files.iter().all(|file| {
                valid_state_path(&file.relative_path, 512)
                    && file.size_bytes <= 16 * 1024 * 1024
                    && hash(&file.sha256)
                    && paths.insert(file.relative_path.to_ascii_lowercase())
            })
            && self
                .files
                .iter()
                .try_fold(0u64, |sum, file| sum.checked_add(file.size_bytes))
                .is_some_and(|total| total <= 64 * 1024 * 1024)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageStateObservation {
    pub package_family_name: String,
    pub user_sid: String,
    pub before: PackageStateSnapshot,
    pub after: Option<PackageStateSnapshot>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PackageStateChanges {
    pub before: PackageStateStatus,
    pub after: Option<PackageStateStatus>,
    pub comparable: bool,
    pub added: Vec<PackageStateFile>,
    pub removed: Vec<PackageStateFile>,
    pub changed: Vec<PackageStateFile>,
}

/// Validate the worker's metadata-only statement and derive changes locally.
/// Missing or unavailable phases never imply an unchanged folder.
pub fn signed_msix_package_state_changes(
    request: &SignedMsixLifecycleRequest,
    result: &Value,
) -> Result<Option<PackageStateChanges>, String> {
    let Some(scope) = request.package_state_scope.as_ref() else {
        if result.get("packageStateScope").is_some()
            || result.get("packageStateObservation").is_some()
        {
            return Err("Unexpected package-state observations.".into());
        }
        return Ok(None);
    };
    if result["packageStateScope"] != serde_json::to_value(scope).map_err(|e| e.to_string())? {
        return Err("Recorded package-state scope differs from request.".into());
    }
    let Some(raw) = result.get("packageStateObservation") else {
        return Err("Requested package-state observation record is missing.".into());
    };
    if raw.is_null() {
        return Ok(Some(PackageStateChanges {
            before: PackageStateStatus::Unavailable,
            after: None,
            comparable: false,
            added: vec![],
            removed: vec![],
            changed: vec![],
        }));
    }
    let obs: PackageStateObservation =
        serde_json::from_value(raw.clone()).map_err(|_| "Malformed package-state observation.")?;
    let family_matches =
        obs.package_family_name
            .split_once('_')
            .is_some_and(|(name, publisher)| {
                name.eq_ignore_ascii_case(&request.package_name)
                    && !publisher.is_empty()
                    && publisher.bytes().all(|byte| byte.is_ascii_alphanumeric())
            });
    let full_name_matches =
        obs.package_family_name
            .split_once('_')
            .is_some_and(|(_, publisher)| {
                result["installation"]["packageFullName"]
                    .as_str()
                    .is_some_and(|full| {
                        full.eq_ignore_ascii_case(&format!(
                            "{}_{}_{}__{publisher}",
                            request.package_name, request.version, request.architecture
                        ))
                    })
            });
    if !family_matches
        || !full_name_matches
        || result["observedWorkerUuid"] != request.worker_uuid
        || !obs.user_sid.starts_with("S-1-")
        || result["installation"]["status"] != "registered"
        || result["installation"]["payloadVerified"] != true
        || result["operator"]["IsElevated"] != false
        || result["operator"]["AdministratorsEnabled"] != false
        || result["operator"]["IsAppContainer"] != false
        || result["operator"]["IntegritySid"] != "S-1-16-8192"
        || result["operator"]["TokenSessionId"]
            .as_u64()
            .is_none_or(|id| id == 0)
        || result["installation"]["packageFamilyName"] != obs.package_family_name
        || result["operator"]["UserSid"] != obs.user_sid
        || !obs.before.valid()
        || obs.after.as_ref().is_some_and(|after| !after.valid())
    {
        return Err("Package-state observations do not bind the recorded account, package or bounded metadata.".into());
    }
    if obs.after.is_some()
        && (result["activation"]["operatorWindowObserved"] != true
            || result["activation"]["processExitObserved"] != true
            || result["activation"]["ownedProcessStopped"] != true
            || result["activation"]["closeRequested"] != false
            || result["activation"]["forcedTermination"] != false
            || result["activation"]["deadlineExceeded"] != false
            || result["activation"]["exitCode"] != 0
            || result["activation"]["status"] != "runtimeObserved"
            || result["activation"]["processId"]
                .as_u64()
                .is_none_or(|id| id == 0)
            || result["activation"]["processId"] != result["activation"]["windowOwnerProcessId"]
            || result["activation"]["observation"]["token"]["UserSid"] != obs.user_sid
            || result["activation"]["observation"]["token"]["TokenSessionId"]
                != result["operator"]["TokenSessionId"])
    {
        return Err("Package-state post-use snapshot lacks a natural recorded root exit.".into());
    }
    let mut changes = PackageStateChanges {
        before: obs.before.status,
        after: obs.after.as_ref().map(|p| p.status),
        comparable: false,
        added: vec![],
        removed: vec![],
        changed: vec![],
    };
    if let Some(after) = obs
        .after
        .as_ref()
        .filter(|p| p.status != PackageStateStatus::Unavailable)
        && obs.before.status != PackageStateStatus::Unavailable
    {
        changes.comparable = true;
        let before: BTreeMap<_, _> = obs
            .before
            .files
            .iter()
            .map(|f| (f.relative_path.to_ascii_lowercase(), f))
            .collect();
        let after: BTreeMap<_, _> = after
            .files
            .iter()
            .map(|f| (f.relative_path.to_ascii_lowercase(), f))
            .collect();
        for (key, file) in &after {
            match before.get(key) {
                None => changes.added.push((**file).clone()),
                Some(previous) if *previous != *file => changes.changed.push((**file).clone()),
                _ => {}
            }
        }
        for (key, file) in &before {
            if !after.contains_key(key) {
                changes.removed.push((**file).clone());
            }
        }
    }
    Ok(Some(changes))
}

fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn safe_path(value: &str) -> bool {
    !value.is_empty()
        && value.split('/').all(|part| {
            !part.is_empty()
                && !part.ends_with(['.', ' '])
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+(). -".contains(&b))
                && !matches!(
                    part.split('.')
                        .next()
                        .unwrap_or("")
                        .to_ascii_uppercase()
                        .as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                )
        })
}

/// Normalize the firmware identity reported by Windows on the chosen test PC.
/// Unknown SMBIOS identities cannot bind a specific worker.
pub fn normalize_msix_worker_id(value: &str) -> Result<String, String> {
    let id = value.trim().to_ascii_lowercase();
    if id.len() != 36
        || id.bytes().enumerate().any(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b != b'-'
            } else {
                !matches!(b, b'0'..=b'9' | b'a'..=b'f')
            }
        })
        || id == "00000000-0000-0000-0000-000000000000"
        || id == "ffffffff-ffff-ffff-ffff-ffffffffffff"
    {
        return Err("Copy the valid test PC ID from its AIW worker.".into());
    }
    Ok(id)
}

impl SignedMsixLifecycleRequest {
    /// The prior basic request bytes remain unchanged when no task was chosen.
    pub fn with_operator_use(
        mut self,
        operator_use: SignedMsixOperatorUse,
    ) -> Result<Self, String> {
        operator_use.validate()?;
        self.schema = if self.package_state_scope.is_some() {
            SIGNED_MSIX_STATE_LIFECYCLE_SCHEMA
        } else if self.internet_client {
            SIGNED_MSIX_INTERNET_CLIENT_LIFECYCLE_SCHEMA
        } else {
            SIGNED_MSIX_OPERATOR_LIFECYCLE_SCHEMA
        }
        .into();
        self.operator_use = Some(operator_use);
        self.validate()?;
        Ok(self)
    }

    pub fn with_operator_artifact(
        mut self,
        contract: aiw_schema::OperatorArtifactContract,
    ) -> Result<Self, String> {
        self.schema = if self.package_state_scope.is_some() {
            SIGNED_MSIX_STATE_LIFECYCLE_SCHEMA
        } else if self.internet_client {
            SIGNED_MSIX_INTERNET_CLIENT_LIFECYCLE_SCHEMA
        } else {
            SIGNED_MSIX_ARTIFACT_LIFECYCLE_SCHEMA
        }
        .into();
        self.operator_artifact = Some(contract);
        self.validate()?;
        Ok(self)
    }

    pub fn with_package_state(mut self, scope: PackageStateScope) -> Result<Self, String> {
        self.schema = SIGNED_MSIX_STATE_LIFECYCLE_SCHEMA.into();
        self.package_state_scope = Some(scope);
        self.validate()?;
        Ok(self)
    }

    pub fn result_schema(&self) -> &'static str {
        if self.package_state_scope.is_some() {
            SIGNED_MSIX_STATE_RESULT_SCHEMA
        } else if self.internet_client {
            SIGNED_MSIX_INTERNET_CLIENT_RESULT_SCHEMA
        } else if self.operator_artifact.is_some() {
            SIGNED_MSIX_ARTIFACT_RESULT_SCHEMA
        } else if self.operator_use.is_some() {
            SIGNED_MSIX_OPERATOR_RESULT_SCHEMA
        } else {
            SIGNED_MSIX_LIFECYCLE_RESULT_SCHEMA
        }
    }

    pub fn is_basic(&self) -> bool {
        self.operator_use.is_none()
            && self.operator_artifact.is_none()
            && matches!(
                self.schema.as_str(),
                SIGNED_MSIX_LIFECYCLE_SCHEMA | SIGNED_MSIX_INTERNET_CLIENT_LIFECYCLE_SCHEMA
            )
    }

    /// Historical omissions apply only to the original fixed x64 basic worker.
    pub fn permits_legacy_fixed_worker(&self) -> bool {
        self.architecture == "x64"
            && self.is_basic()
            && self.schema == SIGNED_MSIX_LIFECYCLE_SCHEMA
            && !self.internet_client
            && self.worker_uuid == crate::MSIX_WORKER_UUID
    }

    pub fn validate(&self) -> Result<(), String> {
        if let Some(scope) = self.package_state_scope.as_ref() {
            if self.schema != SIGNED_MSIX_STATE_LIFECYCLE_SCHEMA
                || !scope.valid()
                || (self.internet_client && self.full_trust)
                || self
                    .operator_artifact
                    .as_ref()
                    .is_some_and(|contract| !contract.valid())
            {
                return Err("Invalid reviewed package-local state scope.".into());
            }
            self.operator_use
                .as_ref()
                .ok_or("Package-state observation requires Use it myself.")?
                .validate()?;
        } else if self.internet_client {
            if self.full_trust
                || self.schema != SIGNED_MSIX_INTERNET_CLIENT_LIFECYCLE_SCHEMA
                || self
                    .operator_artifact
                    .as_ref()
                    .is_some_and(|contract| self.operator_use.is_none() || !contract.valid())
            {
                return Err("Internet client is only available in the explicit restricted MSIX V4 lifecycle.".into());
            }
            if let Some(operator) = self.operator_use.as_ref() {
                operator.validate()?;
            }
        } else {
            match (self.operator_use.as_ref(), self.operator_artifact.as_ref()) {
                (None, None) if self.schema == SIGNED_MSIX_LIFECYCLE_SCHEMA => {}
                (Some(operator), None) if self.schema == SIGNED_MSIX_OPERATOR_LIFECYCLE_SCHEMA => {
                    operator.validate()?
                }
                (Some(operator), Some(contract))
                    if self.schema == SIGNED_MSIX_ARTIFACT_LIFECYCLE_SCHEMA && contract.valid() =>
                {
                    operator.validate()?
                }
                _ => {
                    return Err(
                        "Signed MSIX test mode or reviewed artifact does not match its schema."
                            .into(),
                    );
                }
            }
        }
        let hashes = [
            &self.plan_sha256,
            &self.unsigned_sha256,
            &self.signed_sha256,
            &self.content_sha256,
            &self.manifest_sha256,
            &self.logo_sha256,
            &self.signer_certificate_sha256,
            &self.timestamp_certificate_sha256,
        ];
        let version = self
            .version
            .split('.')
            .map(str::parse::<u16>)
            .collect::<Result<Vec<_>, _>>();
        if normalize_msix_worker_id(&self.worker_uuid).as_deref() != Ok(self.worker_uuid.as_str())
            || hashes.iter().any(|value| !hash(value))
            || self.signed_sha256 == self.unsigned_sha256
            || !(3..=50).contains(&self.package_name.len())
            || !self.package_name.as_bytes()[0].is_ascii_alphanumeric()
            || !self
                .package_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            || !self.publisher.starts_with("CN=")
            || self.publisher.len() > 1024
            || self.publisher.chars().any(char::is_control)
            || !version.is_ok_and(|v| v.len() == 4 && v[0] >= 1)
            || !matches!(self.architecture.as_str(), "x64" | "x86")
            || !safe_path(&self.executable)
            || !self.executable.to_ascii_lowercase().ends_with(".exe")
            || self.payload.is_empty()
        {
            return Err("Invalid signed MSIX lifecycle request.".into());
        }
        let mut paths = BTreeSet::new();
        let mut executable_count = 0;
        for file in &self.payload {
            if !safe_path(&file.source)
                || file.destination != format!("App/{}", file.source)
                || !hash(&file.sha256)
                || !paths.insert(file.destination.to_ascii_lowercase())
            {
                return Err("Invalid reviewed MSIX payload.".into());
            }
            if file.source == self.executable {
                executable_count += 1;
            }
        }
        if executable_count != 1 {
            return Err("Reviewed executable missing from MSIX payload.".into());
        }
        Ok(())
    }
}

/// Validate local DOS spelling before opening a path. A saved receipt is not
/// authority to contact a UNC server or open a device path.
pub fn signed_msix_is_local_dos(path: &Path) -> bool {
    path.to_str().is_some_and(|s| {
        let bytes = s.as_bytes();
        bytes.len() >= 4
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
            && !s[2..].contains(':')
            && !s.contains('/')
            && !s.chars().any(char::is_control)
            && !path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
    })
}

/// Receipt interpretation shared by the worker and retained controller. This
/// remains a consistency check, not independent cryptographic attestation.
pub fn signed_msix_legacy_full_trust_mode_missing(
    request: &SignedMsixLifecycleRequest,
    result: &Value,
) -> bool {
    request.permits_legacy_fixed_worker()
        && request.full_trust
        && result["activation"]["observedRootTokenMode"].is_null()
}

pub fn signed_msix_recorded_pass_matches(
    request: &SignedMsixLifecycleRequest,
    result: &Value,
) -> bool {
    // The fixed earlier lab worker verified its PC before registration but
    // did not publish a separate observed UUID. No new target gets that exception.
    let worker_matches = result["observedWorkerUuid"] == request.worker_uuid
        || (request.permits_legacy_fixed_worker() && result["observedWorkerUuid"].is_null());
    let installation = &result["installation"];
    let activation = &result["activation"];
    let observation = &activation["observation"];
    let token = &observation["token"];
    let operator = &result["operator"];
    let expected_mode = if request.full_trust {
        "nonAppContainer"
    } else {
        "appContainer"
    };
    let expected_integrity = if request.full_trust {
        "S-1-16-8192"
    } else {
        "S-1-16-4096"
    };
    let Some(executable) = request
        .payload
        .iter()
        .find(|file| file.source == request.executable)
    else {
        return false;
    };
    let Some(family) = installation["packageFamilyName"]
        .as_str()
        .filter(|v| !v.is_empty())
    else {
        return false;
    };
    let aumid = format!("{family}!App");
    let Some(package_name) = installation["packageFullName"]
        .as_str()
        .filter(|v| !v.is_empty())
    else {
        return false;
    };
    let Some((family_name, publisher_id)) = family.split_once('_') else {
        return false;
    };
    let expected_full_name = format!(
        "{}_{}_{}__{publisher_id}",
        request.package_name, request.version, request.architecture
    );
    let Some(install_location) = installation["installLocation"]
        .as_str()
        .filter(|path| !path.is_empty())
    else {
        return false;
    };
    let Some(image_path) = observation["imagePath"].as_str() else {
        return false;
    };
    let expected_image = Path::new(install_location)
        .join("App")
        .join(request.executable.replace('/', "\\"));
    let registration_and_image_match = family_name.eq_ignore_ascii_case(&request.package_name)
        && !publisher_id.is_empty()
        && publisher_id.bytes().all(|b| b.is_ascii_alphanumeric())
        && package_name.eq_ignore_ascii_case(&expected_full_name)
        && signed_msix_is_local_dos(Path::new(install_location))
        && expected_image
            .to_str()
            .is_some_and(|path| path.to_lowercase() == image_path.to_lowercase())
        && observation["creationFileTime"]
            .as_u64()
            .is_some_and(|time| time > 0);
    let same_user = token["UserSid"].as_str().is_some_and(|sid| !sid.is_empty())
        && token["UserSid"] == operator["UserSid"];
    let same_session = token["TokenSessionId"]
        .as_u64()
        .is_some_and(|session| session > 0)
        && token["TokenSessionId"] == operator["TokenSessionId"];
    let root_matches = same_user
        && same_session
        && operator["IsElevated"] == false
        && operator["AdministratorsEnabled"] == false
        && operator["IsAppContainer"] == false
        && operator["IntegritySid"] == "S-1-16-8192"
        && token["PackageFullName"] == package_name
        && token["IsElevated"] == false
        && token["AdministratorsEnabled"] == false
        && token["IsAppContainer"] == !request.full_trust
        && token["IntegritySid"] == expected_integrity
        && (request.full_trust
            || recorded_restricted_capabilities(
                request.internet_client,
                activation,
                token,
                &activation["restrictedCapabilityEvidence"],
            ));
    worker_matches
        && registration_and_image_match
        && recorded_architecture_matches(request, activation)
        && result["completed"] == true
        && result["signature"]["status"] == "Valid"
        && result["signature"]["timestampPresent"] == true
        && result["archiveVerified"] == true
        && result["installationTested"] == true
        && installation["status"] == "registered"
        && installation["payloadVerified"] == true
        && activation["status"] == "runtimeObserved"
        && activation["method"] == "IApplicationActivationManager"
        && activation["aumid"] == aumid
        && activation["processId"].as_u64().is_some_and(|pid| pid > 0)
        && (activation["observedRootTokenMode"] == expected_mode
            || signed_msix_legacy_full_trust_mode_missing(request, result))
        && observation["imageSha256"] == executable.sha256
        && (observation["applicationUserModelId"].is_null()
            || observation["applicationUserModelId"] == aumid)
        && root_matches
        && activation["processExitObserved"] == true
        && activation["ownedProcessStopped"] == true
        && activation["exitCode"] == 0
        && activation["deadlineExceeded"] == false
        && activation["forcedTermination"] == false
        && recorded_operator_use_matches(request, activation)
        && result["cleanup"]["status"] == "registrationRemoved"
        && result["cleanup"]["registrationAbsent"] == true
        && (if request.internet_client {
            result["internetClient"] == true
                && recorded_internet_client_window(request, activation, token)
        } else {
            result["internetClient"].is_null()
                && activation["windowRestrictedCapabilityEvidence"].is_null()
                && activation["windowToken"].is_null()
                && activation["windowCreationFileTime"].is_null()
        })
        && ((request.architecture != "x86"
            && request.operator_artifact.is_none()
            && !request.internet_client)
            || recorded_runtime_cleanup_matches(request, result))
        && request.operator_artifact.as_ref().is_none_or(|contract| {
            result["artifactError"].is_null()
                && result["candidateCleanupError"].is_null()
                && result["candidateCleanup"] == "removed"
                && serde_json::to_value(contract).is_ok_and(|expected| {
                    result["operatorArtifact"] == expected && result["verifiedArtifact"] == expected
                })
        })
}

/// New x86 passes and the existing artifact contract require settled worker
/// cleanup and uncontradicted runtime intent. Earlier x64 basic/operator
/// receipts keep their established historical interpretation.
fn recorded_runtime_cleanup_matches(request: &SignedMsixLifecycleRequest, result: &Value) -> bool {
    let runtime = if request.full_trust {
        "mediumIntegrityFullTrust"
    } else {
        "lowIntegrityAppContainer"
    };
    result["expectedRuntime"] == runtime
        && result["error"].is_null()
        && result["activation"]["error"].is_null()
        && result["cleanup"]["error"].is_null()
        && result["workerScriptCleanupError"].is_null()
        && result["workerScriptCleanup"] == "removed"
}
/// The fixed source archive architecture is already reviewed; these are
/// separate actual observations from the held activation process. An x86
/// request on the AMD64 worker cannot infer WOW64 from package metadata.
/// Operator mode repeats the same held-root check at the actual window.
fn recorded_architecture_matches(request: &SignedMsixLifecycleRequest, activation: &Value) -> bool {
    let initial = &activation["observation"]["wow64Architecture"];
    let at_window = &activation["windowWow64Architecture"];
    let exact_i386_on_amd64 = |pair: &Value| {
        pair.as_object().is_some_and(|fields| fields.len() == 2)
            && pair["processMachine"].as_u64() == Some(0x014c)
            && pair["nativeMachine"].as_u64() == Some(0x8664)
    };
    match request.architecture.as_str() {
        "x86" => {
            exact_i386_on_amd64(initial)
                && (if request.operator_use.is_some() {
                    exact_i386_on_amd64(at_window)
                } else {
                    at_window.is_null()
                })
        }
        "x64" => initial.is_null() && at_window.is_null(),
        _ => false,
    }
}
fn recorded_operator_use_matches(request: &SignedMsixLifecycleRequest, activation: &Value) -> bool {
    let Some(operator) = request.operator_use.as_ref() else {
        return true;
    };
    activation["operatorWindowObserved"] == true
        && activation["windowOwnerProcessId"] == activation["processId"]
        && activation["windowWaitElapsedMilliseconds"]
            .as_u64()
            .is_some_and(|elapsed| {
                elapsed <= u64::from(crate::SIGNED_MSIX_WINDOW_WAIT_SECONDS) * 1000
            })
        && activation["operatorSessionElapsedMilliseconds"]
            .as_u64()
            .is_some_and(|elapsed| elapsed <= u64::from(operator.timeout_seconds) * 1000)
        && activation["closeRequested"] == false
}

fn recorded_internet_client_window(
    request: &SignedMsixLifecycleRequest,
    activation: &Value,
    initial: &Value,
) -> bool {
    let window = &activation["windowToken"];
    let evidence = &activation["windowRestrictedCapabilityEvidence"];
    if request.operator_use.is_none() {
        return window.is_null()
            && evidence.is_null()
            && activation["windowCreationFileTime"].is_null();
    }
    // Same retained held root was reobserved at its owned window. No inferred
    // permission from the package manifest or from an earlier token alone.
    activation["windowCreationFileTime"]
        .as_u64()
        .is_some_and(|value| value > 0)
        && activation["windowCreationFileTime"] == activation["observation"]["creationFileTime"]
        && [
            "UserSid",
            "TokenSessionId",
            "PackageFullName",
            "IsElevated",
            "AdministratorsEnabled",
            "IsAppContainer",
            "IntegritySid",
            "AppContainerSid",
            "TokenType",
        ]
        .iter()
        .all(|field| !initial[*field].is_null() && window[*field] == initial[*field])
        && recorded_restricted_capabilities(true, activation, window, evidence)
}
fn recorded_restricted_capabilities(
    internet_client: bool,
    activation: &Value,
    token: &Value,
    evidence: &Value,
) -> bool {
    let Some(sid) = activation["expectedAppContainerSid"].as_str() else {
        return false;
    };
    let Some(hash) = sid.strip_prefix("S-1-15-2-") else {
        return false;
    };
    if hash.split('-').count() != 7
        || hash
            .split('-')
            .any(|part| part.parse::<u32>().map_or(true, |n| n.to_string() != part))
        || token["AppContainerSid"] != sid
        || token["TokenType"] != 1
    {
        return false;
    }
    let capability_sid = format!("S-1-15-3-{hash}");
    let Some(raw) = token["Capabilities"].as_array() else {
        return false;
    };
    let intrinsic = raw
        .iter()
        .filter(|entry| entry["Sid"] == capability_sid && entry["Attributes"] == 4)
        .count();
    let internet = raw
        .iter()
        .filter(|entry| entry["Sid"] == INTERNET_CLIENT_CAPABILITY_SID && entry["Attributes"] == 4)
        .count();
    intrinsic <= 1
        && internet == if internet_client { 1 } else { 0 }
        && raw.len() == intrinsic + internet
        && (if internet_client {
            evidence["expectedInternetClientCapabilitySid"] == INTERNET_CLIENT_CAPABILITY_SID
                && evidence["internetClientCapabilityCount"] == 1
        } else {
            evidence["expectedInternetClientCapabilitySid"].is_null()
                && evidence["internetClientCapabilityCount"].is_null()
        })
        && evidence["rosterObserved"] == true
        && evidence["matches"] == true
        && evidence["expectedPackageCapabilitySid"] == capability_sid
        && evidence["rawCapabilityCount"] == raw.len()
        && evidence["intrinsicPackageCapabilityCount"] == intrinsic
        && evidence["additionalCapabilityCount"] == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn package_state_request_and_report_are_opt_in_bound_and_bounded() {
        use serde_json::json;
        let original = request();
        assert!(
            serde_json::to_value(&original)
                .unwrap()
                .get("packageStateScope")
                .is_none()
        );
        assert!(
            original
                .clone()
                .with_package_state(PackageStateScope {
                    relative_path: "App".into()
                })
                .is_err()
        );
        let operator = original
            .with_operator_use(SignedMsixOperatorUse {
                timeout_seconds: 60,
                task: "Use settings".into(),
            })
            .unwrap();
        for bad in [
            "",
            "../Other",
            "/absolute",
            "A//B",
            "A/CON",
            "A.",
            "C:/Other",
            "A\\B",
        ] {
            assert!(
                operator
                    .clone()
                    .with_package_state(PackageStateScope {
                        relative_path: bad.into()
                    })
                    .is_err()
            );
        }
        let scope = PackageStateScope {
            relative_path: "AIW/Scenario".into(),
        };
        let reviewed = operator.with_package_state(scope.clone()).unwrap();
        assert_eq!(reviewed.schema, SIGNED_MSIX_STATE_LIFECYCLE_SCHEMA);
        assert_eq!(reviewed.result_schema(), SIGNED_MSIX_STATE_RESULT_SCHEMA);
        let mut wrong = reviewed.clone();
        wrong.schema = SIGNED_MSIX_OPERATOR_LIFECYCLE_SCHEMA.into();
        assert!(wrong.validate().is_err());
        let family = format!("{}_abcd", reviewed.package_name);
        let full = format!(
            "{}_{}_{}__abcd",
            reviewed.package_name, reviewed.version, reviewed.architecture
        );
        let file = |path: &str, sha: &str| json!({"relativePath":path,"sizeBytes":5,"sha256":sha.repeat(64)});
        let mut report = json!({
            "packageStateScope":scope,
            "packageStateObservation":{"packageFamilyName":family,"userSid":"S-1-5-21-1",
              "before":{"status":"complete","files":[file("keep.bin","a"),file("old.bin","a"),file("change.bin","a")]},
              "after":{"status":"complete","files":[file("keep.bin","a"),file("new.bin","b"),file("change.bin","b")]}},
            "observedWorkerUuid":reviewed.worker_uuid,"installation":{"status":"registered","payloadVerified":true,"packageFamilyName":family,"packageFullName":full},
            "operator":{"UserSid":"S-1-5-21-1","IsElevated":false,"AdministratorsEnabled":false,"IsAppContainer":false,"IntegritySid":"S-1-16-8192","TokenSessionId":1},
            "activation":{"operatorWindowObserved":true,"processExitObserved":true,"ownedProcessStopped":true,"closeRequested":false,"forcedTermination":false,"deadlineExceeded":false,"exitCode":0,"status":"runtimeObserved",
              "processId":100,"windowOwnerProcessId":100,"observation":{"token":{"UserSid":"S-1-5-21-1","TokenSessionId":1}}}
        });
        let changes = signed_msix_package_state_changes(&reviewed, &report)
            .unwrap()
            .unwrap();
        assert!(changes.comparable);
        assert_eq!(changes.added[0].relative_path, "new.bin");
        assert_eq!(changes.removed[0].relative_path, "old.bin");
        assert_eq!(changes.changed[0].relative_path, "change.bin");
        let saved = report.clone();
        report["packageStateObservation"]["after"]["files"][0]["relativePath"] = json!("../bad");
        assert!(signed_msix_package_state_changes(&reviewed, &report).is_err());
        report = saved.clone();
        report["activation"]["forcedTermination"] = json!(true);
        assert!(signed_msix_package_state_changes(&reviewed, &report).is_err());
        report = saved.clone();
        report["packageStateObservation"]["userSid"] = json!("S-1-5-21-2");
        assert!(signed_msix_package_state_changes(&reviewed, &report).is_err());
        report = saved.clone();
        report["packageStateObservation"]["after"] = json!({"status":"unavailable","files":[]});
        let changes = signed_msix_package_state_changes(&reviewed, &report)
            .unwrap()
            .unwrap();
        assert!(!changes.comparable && changes.added.is_empty() && changes.removed.is_empty());
        report = saved;
        report["packageStateObservation"]["after"] = Value::Null;
        assert!(
            !signed_msix_package_state_changes(&reviewed, &report)
                .unwrap()
                .unwrap()
                .comparable
        );
    }

    fn request() -> SignedMsixLifecycleRequest {
        SignedMsixLifecycleRequest {
            schema: SIGNED_MSIX_LIFECYCLE_SCHEMA.into(),
            worker_uuid: crate::MSIX_WORKER_UUID.into(),
            plan_sha256: "a".repeat(64),
            unsigned_sha256: "b".repeat(64),
            signed_sha256: "c".repeat(64),
            content_sha256: "d".repeat(64),
            package_name: "AIW.Test".into(),
            publisher: "CN=Test".into(),
            version: "1.0.0.0".into(),
            architecture: "x64".into(),
            full_trust: true,
            internet_client: false,
            executable: "bin/tool.exe".into(),
            manifest_sha256: "e".repeat(64),
            logo_sha256: "f".repeat(64),
            signer_certificate_sha256: "1".repeat(64),
            timestamp_certificate_sha256: "2".repeat(64),
            payload: vec![SignedMsixPayload {
                source: "bin/tool.exe".into(),
                destination: "App/bin/tool.exe".into(),
                size: 12,
                sha256: "3".repeat(64),
            }],
            operator_use: None,
            operator_artifact: None,
            package_state_scope: None,
        }
    }
    #[test]
    fn operator_request_requires_explicit_version_bounded_task_and_unchanged_basic_shape() {
        let basic = request();
        assert!(
            serde_json::to_value(&basic)
                .unwrap()
                .get("internetClient")
                .is_none()
        );
        for explicit in [serde_json::Value::Bool(false), serde_json::Value::Null] {
            let mut wire = serde_json::to_value(&basic).unwrap();
            wire["internetClient"] = explicit;
            assert!(serde_json::from_value::<SignedMsixLifecycleRequest>(wire).is_err());
        }
        let mut internet = basic.clone();
        internet.internet_client = true;
        assert!(internet.validate().is_err());
        internet.schema = SIGNED_MSIX_INTERNET_CLIENT_LIFECYCLE_SCHEMA.into();
        assert!(internet.validate().is_err()); // Full trust never implies capability.
        internet.full_trust = false;
        internet.validate().unwrap();
        assert_eq!(
            internet.result_schema(),
            SIGNED_MSIX_INTERNET_CLIENT_RESULT_SCHEMA
        );
        assert!(internet.is_basic() && !internet.permits_legacy_fixed_worker());
        let internet = internet
            .with_operator_use(SignedMsixOperatorUse {
                timeout_seconds: 120,
                task: "Open and close normally.".into(),
            })
            .unwrap();
        assert_eq!(
            internet.schema,
            SIGNED_MSIX_INTERNET_CLIENT_LIFECYCLE_SCHEMA
        );
        let mut mislabeled = internet.clone();
        mislabeled.schema = SIGNED_MSIX_OPERATOR_LIFECYCLE_SCHEMA.into();
        assert!(mislabeled.validate().is_err());
        let mut unlabeled = internet;
        unlabeled.internet_client = false;
        assert!(unlabeled.validate().is_err());
        assert!(
            serde_json::to_value(&basic)
                .unwrap()
                .get("operatorUse")
                .is_none()
        );
        let operator = basic
            .clone()
            .with_operator_use(SignedMsixOperatorUse {
                timeout_seconds: 120,
                task: "Open the application and close it normally.".into(),
            })
            .unwrap();
        assert_eq!(operator.result_schema(), SIGNED_MSIX_OPERATOR_RESULT_SCHEMA);
        assert!(!operator.is_basic());
        let mut wrong = operator.clone();
        wrong.schema = SIGNED_MSIX_LIFECYCLE_SCHEMA.into();
        assert!(wrong.validate().is_err());
        let mut wrong = operator.clone();
        wrong.operator_use = None;
        assert!(wrong.validate().is_err());
        for seconds in [0, 29, 601, u32::MAX] {
            let mut wrong = operator.clone();
            wrong.operator_use.as_mut().unwrap().timeout_seconds = seconds;
            assert!(wrong.validate().is_err());
        }
        for task in ["", " task ", "two\nlines", "\u{1b}"] {
            let mut wrong = operator.clone();
            wrong.operator_use.as_mut().unwrap().task = task.into();
            assert!(wrong.validate().is_err());
        }
        assert!(basic.is_basic());
    }

    #[test]
    fn artifact_request_requires_an_explicit_operator_and_preserves_old_wire_bytes() {
        let basic = request();
        let operator = basic
            .clone()
            .with_operator_use(SignedMsixOperatorUse {
                timeout_seconds: 60,
                task: "Save and close the selected application.".into(),
            })
            .unwrap();
        for historical in [&basic, &operator] {
            assert!(
                serde_json::to_value(historical)
                    .unwrap()
                    .get("operatorArtifact")
                    .is_none()
            );
            let reread: SignedMsixLifecycleRequest =
                serde_json::from_slice(&serde_json::to_vec(historical).unwrap()).unwrap();
            assert_eq!(&reread, historical);
        }
        let contract = aiw_schema::OperatorArtifactContract {
            input: Some(aiw_schema::OperatorArtifactFile {
                leaf: "input.txt".into(),
                sha256: "a".repeat(64),
                size_bytes: 8,
            }),
            output: aiw_schema::OperatorArtifactFile {
                leaf: "saved.txt".into(),
                sha256: "b".repeat(64),
                size_bytes: 9,
            },
        };
        assert!(basic.with_operator_artifact(contract.clone()).is_err());
        let measured = operator.with_operator_artifact(contract.clone()).unwrap();
        assert_eq!(measured.schema, SIGNED_MSIX_ARTIFACT_LIFECYCLE_SCHEMA);
        assert_eq!(measured.result_schema(), SIGNED_MSIX_ARTIFACT_RESULT_SCHEMA);
        assert_eq!(measured.operator_artifact, Some(contract));
        assert!(!measured.is_basic());
        let mut drift = measured.clone();
        drift.schema = SIGNED_MSIX_OPERATOR_LIFECYCLE_SCHEMA.into();
        assert!(drift.validate().is_err());
        let mut drift = measured.clone();
        drift.operator_artifact = None;
        assert!(drift.validate().is_err());
        let mut drift = measured.clone();
        drift.operator_use = None;
        assert!(drift.validate().is_err());
        let mut drift = measured;
        drift.operator_artifact.as_mut().unwrap().output.leaf = "../outside.txt".into();
        assert!(drift.validate().is_err());
    }

    #[test]
    fn x86_lifecycle_reuses_explicit_architecture_and_requires_measured_wow64_at_actual_boundaries()
    {
        let old = request();
        assert!(old.permits_legacy_fixed_worker());
        let old_bytes = serde_json::to_vec(&old).unwrap();
        let mut x86 = old.clone();
        x86.architecture = "x86".into();
        x86.validate().unwrap();
        assert_eq!(x86.schema, old.schema);
        assert_eq!(x86.result_schema(), old.result_schema());
        assert!(!x86.permits_legacy_fixed_worker());
        assert_ne!(serde_json::to_vec(&x86).unwrap(), old_bytes);
        assert_eq!(serde_json::to_vec(&old).unwrap(), old_bytes);
        let pair = serde_json::json!({"processMachine":0x014c, "nativeMachine":0x8664});
        let mut activation = serde_json::json!({"observation":{"wow64Architecture":pair}});
        assert!(recorded_architecture_matches(&x86, &activation));
        assert!(!recorded_architecture_matches(&old, &activation));
        let guided = x86
            .clone()
            .with_operator_use(SignedMsixOperatorUse {
                timeout_seconds: 120,
                task: "Open and close".into(),
            })
            .unwrap();
        assert!(!recorded_architecture_matches(&guided, &activation));
        activation["windowWow64Architecture"] = pair.clone();
        assert!(recorded_architecture_matches(&guided, &activation));
        assert!(!recorded_architecture_matches(&x86, &activation));
        let measured = guided
            .clone()
            .with_operator_artifact(aiw_schema::OperatorArtifactContract {
                input: None,
                output: aiw_schema::OperatorArtifactFile {
                    leaf: "saved.txt".into(),
                    sha256: "a".repeat(64),
                    size_bytes: 1,
                },
            })
            .unwrap();
        assert!(recorded_architecture_matches(&measured, &activation));
        for wrong in [
            serde_json::Value::Null,
            serde_json::json!({"processMachine":0x014c,"nativeMachine":0xaa64}),
            serde_json::json!({"processMachine":0,"nativeMachine":0x8664}),
            serde_json::json!({"processMachine":"332","nativeMachine":34404}),
            serde_json::json!({"processMachine":332,"nativeMachine":34404,"extra":true}),
        ] {
            let mut drift = activation.clone();
            drift["observation"]["wow64Architecture"] = wrong.clone();
            assert!(!recorded_architecture_matches(&guided, &drift));
            let mut drift = activation.clone();
            drift["windowWow64Architecture"] = wrong;
            assert!(!recorded_architecture_matches(&guided, &drift));
        }
        assert!(recorded_architecture_matches(&old, &serde_json::json!({})));
        let mut invalid = x86;
        invalid.architecture = "arm64".into();
        assert!(invalid.validate().is_err());
    }
    #[test]
    fn request_is_closed_and_binds_only_reviewed_ordinary_payload() {
        let good = request();
        good.validate().unwrap();
        let mut wrong = good.clone();
        wrong.payload[0].destination = "App/../unrelated.exe".into();
        assert!(wrong.validate().is_err());
        let mut wrong = good.clone();
        wrong.executable = "bin/other.exe".into();
        assert!(wrong.validate().is_err());
        let mut wrong = good.clone();
        wrong.full_trust = false;
        wrong.validate().unwrap();
        let mut wrong = good.clone();
        wrong.worker_uuid = "different".into();
        assert!(wrong.validate().is_err());
        wrong.worker_uuid = "12345678-1234-4321-8765-012345abcdef".into();
        wrong.validate().unwrap();
        for invalid in [
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            "12345678-1234-4321-8765-012345ABCDEF",
            " 12345678-1234-4321-8765-012345abcdef ",
        ] {
            wrong.worker_uuid = invalid.into();
            assert!(wrong.validate().is_err());
        }
        assert_eq!(
            normalize_msix_worker_id(" 12345678-1234-4321-8765-012345ABCDEF\n").unwrap(),
            "12345678-1234-4321-8765-012345abcdef"
        );
        let mut wrong = good.clone();
        wrong.payload.push(wrong.payload[0].clone());
        assert!(wrong.validate().is_err());
        let mut extra = serde_json::to_value(good).unwrap();
        extra["script"] = serde_json::json!("arbitrary");
        assert!(serde_json::from_value::<SignedMsixLifecycleRequest>(extra).is_err());
    }
}
