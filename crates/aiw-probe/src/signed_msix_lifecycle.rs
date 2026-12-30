//! A portable candidate's closed, app-neutral lifecycle test handoff.
//! A request is reviewed data and does not itself prove execution or isolation.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const SIGNED_MSIX_LIFECYCLE_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle/v1";
pub const SIGNED_MSIX_OPERATOR_LIFECYCLE_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle/v2";
pub const SIGNED_MSIX_LIFECYCLE_RESULT_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle-result/v1";
pub const SIGNED_MSIX_OPERATOR_RESULT_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle-result/v2";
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

/// Read-only projection of the exact native V1 plan, used only after the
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
    pub executable: String,
    pub manifest_sha256: String,
    pub logo_sha256: String,
    pub signer_certificate_sha256: String,
    pub timestamp_certificate_sha256: String,
    pub payload: Vec<SignedMsixPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_use: Option<SignedMsixOperatorUse>,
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
        self.schema = SIGNED_MSIX_OPERATOR_LIFECYCLE_SCHEMA.into();
        self.operator_use = Some(operator_use);
        self.validate()?;
        Ok(self)
    }

    pub fn result_schema(&self) -> &'static str {
        if self.operator_use.is_some() {
            SIGNED_MSIX_OPERATOR_RESULT_SCHEMA
        } else {
            SIGNED_MSIX_LIFECYCLE_RESULT_SCHEMA
        }
    }

    pub fn is_basic(&self) -> bool {
        self.operator_use.is_none() && self.schema == SIGNED_MSIX_LIFECYCLE_SCHEMA
    }

    pub fn validate(&self) -> Result<(), String> {
        match self.operator_use.as_ref() {
            None if self.schema == SIGNED_MSIX_LIFECYCLE_SCHEMA => {}
            Some(operator) if self.schema == SIGNED_MSIX_OPERATOR_LIFECYCLE_SCHEMA => {
                operator.validate()?
            }
            _ => {
                return Err("The signed MSIX test request does not match its declared mode.".into());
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
            || self.architecture != "x64"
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

#[cfg(test)]
mod tests {
    use super::*;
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
        }
    }
    #[test]
    fn operator_request_requires_explicit_version_bounded_task_and_unchanged_basic_shape() {
        let basic = request();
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
