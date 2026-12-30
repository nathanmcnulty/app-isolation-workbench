//! Bounded, best-effort sampled members of the admitted operator root's owned
//! job. This is neither a process-tree inventory nor complete descendant/token
//! coverage. Latest measurements are summarized by PID AND creation time.
use aiw_token::{IntegrityEvidence, TokenEvidence, TokenType};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::operator_execution::{OperatorProcessObservation, OperatorSessionGuestRequest};

pub const SAMPLED_JOB_MEMBERS_SCHEMA: &str = "aiw.dev/sampled-job-members/v0alpha1";
pub const MAX_SAMPLED_JOB_MEMBERS: usize = 24;
pub const MAX_JOB_MEMBER_SLOTS_PER_SAMPLE: u32 = 16;
pub const MAX_JOB_MEMBER_ENUMERATED_SLOTS_PER_SAMPLE: u32 = 64;
pub const MAX_JOB_MEMBER_SAMPLE_ATTEMPTS: u32 = 662;

fn creation_time(value: &str) -> Option<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == value)
}

fn image_leaf_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !matches!(value, "." | "..")
        && !value.contains(['\\', '/', ':'])
        && !value.chars().any(char::is_control)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SampledJobToken {
    pub user_sid: String,
    pub token_type: TokenType,
    pub integrity: IntegrityEvidence,
    pub is_app_container: bool,
    pub app_container_sid: Option<String>,
    pub is_elevated: bool,
    pub capability_count: u32,
}
impl SampledJobToken {
    /// Project the independently measured held process token into the bounded
    /// member summary. Invalid/unrepresentable observations remain unknown.
    pub fn from_evidence(token: &TokenEvidence) -> Option<Self> {
        if token.schema_version != aiw_token::TOKEN_EVIDENCE_SCHEMA_VERSION
            || token.impersonation_level.is_some()
        {
            return None;
        }
        let sampled = Self {
            user_sid: token.user_sid.clone(),
            token_type: token.token_type,
            integrity: token.integrity.clone(),
            is_app_container: token.is_app_container,
            app_container_sid: token.app_container_sid.clone(),
            is_elevated: token.is_elevated,
            capability_count: u32::try_from(token.capabilities.len()).ok()?,
        };
        sampled.valid().then_some(sampled)
    }
    fn valid(&self) -> bool {
        crate::assessment_observation::canonical_token_sid(&self.user_sid)
            && self.token_type == TokenType::Primary
            && self.integrity.sid == format!("S-1-16-{}", self.integrity.rid)
            && self.integrity.level == aiw_token::classify_integrity_rid(self.integrity.rid)
            && self.is_app_container == self.app_container_sid.is_some()
            && self.app_container_sid.as_ref().is_none_or(|sid| {
                crate::assessment_observation::canonical_token_sid(sid)
                    && sid.starts_with("S-1-15-2-")
            })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SampledJobMember {
    pub process_id: u32,
    pub creation_time_100ns: String,
    pub image_name: Option<String>,
    pub process_session_id: Option<u32>,
    pub token_session_id: Option<u32>,
    pub token: Option<SampledJobToken>,
    pub first_sample_ms: u32,
    pub last_sample_ms: u32,
    pub sample_count: u32,
    pub observations_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SampledJobMembers {
    pub schema_version: String,
    pub attempted_samples: u32,
    pub completed_samples: u32,
    pub truncated_samples: u32,
    pub member_attempts: u32,
    pub unavailable_member_samples: u32,
    pub disappeared_member_samples: u32,
    pub omitted_member_samples: u32,
    pub skipped_known_member_slots: u32,
    pub elapsed_ms: u32,
    pub sampling_budget_exhausted: bool,
    pub members: Vec<SampledJobMember>,
}

impl SampledJobMembers {
    /// Validate receipt-bound observations against the known, separately
    /// verified root and the exact reviewed sampling lifetime. Missing or
    /// changing member observations do not substitute for root evidence.
    pub fn validate_for(
        &self,
        root: &OperatorProcessObservation,
        request: &OperatorSessionGuestRequest,
    ) -> Result<(), String> {
        let reviewed_ms = request.session.total_timeout_seconds().saturating_mul(1000);
        self.validate(root.process_id, &root.creation_time_100ns, reviewed_ms)
    }
    fn validate(
        &self,
        root_pid: u32,
        root_creation_time: &str,
        reviewed_ms: u32,
    ) -> Result<(), String> {
        let invalid = || "sampled job-member bounds, identity or accounting differ".to_owned();
        if root_pid == 0
            || creation_time(root_creation_time).is_none()
            || self.schema_version != SAMPLED_JOB_MEMBERS_SCHEMA
            || self.attempted_samples == 0
            || self.attempted_samples > MAX_JOB_MEMBER_SAMPLE_ATTEMPTS
            || self.completed_samples > self.attempted_samples
            || self.truncated_samples > self.attempted_samples
            || self.elapsed_ms > reviewed_ms
            || self.attempted_samples > self.elapsed_ms / 1000 + 1
            || self.members.len() > MAX_SAMPLED_JOB_MEMBERS
            || self.member_attempts
                > self
                    .completed_samples
                    .saturating_mul(MAX_JOB_MEMBER_SLOTS_PER_SAMPLE)
            || u64::from(self.member_attempts) + u64::from(self.skipped_known_member_slots)
                > u64::from(self.completed_samples)
                    * u64::from(MAX_JOB_MEMBER_ENUMERATED_SLOTS_PER_SAMPLE)
            || ((self.omitted_member_samples > 0 || self.skipped_known_member_slots > 0)
                && self.truncated_samples == 0)
        {
            return Err(invalid());
        }
        let mut previous = None;
        let mut counted = u64::from(self.unavailable_member_samples)
            + u64::from(self.disappeared_member_samples)
            + u64::from(self.omitted_member_samples);
        for member in &self.members {
            let Some(creation) = creation_time(&member.creation_time_100ns) else {
                return Err(invalid());
            };
            let identity = (member.process_id, creation);
            if member.process_id == 0
                || member.process_id == root_pid
                || previous.is_some_and(|p| p >= identity)
                || member.sample_count == 0
                || member.sample_count > self.completed_samples
                || member.first_sample_ms > member.last_sample_ms
                || member.last_sample_ms > self.elapsed_ms
                || ((member.sample_count == 1) != (member.first_sample_ms == member.last_sample_ms))
                || member.last_sample_ms.saturating_sub(member.first_sample_ms)
                    < member.sample_count.saturating_sub(1).saturating_mul(1000)
                || (member.observations_changed && member.sample_count < 2)
                || member
                    .image_name
                    .as_deref()
                    .is_some_and(|name| !image_leaf_ok(name))
                || member.token.as_ref().is_some_and(|token| !token.valid())
            {
                return Err(invalid());
            }
            previous = Some(identity);
            counted += u64::from(member.sample_count);
        }
        if counted != u64::from(self.member_attempts) {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aiw_token::{ElevationType, IntegrityLevel};

    fn token() -> TokenEvidence {
        TokenEvidence {
            schema_version: aiw_token::TOKEN_EVIDENCE_SCHEMA_VERSION.into(),
            process_id: 21,
            token_type: TokenType::Primary,
            impersonation_level: None,
            user_sid: "S-1-5-18".into(),
            integrity: IntegrityEvidence {
                sid: "S-1-16-16384".into(),
                rid: 16384,
                level: IntegrityLevel::System,
            },
            is_app_container: false,
            app_container_sid: None,
            is_elevated: true,
            elevation_type: ElevationType::Default,
            capabilities: vec![],
            restricted_sid_count: 0,
        }
    }

    pub(super) fn sampled() -> SampledJobMembers {
        SampledJobMembers {
            schema_version: SAMPLED_JOB_MEMBERS_SCHEMA.into(),
            attempted_samples: 3,
            completed_samples: 2,
            truncated_samples: 2,
            member_attempts: 5,
            unavailable_member_samples: 1,
            disappeared_member_samples: 1,
            omitted_member_samples: 1,
            skipped_known_member_slots: 20,
            elapsed_ms: 2000,
            sampling_budget_exhausted: false,
            members: vec![SampledJobMember {
                process_id: 21,
                creation_time_100ns: "123456789012345678".into(),
                image_name: Some("helper.exe".into()),
                process_session_id: Some(0),
                token_session_id: Some(0),
                token: SampledJobToken::from_evidence(&token()),
                first_sample_ms: 0,
                last_sample_ms: 1000,
                sample_count: 2,
                observations_changed: true,
            }],
        }
    }

    #[test]
    fn sampled_job_members_bind_bounds_accounting_and_exact_root_lifetime() {
        let sample = sampled();
        sample.validate(42, "12345", 30000).unwrap();
        // The exact root process handle remains held through the sampled
        // window, and its PID is never counted in the native roster.
        assert!(sample.validate(21, "12345", 30000).is_err());
        assert!(sample.validate(21, "123456789012345678", 30000).is_err());
        // Reused non-root PIDs remain distinct observed lifetimes.
        let mut reused = sample.clone();
        let mut member = reused.members[0].clone();
        member.creation_time_100ns = "123456789012345679".into();
        member.first_sample_ms = 2000;
        member.last_sample_ms = 2000;
        member.sample_count = 1;
        member.observations_changed = false;
        reused.members.push(member);
        reused.member_attempts += 1;
        reused.completed_samples += 1;
        reused.validate(42, "12345", 30000).unwrap();
        assert_eq!(
            serde_json::from_value::<SampledJobMembers>(serde_json::to_value(&sample).unwrap())
                .unwrap(),
            sample
        );
        let mut altered = sample.clone();
        altered.member_attempts += 1;
        assert!(altered.validate(42, "12345", 30000).is_err());
        let mut altered = sample.clone();
        altered.truncated_samples = 0;
        assert!(altered.validate(42, "12345", 30000).is_err());
        let mut altered = sample.clone();
        altered.elapsed_ms = 30001;
        assert!(altered.validate(42, "12345", 30000).is_err());
        let mut altered = sample.clone();
        altered.attempted_samples = 4;
        assert!(altered.validate(42, "12345", 30000).is_err());
        let mut altered = sample.clone();
        altered.skipped_known_member_slots = 124;
        assert!(altered.validate(42, "12345", 30000).is_err());
        let mut altered = sample.clone();
        altered.members[0].last_sample_ms = 2001;
        assert!(altered.validate(42, "12345", 30000).is_err());
        let mut altered = sample.clone();
        altered.members[0].last_sample_ms = 999;
        assert!(altered.validate(42, "12345", 30000).is_err());
        let mut altered = sample.clone();
        altered.attempted_samples = 0;
        altered.completed_samples = 0;
        altered.truncated_samples = 0;
        altered.member_attempts = 0;
        altered.unavailable_member_samples = 0;
        altered.disappeared_member_samples = 0;
        altered.omitted_member_samples = 0;
        altered.skipped_known_member_slots = 0;
        altered.members.clear();
        altered.elapsed_ms = 0;
        assert!(altered.validate(42, "12345", 30000).is_err());
        let mut altered = sample.clone();
        altered.members[0].creation_time_100ns = "012345".into();
        assert!(altered.validate(42, "12345", 30000).is_err());
        let mut altered = sample.clone();
        altered.members[0].image_name = Some(r"C:\private\helper.exe".into());
        assert!(altered.validate(42, "12345", 30000).is_err());
        let mut altered = sample.clone();
        altered.members.push(altered.members[0].clone());
        altered.member_attempts += 2;
        assert!(altered.validate(42, "12345", 30000).is_err());
        let mut altered = sample.clone();
        altered.members[0].token = None;
        altered.members[0].image_name = None;
        altered.sampling_budget_exhausted = true;
        altered.validate(42, "12345", 30000).unwrap();
    }

    #[test]
    fn sampled_job_token_requires_canonical_sid_and_consistent_integrity() {
        let raw = token();
        let observed = SampledJobToken::from_evidence(&raw).unwrap();
        assert_eq!(observed.integrity.level, IntegrityLevel::System);
        assert!(observed.is_elevated);
        let mut altered = raw.clone();
        altered.user_sid = "S-1-05-18".into();
        assert!(SampledJobToken::from_evidence(&altered).is_none());
        let mut altered = raw.clone();
        altered.integrity.level = IntegrityLevel::Medium;
        assert!(SampledJobToken::from_evidence(&altered).is_none());
        let mut altered = raw.clone();
        altered.is_app_container = true;
        assert!(SampledJobToken::from_evidence(&altered).is_none());
        let mut altered = raw.clone();
        altered.app_container_sid = Some("S-1-15-2-1-2-3-4-5-6-7".into());
        assert!(SampledJobToken::from_evidence(&altered).is_none());
        altered.is_app_container = true;
        assert!(SampledJobToken::from_evidence(&altered).is_some());
        let mut altered = raw.clone();
        altered.token_type = TokenType::Impersonation;
        assert!(SampledJobToken::from_evidence(&altered).is_none());
    }

    fn request() -> OperatorSessionGuestRequest {
        use aiw_schema::ScenarioStep;
        let (mut project, _, manifest) = crate::assessment::tests::fixture();
        project.candidates.truncate(1);
        let steps = &mut project.scenarios[0].steps;
        let close = steps.pop().unwrap();
        steps.extend([
            ScenarioStep::WaitForProcess {
                image: "tool.exe".into(),
                timeout_seconds: 30,
            },
            ScenarioStep::WaitForUserClose {
                timeout_seconds: 60,
            },
            close,
        ]);
        let session =
            crate::operator_session::compile_operator_session(&project, "workflow", &manifest)
                .unwrap();
        OperatorSessionGuestRequest::new(
            "sampled-run",
            "12345678-1234-abcd-9876-1234567890ab",
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            session,
        )
        .unwrap()
    }

    #[test]
    fn sampled_job_members_preserve_historical_bytes_and_do_not_replace_root_verdict() {
        use crate::operator_execution::OperatorSessionObservation;
        let request = request();
        let mut observation = OperatorSessionObservation::empty(&request);
        // Exact historical serialized field order and omissions; the new
        // optional evidence must not alter legacy result/request identity.
        let legacy = format!(
            r#"{{"schemaVersion":"{}","requestSha256":"{}","sourceManifestSha256":"{}","semanticSha256":"{}","sourceStaged":false,"agentSessionId":null,"standardContext":null,"process":null,"windowObserved":false,"exitCode":null,"jobEmpty":null,"accountCleanup":{{"environmentDestroyed":null,"profileUnloaded":null,"accountDeleted":null,"errors":[]}},"error":null}}"#,
            observation.schema_version,
            observation.request_sha256,
            observation.source_manifest_sha256,
            observation.semantic_sha256
        );
        assert_eq!(serde_json::to_string(&observation).unwrap(), legacy);
        assert_eq!(
            serde_json::from_str::<OperatorSessionObservation>(&legacy).unwrap(),
            observation
        );
        observation.error = Some("did not launch".into());
        observation.validate_for(&request).unwrap();
        observation.sampled_job_members = Some(sampled());
        assert!(observation.validate_for(&request).is_err());
        observation.error = None;
        observation.source_staged = true;
        observation.agent_session_id = Some(1);
        let user = "S-1-5-21-1-2-3-1001";
        observation.standard_context = Some(crate::StandardUserRuntimeContext {
            user_sid: user.into(),
            profile_path: crate::STANDARD_USER_PROFILE_PATH.into(),
            roaming_app_data: r"C:\Users\AiwStandardUser\AppData\Roaming".into(),
            local_app_data: r"C:\Users\AiwStandardUser\AppData\Local".into(),
            administrators_enabled: false,
        });
        let root_token = TokenEvidence {
            process_id: 42,
            user_sid: user.into(),
            integrity: IntegrityEvidence {
                sid: "S-1-16-8192".into(),
                rid: 8192,
                level: IntegrityLevel::Medium,
            },
            is_elevated: false,
            ..token()
        };
        observation.process = Some(OperatorProcessObservation {
            process_id: 42,
            creation_time_100ns: "12345".into(),
            process_session_id: 1,
            token_session_id: 1,
            image_sha256: request.session.sha256.clone(),
            image_size_bytes: request.session.size_bytes,
            token: root_token,
            administrator_group_present: None,
            wow64_architecture: None,
        });
        observation.window_observed = true;
        observation.exit_code = Some(0);
        observation.job_empty = Some(true);
        observation.account_cleanup = crate::assessment_observation::AssessmentAccountCleanup {
            environment_destroyed: Some(true),
            profile_unloaded: Some(true),
            account_deleted: Some(true),
            errors: vec![],
        };
        // Deliberately different sampled account, elevation, integrity and
        // session, plus gaps. This is independent member evidence, not policy.
        assert!(observation.passed());
        observation.validate_for(&request).unwrap();
        // Even the full bounded roster with maximum-length escaped image
        // labels and long actual-token SID fields fits the existing 64 KiB
        // result transport. No larger evidence/output limit is needed.
        let mut capped = observation.clone();
        let mut full = sampled();
        full.attempted_samples = 2;
        full.completed_samples = 2;
        full.truncated_samples = 0;
        full.elapsed_ms = 1000;
        full.member_attempts = MAX_SAMPLED_JOB_MEMBERS as u32;
        full.unavailable_member_samples = 0;
        full.disappeared_member_samples = 0;
        full.omitted_member_samples = 0;
        full.skipped_known_member_slots = 0;
        let template = full.members.pop().unwrap();
        for index in 0..MAX_SAMPLED_JOB_MEMBERS {
            let mut member = template.clone();
            member.process_id = 100 + index as u32;
            member.image_name = Some("\"".repeat(256));
            member.first_sample_ms = if index < 12 { 0 } else { 1000 };
            member.last_sample_ms = member.first_sample_ms;
            member.sample_count = 1;
            member.observations_changed = false;
            let token = member.token.as_mut().unwrap();
            token.user_sid = format!("S-1-281474976710655{}", "-4294967295".repeat(15));
            token.app_container_sid = Some(format!("S-1-15-2{}", "-4294967295".repeat(14)));
            token.is_app_container = true;
            full.members.push(member);
        }
        capped.sampled_job_members = Some(full);
        capped.validate_for(&request).unwrap();
        assert!(serde_json::to_vec(&capped).unwrap().len() + 1 < 64 * 1024);
        observation
            .sampled_job_members
            .as_mut()
            .unwrap()
            .member_attempts += 1;
        assert!(observation.passed());
        assert!(observation.validate_for(&request).is_err());
    }
}
