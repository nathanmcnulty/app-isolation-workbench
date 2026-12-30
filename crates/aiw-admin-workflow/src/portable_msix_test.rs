//! Shared, local-data-only handoff and result binding for a verified signed MSIX.
//! A retained worker report is not a signature or independent attestation.
pub use aiw_probe::SignedMsixLifecycleRequest;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

const JSON_LIMIT: u64 = 4 * 1024 * 1024;
const RESULT_SCHEMA: &str = "aiw.dev/signed-msix-lifecycle-result/v1";

pub fn encode_request(request: &SignedMsixLifecycleRequest) -> Result<(Vec<u8>, String)> {
    request.validate().map_err(anyhow::Error::msg)?;
    let bytes = serde_json::to_vec_pretty(request)?;
    if bytes.len() as u64 > JSON_LIMIT {
        bail!("The reviewed test request exceeds the supported size.");
    }
    let pin = hex::encode(Sha256::digest(&bytes));
    Ok((bytes, pin))
}

fn read_json(path: &Path) -> Result<(Vec<u8>, String)> {
    if !crate::portable_msix_receipts::is_local_dos(path) {
        bail!("Choose an ordinary local test file.");
    }
    let held = aiw_windows_platform::hold_existing_fixed_file(path)?;
    let file = aiw_windows_platform::HeldApplicationFile::open_bounded(held.path(), JSON_LIMIT)?;
    let bytes = file.read_bounded(JSON_LIMIT)?;
    let pin = file.observation().sha256.clone();
    file.revalidate()?;
    held.revalidate()?;
    Ok((bytes, pin))
}

pub fn load_request(path: &Path) -> Result<(SignedMsixLifecycleRequest, String)> {
    let (bytes, pin) = read_json(path)?;
    let request: SignedMsixLifecycleRequest =
        serde_json::from_slice(&bytes).context("Invalid retained test request.")?;
    request.validate().map_err(anyhow::Error::msg)?;
    Ok((request, pin))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetainedTestReport {
    pub request_sha256: String,
    pub request: SignedMsixLifecycleRequest,
    pub result: Value,
}

pub fn load_report(
    request: SignedMsixLifecycleRequest,
    pin: String,
    result_path: &Path,
) -> Result<RetainedTestReport> {
    let (bytes, _) = read_json(result_path)?;
    let result: Value =
        serde_json::from_slice(&bytes).context("Invalid retained worker report.")?;
    validate_report(&request, &pin, &result)?;
    Ok(RetainedTestReport {
        request_sha256: pin,
        request,
        result,
    })
}

fn validate_report(request: &SignedMsixLifecycleRequest, pin: &str, result: &Value) -> Result<()> {
    request.validate().map_err(anyhow::Error::msg)?;
    let mode = if request.full_trust {
        "mediumIntegrityFullTrust"
    } else {
        "lowIntegrityAppContainer"
    };
    let observed = if request.full_trust {
        "nonAppContainer"
    } else {
        "appContainer"
    };
    let status = result["status"].as_str().unwrap_or_default();
    if result["schema"] != RESULT_SCHEMA
        || result["requestSha256"] != pin
        || result["planSha256"] != request.plan_sha256
        || result["signedSha256"] != request.signed_sha256
        || result["isolationTested"] != false
        || !matches!(status, "passed" | "failed" | "inconclusive" | "incomplete")
        || (status != "incomplete"
            && (result["workerUuid"] != request.worker_uuid || result["expectedRuntime"] != mode))
        || (status == "incomplete"
            && !result["workerUuid"].is_null()
            && result["workerUuid"] != request.worker_uuid)
    {
        bail!("The report does not belong to this exact test request, signed package or test PC.");
    }
    // The report is the worker's recorded statement, not independently
    // authenticated evidence. Refuse an internally contradictory pass.
    if status == "passed"
        && (result["archiveVerified"] != true
            || result["installation"]["payloadVerified"] != true
            || result["activation"]["status"] != "runtimeObserved"
            || result["activation"]["observedRootTokenMode"] != observed
            || result["activation"]["ownedProcessStopped"] != true
            || result["activation"]["exitCode"] != 0
            || result["activation"]["deadlineExceeded"] != false
            || result["activation"]["forcedTermination"] != false
            || result["cleanup"]["registrationAbsent"] != true
            || (!result["observedWorkerUuid"].is_null()
                && result["observedWorkerUuid"] != request.worker_uuid))
    {
        bail!("The retained report has an inconsistent recorded pass.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request() -> SignedMsixLifecycleRequest {
        serde_json::from_value(json!({
            "schema":"aiw.dev/signed-msix-lifecycle/v1","workerUuid":"12345678-1234-4321-8765-012345abcdef",
            "planSha256":"a".repeat(64),"unsignedSha256":"b".repeat(64),"signedSha256":"c".repeat(64),
            "contentSha256":"d".repeat(64),"packageName":"AIW.Test","publisher":"CN=Test","version":"1.0.0.0",
            "architecture":"x64","fullTrust":false,"executable":"tool.exe","manifestSha256":"e".repeat(64),
            "logoSha256":"f".repeat(64),"signerCertificateSha256":"1".repeat(64),"timestampCertificateSha256":"2".repeat(64),
            "payload":[{"source":"tool.exe","destination":"App/tool.exe","size":1,"sha256":"3".repeat(64)}]
        })).unwrap()
    }

    #[test]
    fn report_matches_exact_request_and_does_not_promote_inconsistent_pass() {
        let request = request();
        let (bytes, pin) = encode_request(&request).unwrap();
        assert_eq!(
            serde_json::from_slice::<SignedMsixLifecycleRequest>(&bytes).unwrap(),
            request
        );
        let mut report = json!({
            "schema":RESULT_SCHEMA,"requestSha256":pin,"planSha256":request.plan_sha256,
            "signedSha256":request.signed_sha256,"workerUuid":request.worker_uuid,
            "observedWorkerUuid":request.worker_uuid,"status":"passed","expectedRuntime":"lowIntegrityAppContainer",
            "isolationTested":false,"archiveVerified":true,"installation":{"payloadVerified":true},
            "activation":{"status":"runtimeObserved","observedRootTokenMode":"appContainer","ownedProcessStopped":true,
                "exitCode":0,"deadlineExceeded":false,"forcedTermination":false},
            "cleanup":{"registrationAbsent":true}
        });
        validate_report(&request, &pin, &report).unwrap();
        assert!(validate_report(&request, &"0".repeat(64), &report).is_err());
        report["workerUuid"] = json!("other");
        assert!(validate_report(&request, &pin, &report).is_err());
        report["workerUuid"] = json!(request.worker_uuid);
        report["observedWorkerUuid"] = json!("other");
        assert!(validate_report(&request, &pin, &report).is_err());
        report["observedWorkerUuid"] = json!(request.worker_uuid);
        report["activation"]["observedRootTokenMode"] = json!("nonAppContainer");
        assert!(validate_report(&request, &pin, &report).is_err());
        report["status"] = json!("failed");
        validate_report(&request, &pin, &report).unwrap();
        report["isolationTested"] = json!(true);
        assert!(validate_report(&request, &pin, &report).is_err());
        let incomplete = json!({"schema":RESULT_SCHEMA,"requestSha256":pin,"planSha256":request.plan_sha256,
            "signedSha256":request.signed_sha256,"status":"incomplete","isolationTested":false});
        validate_report(&request, &pin, &incomplete).unwrap();
    }
}
