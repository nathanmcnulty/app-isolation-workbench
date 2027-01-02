//! Shared, local-data-only handoff and result binding for a verified signed MSIX.
//! A retained worker report is not a signature or independent attestation.
pub use aiw_probe::{
    PackageStateScope, SIGNED_MSIX_ARTIFACT_DATA_SUBPATH, SIGNED_MSIX_OPERATOR_INPUT_FILE,
    SIGNED_MSIX_OPERATOR_OUTPUT_FILE, SignedMsixLifecycleRequest, SignedMsixOperatorUse,
};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

const JSON_LIMIT: u64 = 4 * 1024 * 1024;

pub fn encode_request(request: &SignedMsixLifecycleRequest) -> Result<(Vec<u8>, String)> {
    request.validate().map_err(anyhow::Error::msg)?;
    let bytes = serde_json::to_vec_pretty(request)?;
    if bytes.len() as u64 > JSON_LIMIT {
        bail!("The reviewed test request exceeds the supported size.");
    }
    let pin = hex::encode(Sha256::digest(&bytes));
    Ok((bytes, pin))
}

struct HeldTestJson {
    location: aiw_windows_platform::HeldExistingFixedFile,
    file: aiw_windows_platform::HeldApplicationFile,
}
impl HeldTestJson {
    fn open(path: &Path) -> Result<Self> {
        if !crate::portable_msix_receipts::is_local_dos(path) {
            bail!("Choose an ordinary local test file.");
        }
        let location = aiw_windows_platform::hold_existing_fixed_file(path)?;
        let file =
            aiw_windows_platform::HeldApplicationFile::open_bounded(location.path(), JSON_LIMIT)?;
        let held = Self { location, file };
        held.revalidate()?;
        Ok(held)
    }

    fn bytes(&self) -> Result<Vec<u8>> {
        let bytes = self.file.read_bounded(JSON_LIMIT)?;
        self.revalidate()?;
        Ok(bytes)
    }

    fn revalidate(&self) -> Result<()> {
        self.file.revalidate()?;
        self.location.revalidate()?;
        if self.location.identity()? != self.file.observation().identity {
            bail!("Retained JSON identity changed.");
        }
        Ok(())
    }
}

/// Exact held original request and its digest, retained through related
/// archive, input, returned report and output verification.
pub struct HeldTestRequest {
    request: SignedMsixLifecycleRequest,
    pin: String,
    custody: HeldTestJson,
}
impl HeldTestRequest {
    pub fn request(&self) -> &SignedMsixLifecycleRequest {
        &self.request
    }
    pub fn pin(&self) -> &str {
        &self.pin
    }
    pub fn revalidate(&self) -> Result<()> {
        self.custody.revalidate()
    }
}

pub fn hold_request(path: &Path) -> Result<HeldTestRequest> {
    let custody = HeldTestJson::open(path)?;
    let request: SignedMsixLifecycleRequest =
        serde_json::from_slice(&custody.bytes()?).context("Invalid retained test request.")?;
    request.validate().map_err(anyhow::Error::msg)?;
    let pin = custody.file.observation().sha256.clone();
    Ok(HeldTestRequest {
        request,
        pin,
        custody,
    })
}

pub fn load_request(path: &Path) -> Result<(SignedMsixLifecycleRequest, String)> {
    let held = hold_request(path)?;
    Ok((held.request, held.pin))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetainedTestReport {
    pub request_sha256: String,
    pub request: SignedMsixLifecycleRequest,
    pub result: Value,
    pub legacy_worker_id_unobserved: bool,
    pub legacy_root_mode_from_token: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_state_changes: Option<aiw_probe::PackageStateChanges>,
}

pub fn load_report(
    request: SignedMsixLifecycleRequest,
    pin: String,
    result_path: &Path,
) -> Result<RetainedTestReport> {
    // Hold the returned report's existing parent and file while confirming
    // its fixed sibling artifact. Never open a location supplied by result JSON.
    let report_location = HeldTestJson::open(result_path)?;
    let result: Value = serde_json::from_slice(&report_location.bytes()?)
        .context("Invalid retained worker report.")?;
    validate_report(&request, &pin, &result)?;
    let retained_artifact = if let Some(contract) = &request.operator_artifact {
        let parent = result_path
            .parent()
            .context("Returned report folder is missing.")?;
        let output = parent.join(SIGNED_MSIX_OPERATOR_OUTPUT_FILE);
        if result["status"] == "passed" {
            Some(crate::operator_artifact::hold_reviewed_operator_file(
                &output,
                &contract.output,
            )?)
        } else {
            match std::fs::symlink_metadata(&output) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                _ => {
                    bail!("An unsuccessful file check cannot contain an accepted output artifact.")
                }
            }
        }
    } else {
        None
    };
    report_location.revalidate()?;
    if let Some(artifact) = &retained_artifact {
        artifact.revalidate()?;
    }
    let legacy_worker_id_unobserved =
        request.permits_legacy_fixed_worker() && result["observedWorkerUuid"].is_null();
    let legacy_root_mode_from_token = result["status"] == "passed"
        && aiw_probe::signed_msix_legacy_full_trust_mode_missing(&request, &result);
    let package_state_changes = aiw_probe::signed_msix_package_state_changes(&request, &result)
        .map_err(anyhow::Error::msg)?;
    Ok(RetainedTestReport {
        request_sha256: pin,
        request,
        result,
        legacy_worker_id_unobserved,
        legacy_root_mode_from_token,
        package_state_changes,
    })
}

fn validate_report(request: &SignedMsixLifecycleRequest, pin: &str, result: &Value) -> Result<()> {
    request.validate().map_err(anyhow::Error::msg)?;
    let mode = if request.full_trust {
        "mediumIntegrityFullTrust"
    } else {
        "lowIntegrityAppContainer"
    };
    let status = result["status"].as_str().unwrap_or_default();
    if result["schema"] != request.result_schema()
        || (if request.internet_client {
            result["internetClient"] != true
        } else {
            result.get("internetClient").is_some()
        })
        || result["operatorUse"] != serde_json::to_value(&request.operator_use)?
        || result["operatorArtifact"] != serde_json::to_value(&request.operator_artifact)?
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
    let expected_artifact = serde_json::to_value(&request.operator_artifact)?;
    if status == "passed" && request.operator_artifact.is_some() {
        if result["verifiedArtifact"] != expected_artifact {
            bail!("The recorded file check does not match the reviewed artifact.");
        }
    } else if !result["verifiedArtifact"].is_null() {
        bail!("A failed or non-file-check lifecycle cannot claim a verified artifact.");
    }
    aiw_probe::signed_msix_package_state_changes(request, result).map_err(anyhow::Error::msg)?;
    // The report is the worker's recorded statement, not independently
    // authenticated evidence. Refuse an internally contradictory pass.
    if status == "passed" && !aiw_probe::signed_msix_recorded_pass_matches(request, result) {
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
        let token = json!({"PackageFullName":"AIW.Test_1.0.0.0_x64__q1fhfzcjv9wt6","IsElevated":false,"AdministratorsEnabled":false,
            "IsAppContainer":true,"IntegritySid":"S-1-16-4096","UserSid":"S-1-5-21-1","TokenSessionId":1,
            "TokenType":1,"AppContainerSid":"S-1-15-2-1-2-3-4-5-6-7",
            "Capabilities":[{"Sid":"S-1-15-3-1-2-3-4-5-6-7","Attributes":4}]});
        let capabilities = json!({"rosterObserved":true,"matches":true,"rawCapabilityCount":1,
            "intrinsicPackageCapabilityCount":1,"additionalCapabilityCount":0,
            "expectedPackageCapabilitySid":"S-1-15-3-1-2-3-4-5-6-7"});
        let activation = json!({"status":"runtimeObserved","observedRootTokenMode":"appContainer",
            "ownedProcessStopped":true,"processExitObserved":true,"method":"IApplicationActivationManager",
            "aumid":"AIW.Test_q1fhfzcjv9wt6!App","processId":321,"exitCode":0,"deadlineExceeded":false,"forcedTermination":false,
            "expectedAppContainerSid":"S-1-15-2-1-2-3-4-5-6-7","restrictedCapabilityEvidence":capabilities,
            "observation":{"imageSha256":"3".repeat(64),"creationFileTime":123456,
                "imagePath":r"c:\program files\windowsapps\AIW.Test_1.0.0.0_x64__q1fhfzcjv9wt6\App\tool.exe",
                "applicationUserModelId":"AIW.Test_q1fhfzcjv9wt6!App","token":token}});
        let operator = json!({"UserSid":"S-1-5-21-1","TokenSessionId":1,"IsElevated":false,
            "AdministratorsEnabled":false,"IsAppContainer":false,"IntegritySid":"S-1-16-8192"});
        let report = json!({
            "schema":aiw_probe::SIGNED_MSIX_LIFECYCLE_RESULT_SCHEMA,"requestSha256":pin,"planSha256":request.plan_sha256,
            "signedSha256":request.signed_sha256,"workerUuid":request.worker_uuid,
            "observedWorkerUuid":request.worker_uuid,"status":"passed","expectedRuntime":"lowIntegrityAppContainer",
            "isolationTested":false,"archiveVerified":true,"installationTested":true,"completed":true,
            "signature":{"status":"Valid","timestampPresent":true},
            "installation":{"status":"registered","payloadVerified":true,"packageFullName":"AIW.Test_1.0.0.0_x64__q1fhfzcjv9wt6","packageFamilyName":"AIW.Test_q1fhfzcjv9wt6",
                "installLocation":r"C:\Program Files\WindowsApps\AIW.Test_1.0.0.0_x64__q1fhfzcjv9wt6"},
            "operator":operator,"activation":activation,"cleanup":{"status":"registrationRemoved","registrationAbsent":true}
        });
        validate_report(&request, &pin, &report).unwrap();
        assert!(validate_report(&request, &"0".repeat(64), &report).is_err());
        let mut internet = request.clone();
        internet.internet_client = true;
        internet.schema = aiw_probe::SIGNED_MSIX_INTERNET_CLIENT_LIFECYCLE_SCHEMA.into();
        let (_, internet_pin) = encode_request(&internet).unwrap();
        let mut internet_report = report.clone();
        internet_report["schema"] = json!(internet.result_schema());
        internet_report["requestSha256"] = json!(internet_pin);
        internet_report["internetClient"] = json!(true);
        internet_report["workerScriptCleanup"] = json!("removed");
        let cap = &mut internet_report["activation"]["restrictedCapabilityEvidence"];
        cap["expectedInternetClientCapabilitySid"] = json!("S-1-15-3-1");
        cap["internetClientCapabilityCount"] = json!(1);
        cap["rawCapabilityCount"] = json!(2);
        internet_report["activation"]["observation"]["token"]["Capabilities"]
            .as_array_mut()
            .unwrap()
            .push(json!({"Sid":"S-1-15-3-1","Attributes":4}));
        validate_report(&internet, &internet_pin, &internet_report).unwrap();
        // The intrinsic package capability is Windows-provided and optional,
        // distinct from the explicit reviewed Internet client SID.
        let mut no_intrinsic = internet_report.clone();
        no_intrinsic["activation"]["observation"]["token"]["Capabilities"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        no_intrinsic["activation"]["restrictedCapabilityEvidence"]["rawCapabilityCount"] = json!(1);
        no_intrinsic["activation"]["restrictedCapabilityEvidence"]["intrinsicPackageCapabilityCount"] =
            json!(0);
        validate_report(&internet, &internet_pin, &no_intrinsic).unwrap();
        for raw in [
            json!([]),
            json!([{"Sid":"S-1-15-3-1","Attributes":0}]),
            json!([{"Sid":"S-1-15-3-1","Attributes":4},{"Sid":"S-1-15-3-1","Attributes":4}]),
            json!([{"Sid":"S-1-15-3-1","Attributes":4},{"Sid":"S-1-15-3-3","Attributes":4}]),
        ] {
            let mut bad = internet_report.clone();
            bad["activation"]["observation"]["token"]["Capabilities"] = raw;
            assert!(validate_report(&internet, &internet_pin, &bad).is_err());
        }
        let mut bad = internet_report.clone();
        bad["internetClient"] = Value::Null;
        assert!(validate_report(&internet, &internet_pin, &bad).is_err());
        let mut bad = internet_report.clone();
        bad["activation"]["restrictedCapabilityEvidence"]["internetClientCapabilityCount"] =
            json!(0);
        assert!(validate_report(&internet, &internet_pin, &bad).is_err());
        let mut bad = internet_report.clone();
        bad["workerScriptCleanup"] = json!("retained");
        assert!(validate_report(&internet, &internet_pin, &bad).is_err());
        let internet_operator = internet
            .clone()
            .with_operator_use(aiw_probe::SignedMsixOperatorUse {
                task: "Open and close normally.".into(),
                timeout_seconds: 120,
            })
            .unwrap();
        let (_, operator_pin) = encode_request(&internet_operator).unwrap();
        let mut operator_report = internet_report.clone();
        operator_report["requestSha256"] = json!(operator_pin);
        operator_report["operatorUse"] =
            serde_json::to_value(&internet_operator.operator_use).unwrap();
        let activation = &mut operator_report["activation"];
        activation["operatorWindowObserved"] = json!(true);
        activation["windowOwnerProcessId"] = activation["processId"].clone();
        activation["windowWaitElapsedMilliseconds"] = json!(100);
        activation["operatorSessionElapsedMilliseconds"] = json!(500);
        activation["closeRequested"] = json!(false);
        activation["windowCreationFileTime"] =
            activation["observation"]["creationFileTime"].clone();
        activation["windowToken"] = activation["observation"]["token"].clone();
        activation["windowRestrictedCapabilityEvidence"] =
            activation["restrictedCapabilityEvidence"].clone();
        validate_report(&internet_operator, &operator_pin, &operator_report).unwrap();
        // An actual failed V4 worker may measure the required enabled SID
        // and additional unexplained capabilities before refusing the root.
        // Reopen those facts without promoting a matching-capability claim.
        let mut mismatch = operator_report.clone();
        let raw = mismatch["activation"]["observation"]["token"]["Capabilities"]
            .as_array_mut()
            .unwrap();
        raw.extend([
            json!({"Sid":"S-1-15-3-1024-1-2-3-4-5-6-7-8","Attributes":4}),
            json!({"Sid":"S-1-15-3-1024-8-7-6-5-4-3-2-1","Attributes":4}),
        ]);
        let evidence = &mut mismatch["activation"]["restrictedCapabilityEvidence"];
        evidence["rawCapabilityCount"] = json!(4);
        evidence["additionalCapabilityCount"] = json!(2);
        evidence["matches"] = json!(false);
        // Even with all other positive operator facts, the unexpected
        // capabilities are not an approved roster and cannot pass.
        assert!(validate_report(&internet_operator, &operator_pin, &mismatch).is_err());
        mismatch["status"] = json!("failed");
        let activation = &mut mismatch["activation"];
        activation["status"] = json!("runtimeMismatch");
        activation["error"] = json!("Actual root capability roster differs");
        activation["operatorWindowObserved"] = json!(false);
        activation["processExitObserved"] = json!(false);
        for field in [
            "windowToken",
            "windowRestrictedCapabilityEvidence",
            "windowCreationFileTime",
            "windowOwnerProcessId",
            "windowWaitElapsedMilliseconds",
            "operatorSessionElapsedMilliseconds",
            "exitCode",
            "ownedProcessStopped",
        ] {
            activation[field] = Value::Null;
        }
        validate_report(&internet_operator, &operator_pin, &mismatch).unwrap();
        assert_eq!(
            mismatch["activation"]["restrictedCapabilityEvidence"]["internetClientCapabilityCount"],
            1
        );
        assert_eq!(
            mismatch["activation"]["restrictedCapabilityEvidence"]["additionalCapabilityCount"],
            2
        );
        assert_eq!(
            mismatch["activation"]["observation"]["token"]["Capabilities"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        assert!(mismatch["activation"]["windowToken"].is_null());
        for field in [
            "windowCreationFileTime",
            "windowToken",
            "windowRestrictedCapabilityEvidence",
        ] {
            let mut bad = operator_report.clone();
            bad["activation"][field] = Value::Null;
            assert!(
                validate_report(&internet_operator, &operator_pin, &bad).is_err(),
                "{field}"
            );
        }
        let mut bad = operator_report.clone();
        bad["activation"]["windowCreationFileTime"] = json!(999999);
        assert!(validate_report(&internet_operator, &operator_pin, &bad).is_err());
        let mut bad = operator_report.clone();
        bad["activation"]["windowToken"]["TokenSessionId"] = json!(9);
        assert!(validate_report(&internet_operator, &operator_pin, &bad).is_err());
        let mut bad = operator_report.clone();
        bad["activation"]["windowToken"]["Capabilities"] = json!([]);
        assert!(validate_report(&internet_operator, &operator_pin, &bad).is_err());
        // Same existing request/receipt schemas; x86 needs actual held
        // I386-on-AMD64 evidence, never inferred from registration identity.
        let mut x86 = request.clone();
        x86.architecture = "x86".into();
        let (_, x86_pin) = encode_request(&x86).unwrap();
        let mut x86_report = report.clone();
        x86_report["requestSha256"] = json!(x86_pin);
        x86_report["workerScriptCleanup"] = json!("removed");
        x86_report["installation"]["packageFullName"] =
            json!("AIW.Test_1.0.0.0_x86__q1fhfzcjv9wt6");
        x86_report["installation"]["installLocation"] =
            json!(r"C:\Program Files\WindowsApps\AIW.Test_1.0.0.0_x86__q1fhfzcjv9wt6");
        x86_report["activation"]["observation"]["imagePath"] =
            json!(r"c:\program files\windowsapps\AIW.Test_1.0.0.0_x86__q1fhfzcjv9wt6\App\tool.exe");
        x86_report["activation"]["observation"]["token"]["PackageFullName"] =
            x86_report["installation"]["packageFullName"].clone();
        assert!(validate_report(&x86, &x86_pin, &x86_report).is_err());
        let wow = json!({"processMachine":332,"nativeMachine":34404});
        x86_report["activation"]["observation"]["wow64Architecture"] = wow.clone();
        validate_report(&x86, &x86_pin, &x86_report).unwrap();
        for (field, wrong) in [
            ("expectedRuntime", json!("mediumIntegrityFullTrust")),
            ("error", json!("unexpected error")),
            (
                "workerScriptCleanupError",
                json!("unexpected cleanup error"),
            ),
            ("workerScriptCleanup", Value::Null),
            ("workerScriptCleanup", json!("retained")),
        ] {
            let mut bad = x86_report.clone();
            bad[field] = wrong;
            assert!(
                !aiw_probe::signed_msix_recorded_pass_matches(&x86, &bad),
                "x86 contradiction {field}"
            );
            assert!(validate_report(&x86, &x86_pin, &bad).is_err());
        }
        for section in ["activation", "cleanup"] {
            let mut bad = x86_report.clone();
            bad[section]["error"] = json!("unexpected error");
            assert!(
                !aiw_probe::signed_msix_recorded_pass_matches(&x86, &bad),
                "x86 contradiction {section}"
            );
            assert!(validate_report(&x86, &x86_pin, &bad).is_err());
        }
        let mut mismatch = x86_report.clone();
        mismatch["activation"]["observation"]["wow64Architecture"]["nativeMachine"] = json!(0xaa64);
        assert!(validate_report(&x86, &x86_pin, &mismatch).is_err());
        mismatch["status"] = json!("failed");
        validate_report(&x86, &x86_pin, &mismatch).unwrap();
        let mut mismatch = report.clone();
        mismatch["activation"]["observation"]["wow64Architecture"] = wow.clone();
        assert!(validate_report(&request, &pin, &mismatch).is_err());

        let mut x86_full = x86.clone();
        x86_full.full_trust = true;
        let (_, full_pin) = encode_request(&x86_full).unwrap();
        let mut full_report = x86_report.clone();
        full_report["requestSha256"] = json!(full_pin);
        full_report["expectedRuntime"] = json!("mediumIntegrityFullTrust");
        full_report["activation"]["observedRootTokenMode"] = json!("nonAppContainer");
        full_report["activation"]["expectedAppContainerSid"] = Value::Null;
        full_report["activation"]["restrictedCapabilityEvidence"] = Value::Null;
        full_report["activation"]["observation"]["token"]["IsAppContainer"] = json!(false);
        full_report["activation"]["observation"]["token"]["IntegritySid"] = json!("S-1-16-8192");
        full_report["activation"]["observation"]["token"]["AppContainerSid"] = Value::Null;
        full_report["activation"]["observation"]["token"]["Capabilities"] = json!([]);
        validate_report(&x86_full, &full_pin, &full_report).unwrap();

        // The historical fixed worker never grants x86 an inferred mode or
        // unobserved PC identity. Both actual observations remain mandatory.
        x86_full.worker_uuid = aiw_probe::MSIX_WORKER_UUID.into();
        let (_, fixed_pin) = encode_request(&x86_full).unwrap();
        full_report["requestSha256"] = json!(fixed_pin);
        full_report["workerUuid"] = json!(x86_full.worker_uuid);
        full_report["observedWorkerUuid"] = json!(x86_full.worker_uuid);
        validate_report(&x86_full, &fixed_pin, &full_report).unwrap();
        let mut missing = full_report.clone();
        missing["observedWorkerUuid"] = Value::Null;
        assert!(validate_report(&x86_full, &fixed_pin, &missing).is_err());
        let mut missing = full_report.clone();
        missing["activation"]["observedRootTokenMode"] = Value::Null;
        assert!(!aiw_probe::signed_msix_legacy_full_trust_mode_missing(
            &x86_full, &missing
        ));
        assert!(validate_report(&x86_full, &fixed_pin, &missing).is_err());

        // An operator window needs a second independently recorded WOW64
        // pair on the same eligible held root, including saved-file mode.
        let x86_guided = x86
            .clone()
            .with_operator_use(aiw_probe::SignedMsixOperatorUse {
                timeout_seconds: 120,
                task: "Open and close".into(),
            })
            .unwrap();
        let (_, x86_guided_pin) = encode_request(&x86_guided).unwrap();
        let mut window_report = x86_report.clone();
        window_report["schema"] = json!(x86_guided.result_schema());
        window_report["requestSha256"] = json!(x86_guided_pin);
        window_report["operatorUse"] = json!(x86_guided.operator_use);
        window_report["activation"]["operatorWindowObserved"] = json!(true);
        window_report["activation"]["windowOwnerProcessId"] = json!(321);
        window_report["activation"]["windowWaitElapsedMilliseconds"] = json!(341);
        window_report["activation"]["operatorSessionElapsedMilliseconds"] = json!(7000);
        window_report["activation"]["closeRequested"] = json!(false);
        assert!(validate_report(&x86_guided, &x86_guided_pin, &window_report).is_err());
        window_report["activation"]["windowWow64Architecture"] = wow.clone();
        validate_report(&x86_guided, &x86_guided_pin, &window_report).unwrap();
        let x86_artifact = x86_guided
            .clone()
            .with_operator_artifact(
                serde_json::from_value(
                    json!({"output":{"leaf":"saved.txt","sha256":"a".repeat(64),"sizeBytes":1}}),
                )
                .unwrap(),
            )
            .unwrap();
        let (_, artifact_pin) = encode_request(&x86_artifact).unwrap();
        let mut artifact_report = window_report.clone();
        artifact_report["schema"] = json!(x86_artifact.result_schema());
        artifact_report["requestSha256"] = json!(artifact_pin);
        artifact_report["operatorArtifact"] = json!(x86_artifact.operator_artifact);
        artifact_report["verifiedArtifact"] = json!(x86_artifact.operator_artifact);
        artifact_report["workerScriptCleanup"] = json!("removed");
        artifact_report["candidateCleanup"] = json!("removed");
        validate_report(&x86_artifact, &artifact_pin, &artifact_report).unwrap();
        artifact_report["activation"]["windowWow64Architecture"] = Value::Null;
        assert!(validate_report(&x86_artifact, &artifact_pin, &artifact_report).is_err());
        artifact_report["status"] = json!("failed");
        assert!(
            validate_report(&x86_artifact, &artifact_pin, &artifact_report).is_err(),
            "failed result must not retain an accepted file"
        );
        artifact_report["verifiedArtifact"] = Value::Null;
        validate_report(&x86_artifact, &artifact_pin, &artifact_report).unwrap();

        let guided = request
            .clone()
            .with_operator_use(aiw_probe::SignedMsixOperatorUse {
                timeout_seconds: 120,
                task: "Use the application and close it normally.".into(),
            })
            .unwrap();
        let (_, guided_pin) = encode_request(&guided).unwrap();
        let mut guided_report = report.clone();
        guided_report["schema"] = json!(guided.result_schema());
        guided_report["operatorUse"] = json!(guided.operator_use);
        guided_report["requestSha256"] = json!(guided_pin);
        guided_report["activation"]["operatorWindowObserved"] = json!(true);
        guided_report["activation"]["windowOwnerProcessId"] = json!(321);
        guided_report["activation"]["windowWaitElapsedMilliseconds"] = json!(341);
        guided_report["activation"]["operatorSessionElapsedMilliseconds"] = json!(7000);
        guided_report["activation"]["closeRequested"] = json!(false);
        validate_report(&guided, &guided_pin, &guided_report).unwrap();
        assert!(validate_report(&request, &pin, &guided_report).is_err());

        let output_bytes = b"expected output";
        let output_hash = hex::encode(Sha256::digest(output_bytes));
        let artifact: aiw_schema::OperatorArtifactContract = serde_json::from_value(json!({
            "output":{"leaf":"saved.txt","sha256":output_hash,"sizeBytes":output_bytes.len()}
        }))
        .unwrap();
        let measured = guided
            .clone()
            .with_operator_artifact(artifact.clone())
            .unwrap();
        let (_, measured_pin) = encode_request(&measured).unwrap();
        let mut measured_report = guided_report.clone();
        measured_report["schema"] = json!(measured.result_schema());
        measured_report["requestSha256"] = json!(measured_pin);
        measured_report["operatorArtifact"] = json!(artifact);
        measured_report["verifiedArtifact"] = json!(artifact);
        measured_report["workerScriptCleanup"] = json!("removed");
        measured_report["candidateCleanup"] = json!("removed");
        validate_report(&measured, &measured_pin, &measured_report).unwrap();
        // Worker and retained verifier must both refuse contradictory passes
        // even when the reviewed file claims exactly matching bytes.
        for field in [
            "error",
            "artifactError",
            "workerScriptCleanupError",
            "candidateCleanupError",
            "expectedRuntime",
        ] {
            let mut contradiction = measured_report.clone();
            contradiction[field] = json!("unexpected value");
            assert!(
                !aiw_probe::signed_msix_recorded_pass_matches(&measured, &contradiction),
                "{field}"
            );
            assert!(
                validate_report(&measured, &measured_pin, &contradiction).is_err(),
                "{field}"
            );
        }
        for scope in ["activation", "cleanup"] {
            let mut contradiction = measured_report.clone();
            contradiction[scope]["error"] = json!("unexpected failure");
            assert!(
                !aiw_probe::signed_msix_recorded_pass_matches(&measured, &contradiction),
                "{scope}"
            );
            assert!(
                validate_report(&measured, &measured_pin, &contradiction).is_err(),
                "{scope}"
            );
        }
        let mut optional_metadata = measured_report.clone();
        optional_metadata["activation"]["observation"]["applicationIdError"] =
            json!("Optional metadata unavailable");
        optional_metadata["cleanup"]["installLocationProbeError"] =
            json!("Optional metadata unavailable");
        validate_report(&measured, &measured_pin, &optional_metadata).unwrap();
        let mut refused = measured_report.clone();
        refused["status"] = json!("failed");
        assert!(validate_report(&measured, &measured_pin, &refused).is_err());
        refused["verifiedArtifact"] = Value::Null;
        validate_report(&measured, &measured_pin, &refused).unwrap();
        let mut refused = measured_report.clone();
        refused["candidateCleanup"] = json!("unverified");
        assert!(validate_report(&measured, &measured_pin, &refused).is_err());
        let mut refused = measured_report.clone();
        refused["verifiedArtifact"]["output"]["sha256"] = json!("0".repeat(64));
        assert!(validate_report(&measured, &measured_pin, &refused).is_err());

        // Reopening independently measures the returned fixed sibling rather
        // than trusting the worker's claimed digest or a path in JSON.
        let executable = std::env::current_exe().unwrap();
        let parent = executable
            .parent()
            .unwrap()
            .join(format!("aiw-signed-view-{}", crate::nonce()));
        std::fs::create_dir(&parent).unwrap();
        let request_path = parent.join("request.json");
        std::fs::write(&request_path, encode_request(&measured).unwrap().0).unwrap();
        let held_request = hold_request(&request_path).unwrap();
        assert_eq!(held_request.pin(), measured_pin);
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&request_path)
                .is_err(),
            "held request must deny writes"
        );
        held_request.revalidate().unwrap();
        drop(held_request);
        std::fs::remove_file(&request_path).unwrap();
        let report_path = parent.join("result.json");
        let returned_file = parent.join(SIGNED_MSIX_OPERATOR_OUTPUT_FILE);
        std::fs::write(&report_path, serde_json::to_vec(&measured_report).unwrap()).unwrap();
        assert!(load_report(measured.clone(), measured_pin.clone(), &report_path).is_err());
        std::fs::write(&returned_file, b"incorrect bytes").unwrap();
        assert!(load_report(measured.clone(), measured_pin.clone(), &report_path).is_err());
        std::fs::write(&returned_file, output_bytes).unwrap();
        assert!(load_report(measured.clone(), measured_pin.clone(), &report_path).is_ok());
        measured_report["status"] = json!("failed");
        measured_report["verifiedArtifact"] = Value::Null;
        std::fs::write(&report_path, serde_json::to_vec(&measured_report).unwrap()).unwrap();
        assert!(load_report(measured.clone(), measured_pin.clone(), &report_path).is_err());
        std::fs::remove_file(&returned_file).unwrap();
        assert!(load_report(measured, measured_pin, &report_path).is_ok());
        std::fs::remove_file(&report_path).unwrap();
        std::fs::remove_dir(&parent).unwrap();

        let mut bad = guided_report.clone();
        bad["operatorUse"]["task"] = json!("Different task");
        assert!(validate_report(&guided, &guided_pin, &bad).is_err());
        for (field, value) in [
            ("operatorWindowObserved", json!(false)),
            ("windowOwnerProcessId", json!(322)),
            ("windowWaitElapsedMilliseconds", json!(30001)),
            ("operatorSessionElapsedMilliseconds", json!(120001)),
            ("operatorSessionElapsedMilliseconds", Value::Null),
            ("closeRequested", json!(true)),
            ("closeRequested", Value::Null),
            ("deadlineExceeded", json!(true)),
        ] {
            let mut bad = guided_report.clone();
            bad["activation"][field] = value;
            assert!(
                validate_report(&guided, &guided_pin, &bad).is_err(),
                "{field}"
            );
            // Failed/time-limited attempts remain readable without becoming success.
            bad["status"] = json!("failed");
            validate_report(&guided, &guided_pin, &bad).unwrap();
        }
        let mut guided_legacy = guided.clone();
        guided_legacy.worker_uuid = aiw_probe::MSIX_WORKER_UUID.into();
        let (_, guided_legacy_pin) = encode_request(&guided_legacy).unwrap();
        let mut bad = guided_report;
        bad["workerUuid"] = json!(guided_legacy.worker_uuid);
        bad["requestSha256"] = json!(guided_legacy_pin);
        bad["observedWorkerUuid"] = Value::Null;
        assert!(validate_report(&guided_legacy, &guided_legacy_pin, &bad).is_err());

        for (field, value) in [
            ("workerUuid", json!("other")),
            ("observedWorkerUuid", json!("other")),
            ("observedWorkerUuid", Value::Null),
            ("installationTested", Value::Null),
            ("signature", Value::Null),
            ("completed", Value::Null),
            ("isolationTested", json!(true)),
        ] {
            let mut bad = report.clone();
            bad[field] = value;
            assert!(validate_report(&request, &pin, &bad).is_err(), "{field}");
        }
        for (field, value) in [
            ("observedRootTokenMode", json!("nonAppContainer")),
            ("observedRootTokenMode", Value::Null),
            ("processExitObserved", Value::Null),
            ("observation", Value::Null),
            ("restrictedCapabilityEvidence", Value::Null),
        ] {
            let mut bad = report.clone();
            bad["activation"][field] = value;
            assert!(validate_report(&request, &pin, &bad).is_err(), "{field}");
        }
        let mut bad = report.clone();
        bad["installation"]["packageFamilyName"] = json!("Other_q1fhfzcjv9wt6");
        bad["installation"]["packageFullName"] = json!("Other_1.0.0.0_x64__q1fhfzcjv9wt6");
        bad["activation"]["aumid"] = json!("Other_q1fhfzcjv9wt6!App");
        bad["activation"]["observation"]["applicationUserModelId"] =
            json!("Other_q1fhfzcjv9wt6!App");
        bad["activation"]["observation"]["token"]["PackageFullName"] =
            bad["installation"]["packageFullName"].clone();
        assert!(validate_report(&request, &pin, &bad).is_err());
        let mut bad = report.clone();
        bad["activation"]["observation"]["imagePath"] = json!(r"C:\Other\App\tool.exe");
        assert!(validate_report(&request, &pin, &bad).is_err());
        let mut bad = report.clone();
        bad["activation"]["observation"]["creationFileTime"] = Value::Null;
        assert!(validate_report(&request, &pin, &bad).is_err());
        let mut bad = report.clone();
        bad["activation"]["observation"]["token"]["Capabilities"] =
            json!([{"Sid":"S-1-15-3-1","Attributes":4}]);
        assert!(validate_report(&request, &pin, &bad).is_err());
        bad["status"] = json!("failed");
        validate_report(&request, &pin, &bad).unwrap();
        let mut bad = report.clone();
        bad["cleanup"]["status"] = Value::Null;
        assert!(validate_report(&request, &pin, &bad).is_err());
        let incomplete = json!({"schema":aiw_probe::SIGNED_MSIX_LIFECYCLE_RESULT_SCHEMA,"requestSha256":pin,"planSha256":request.plan_sha256,
            "signedSha256":request.signed_sha256,"status":"incomplete","isolationTested":false});
        validate_report(&request, &pin, &incomplete).unwrap();

        // The historical fixed worker had a real PC check but did not record
        // a second explicit observed UUID. A new target cannot omit it.
        let mut legacy = request.clone();
        legacy.worker_uuid = aiw_probe::MSIX_WORKER_UUID.into();
        let (_, legacy_pin) = encode_request(&legacy).unwrap();
        let mut legacy_report = report.clone();
        legacy_report["workerUuid"] = json!(legacy.worker_uuid);
        legacy_report["observedWorkerUuid"] = Value::Null;
        legacy_report["requestSha256"] = json!(legacy_pin);
        validate_report(&legacy, &legacy_pin, &legacy_report).unwrap();

        // Original full-trust reports did not have the observed mode summary;
        // their actual recorded ordinary root token remains required.
        legacy.full_trust = true;
        let (_, legacy_pin) = encode_request(&legacy).unwrap();
        legacy_report["requestSha256"] = json!(legacy_pin);
        legacy_report["expectedRuntime"] = json!("mediumIntegrityFullTrust");
        legacy_report["activation"]["observedRootTokenMode"] = Value::Null;
        legacy_report["activation"]["observation"]["token"]["IsAppContainer"] = json!(false);
        legacy_report["activation"]["observation"]["token"]["IntegritySid"] = json!("S-1-16-8192");
        validate_report(&legacy, &legacy_pin, &legacy_report).unwrap();
        assert!(aiw_probe::signed_msix_legacy_full_trust_mode_missing(
            &legacy,
            &legacy_report
        ));
        legacy_report["activation"]["observation"]["token"]["IntegritySid"] = json!("S-1-16-4096");
        assert!(validate_report(&legacy, &legacy_pin, &legacy_report).is_err());
    }
}
