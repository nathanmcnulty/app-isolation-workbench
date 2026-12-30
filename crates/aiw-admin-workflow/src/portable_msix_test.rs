//! Shared, local-data-only handoff and result binding for a verified signed MSIX.
//! A retained worker report is not a signature or independent attestation.
pub use aiw_probe::{SignedMsixLifecycleRequest, SignedMsixOperatorUse};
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
    pub legacy_worker_id_unobserved: bool,
    pub legacy_root_mode_from_token: bool,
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
    let legacy_worker_id_unobserved = request.is_basic()
        && request.worker_uuid == aiw_probe::MSIX_WORKER_UUID
        && result["observedWorkerUuid"].is_null();
    let legacy_root_mode_from_token =
        result["status"] == "passed" && legacy_full_trust_mode_missing(&request, &result);
    Ok(RetainedTestReport {
        request_sha256: pin,
        request,
        result,
        legacy_worker_id_unobserved,
        legacy_root_mode_from_token,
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
        || result["operatorUse"] != serde_json::to_value(&request.operator_use)?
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
    if status == "passed" && !recorded_pass_matches(request, result) {
        bail!("The retained report has an inconsistent recorded pass.");
    }
    Ok(())
}

fn legacy_full_trust_mode_missing(request: &SignedMsixLifecycleRequest, result: &Value) -> bool {
    request.is_basic()
        && request.full_trust
        && request.worker_uuid == aiw_probe::MSIX_WORKER_UUID
        && result["activation"]["observedRootTokenMode"].is_null()
}

fn recorded_pass_matches(request: &SignedMsixLifecycleRequest, result: &Value) -> bool {
    // The fixed earlier lab worker verified its PC before registration but
    // did not publish a separate observed UUID. No new target gets that exception.
    let worker_matches = result["observedWorkerUuid"] == request.worker_uuid
        || (request.is_basic()
            && request.worker_uuid == aiw_probe::MSIX_WORKER_UUID
            && result["observedWorkerUuid"].is_null());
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
        && crate::portable_msix_receipts::is_local_dos(Path::new(install_location))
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
        && (request.full_trust || recorded_restricted_capabilities(activation, token));
    worker_matches
        && registration_and_image_match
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
            || legacy_full_trust_mode_missing(request, result))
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
                elapsed <= u64::from(aiw_probe::SIGNED_MSIX_WINDOW_WAIT_SECONDS) * 1000
            })
        && activation["operatorSessionElapsedMilliseconds"]
            .as_u64()
            .is_some_and(|elapsed| elapsed <= u64::from(operator.timeout_seconds) * 1000)
        && activation["closeRequested"] == false
}

fn recorded_restricted_capabilities(activation: &Value, token: &Value) -> bool {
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
    let evidence = &activation["restrictedCapabilityEvidence"];
    let intrinsic = raw.len();
    (raw.is_empty()
        || (raw.len() == 1 && raw[0]["Sid"] == capability_sid && raw[0]["Attributes"] == 4))
        && evidence["rosterObserved"] == true
        && evidence["matches"] == true
        && evidence["expectedPackageCapabilitySid"] == capability_sid
        && evidence["rawCapabilityCount"] == intrinsic
        && evidence["intrinsicPackageCapabilityCount"] == intrinsic
        && evidence["additionalCapabilityCount"] == 0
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
        assert!(legacy_full_trust_mode_missing(&legacy, &legacy_report));
        legacy_report["activation"]["observation"]["token"]["IntegritySid"] = json!("S-1-16-4096");
        assert!(validate_report(&legacy, &legacy_pin, &legacy_report).is_err());
    }
}
