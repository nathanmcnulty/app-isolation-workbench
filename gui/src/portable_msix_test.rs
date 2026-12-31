//! Explicit export of an already verified signed candidate for a separate
//! test PC. Neither export nor opening a report executes the application.
use aiw_admin_workflow::{
    operator_artifact::{
        OperatorArtifactContract, OperatorArtifactSelection, hold_reviewed_operator_file,
        measure_operator_selection,
    },
    portable_msix_receipts::{SignedCopyRequest, is_local_dos, prepare_lifecycle_for_worker},
    portable_msix_test::{
        RetainedTestReport, SIGNED_MSIX_ARTIFACT_DATA_SUBPATH, SIGNED_MSIX_OPERATOR_INPUT_FILE,
        SignedMsixLifecycleRequest, SignedMsixOperatorUse, encode_request, hold_request,
        load_report,
    },
};
use aiw_windows_platform::{CreatedWorkspaceDirectory, HeldApplicationFile};
use serde::Serialize;
use std::{
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestPackageHandoff {
    pub folder: PathBuf,
    pub request_sha256: String,
    pub signed_sha256: String,
    pub worker_id: String,
    pub package_name: String,
    pub full_trust: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub internet_client: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_use: Option<SignedMsixOperatorUse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_artifact: Option<OperatorArtifactContract>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_artifact_data_subpath: Option<String>,
}

fn plain_path(path: &Path) -> Result<PathBuf, String> {
    let spelling = path
        .to_str()
        .ok_or("Test folder path is not valid Unicode.")?;
    let ordinary = PathBuf::from(spelling.strip_prefix(r"\\?\").unwrap_or(spelling));
    if !is_local_dos(&ordinary) {
        return Err("Test files require an ordinary local path.".into());
    }
    Ok(ordinary)
}

fn ordinary_directory(path: &Path) -> Result<crate::results::LocalChain, String> {
    if !is_local_dos(path) {
        return Err("Choose an ordinary local folder.".into());
    }
    crate::results::hold_existing_location(path, crate::results::LocalLocationKind::Directory)
}

pub fn export(
    input: SignedCopyRequest,
    worker_id: &str,
    expected_signed_sha256: &str,
    parent: &Path,
    operator_use: Option<SignedMsixOperatorUse>,
    artifact: Option<OperatorArtifactSelection>,
) -> Result<TestPackageHandoff, String> {
    if artifact.is_some() && operator_use.is_none() {
        return Err("A reviewed saved-file check requires Use it myself.".into());
    }
    if let Some(operator) = operator_use.as_ref() {
        operator.validate()?;
    }
    let destination = ordinary_directory(parent)?;
    let source_root = input.receipts.review["plan"]["sourcePackage"]
        .as_str()
        .ok_or("Receipt replay location unavailable.")?;
    if crate::results::contains_path(Path::new(source_root), parent)
        || crate::results::contains_path(
            Path::new(source_root),
            &plain_path(destination.resolved_path())?,
        )
    {
        return Err("Choose a new folder outside the retained replay package.".into());
    }
    let signed_copy = input.signed_copy.clone();
    let request =
        prepare_lifecycle_for_worker(input, worker_id).map_err(|error| format!("{error:#}"))?;
    let request = match operator_use {
        Some(operator) => request.with_operator_use(operator)?,
        None => request,
    };
    let request = match artifact.as_ref() {
        Some(selection) => {
            let contract = measure_operator_selection(selection).map_err(|e| format!("{e:#}"))?;
            request.with_operator_artifact(contract)?
        }
        None => request,
    };
    if request.signed_sha256 != expected_signed_sha256 {
        return Err(
            "The signed copy changed since verification. Verify the selected copy again.".into(),
        );
    }
    if !is_local_dos(&signed_copy) {
        return Err("Choose an ordinary local signed package.".into());
    }
    // Hold all source ancestors and the exact signed bytes through the copy.
    // The directory-read handles can coexist with creation in the same parent.
    let source = crate::results::hold_existing_location(
        &signed_copy,
        crate::results::LocalLocationKind::File,
    )?;
    let held = HeldApplicationFile::open(source.resolved_path()).map_err(|e| e.to_string())?;
    let leaf = format!("aiw-msix-test-{}", uuid::Uuid::new_v4());
    write_verified(
        &request,
        &held,
        artifact
            .as_ref()
            .and_then(|selected| selected.input.as_deref()),
        destination.resolved_path(),
        &leaf,
    )
}

fn write_verified(
    request: &SignedMsixLifecycleRequest,
    signed: &HeldApplicationFile,
    reviewed_input_path: Option<&Path>,
    parent: &Path,
    leaf: &str,
) -> Result<TestPackageHandoff, String> {
    let (request_bytes, pin) = encode_request(request).map_err(|e| format!("{e:#}"))?;
    if signed.observation().sha256 != request.signed_sha256 {
        return Err("Signed package bytes no longer match the reviewed test request.".into());
    }
    let input_contract = request
        .operator_artifact
        .as_ref()
        .and_then(|contract| contract.input.as_ref());
    if input_contract.is_some() != reviewed_input_path.is_some() {
        return Err("Reviewed input presence differs from the approved file.".into());
    }
    signed.revalidate().map_err(|e| e.to_string())?;
    let root = CreatedWorkspaceDirectory::create_protected_with_recovery(parent, leaf)
        .map_err(|error| error.to_string())?;
    let folder = plain_path(root.final_path())?;
    let publish = || -> anyhow::Result<()> {
        // Contract bytes were measured before preparation. Acquire their exact
        // immutable source and full ancestor lease only after the fresh output
        // folder exists, so a source next to that folder does not block its
        // creation. Keep the input held through the entire request commit.
        let reviewed_input = match (input_contract, reviewed_input_path) {
            (Some(expected), Some(path)) => Some(hold_reviewed_operator_file(path, expected)?),
            (None, None) => None,
            _ => anyhow::bail!("Reviewed input contract differs."),
        };
        let mut target = root.create_file_new("signed.msix")?;
        signed.copy_to(target.as_file_mut())?;
        target.revalidate()?;
        drop(target);
        // Independently measure the created copy before publishing the request.
        let copied = HeldApplicationFile::open_bounded(
            &root.final_path().join("signed.msix"),
            signed.observation().size_bytes,
        )?;
        if copied.observation().sha256 != request.signed_sha256
            || copied.observation().size_bytes != signed.observation().size_bytes
        {
            anyhow::bail!("Copied signed package identity differs.");
        }
        // Stage the one reviewed input before the request is committed. It is
        // separate from the signed archive and reference bytes.
        let copied_input = match (input_contract, reviewed_input.as_ref()) {
            (Some(expected), Some(input)) => {
                let mut target = root.create_file_new(SIGNED_MSIX_OPERATOR_INPUT_FILE)?;
                input.file().copy_to(target.as_file_mut())?;
                target.revalidate()?;
                drop(target);
                // The newly created protected directory is itself held.
                // Do not acquire a second ancestor lease that conflicts with
                // the directory's existing child-creation handle.
                let copied = HeldApplicationFile::open_bounded(
                    &root.final_path().join(SIGNED_MSIX_OPERATOR_INPUT_FILE),
                    expected.size_bytes,
                )?;
                if copied.observation().sha256 != expected.sha256
                    || copied.observation().size_bytes != expected.size_bytes
                {
                    anyhow::bail!("Copied operator input identity differs.");
                }
                Some(copied)
            }
            (None, None) => None,
            _ => anyhow::bail!("Reviewed input contract differs."),
        };
        let mut file = root.create_file_new("request.json")?;
        file.as_file_mut().write_all(&request_bytes)?;
        file.as_file_mut().sync_all()?;
        file.revalidate()?;
        drop(file);
        let saved = HeldApplicationFile::open_bounded(
            &root.final_path().join("request.json"),
            request_bytes.len() as u64,
        )?;
        if saved.observation().sha256 != pin {
            anyhow::bail!("Saved request identity differs.");
        }
        saved.revalidate()?;
        copied.revalidate()?;
        signed.revalidate()?;
        if let Some(input) = &reviewed_input {
            input.revalidate()?;
        }
        if let Some(input) = &copied_input {
            input.revalidate()?;
        }
        root.revalidate()?;
        Ok(())
    };
    publish().map_err(|error| {
        format!(
            "Test package export failed; inspect the new folder {} before retrying: {error:#}",
            folder.display()
        )
    })?;
    Ok(TestPackageHandoff {
        folder,
        request_sha256: pin,
        signed_sha256: request.signed_sha256.clone(),
        worker_id: request.worker_uuid.clone(),
        package_name: request.package_name.clone(),
        full_trust: request.full_trust,
        internet_client: request.internet_client,
        architecture: (request.architecture == "x86").then(|| request.architecture.clone()),
        operator_use: request.operator_use.clone(),
        operator_artifact: request.operator_artifact.clone(),
        operator_artifact_data_subpath: request
            .operator_artifact
            .as_ref()
            .map(|_| SIGNED_MSIX_ARTIFACT_DATA_SUBPATH.into()),
    })
}

/// The operator selects the controller's retained original test folder and
/// the returned report separately. Never follow a path supplied in report JSON.
pub fn reopen(folder: &Path, result: &Path) -> Result<RetainedTestReport, String> {
    let directory = ordinary_directory(folder)?;
    let folder = plain_path(directory.resolved_path())?;
    let held_request = hold_request(&folder.join("request.json")).map_err(|e| format!("{e:#}"))?;
    let request = held_request.request();
    let location = aiw_windows_platform::hold_existing_fixed_file(&folder.join("signed.msix"))
        .map_err(|e| e.to_string())?;
    let signed = HeldApplicationFile::open(location.path()).map_err(|e| e.to_string())?;
    if signed.observation().sha256 != request.signed_sha256 {
        return Err(
            "The original test folder's signed package no longer matches its request.".into(),
        );
    }
    let input = request
        .operator_artifact
        .as_ref()
        .and_then(|contract| contract.input.as_ref())
        .map(|expected| {
            hold_reviewed_operator_file(&folder.join(SIGNED_MSIX_OPERATOR_INPUT_FILE), expected)
        })
        .transpose()
        .map_err(|e| format!("{e:#}"))?;
    let report = load_report(request.clone(), held_request.pin().to_owned(), result)
        .map_err(|e| format!("{e:#}"))?;
    if let Some(input) = &input {
        input.revalidate().map_err(|e| format!("{e:#}"))?;
    }
    signed.revalidate().map_err(|e| e.to_string())?;
    location.revalidate().map_err(|e| e.to_string())?;
    held_request.revalidate().map_err(|e| format!("{e:#}"))?;
    drop(directory);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fresh_handoff_exact_copy_no_overwrite_and_report_reopening() {
        let exe = std::env::current_exe().unwrap();
        let root = exe
            .parent()
            .unwrap()
            .join(format!("aiw-test-handoff-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let source = root.join("source.msix");
        std::fs::write(&source, b"inert test bytes; not a package").unwrap();
        let signed = HeldApplicationFile::open(&source).unwrap();
        let mut request: SignedMsixLifecycleRequest = serde_json::from_value(json!({
            "schema":"aiw.dev/signed-msix-lifecycle/v1","workerUuid":"12345678-1234-4321-8765-012345abcdef",
            "planSha256":"a".repeat(64),"unsignedSha256":"b".repeat(64),"signedSha256":signed.observation().sha256,
            "contentSha256":"d".repeat(64),"packageName":"AIW.Test","publisher":"CN=Test","version":"1.0.0.0",
            "architecture":"x64","fullTrust":false,"executable":"tool.exe","manifestSha256":"e".repeat(64),
            "logoSha256":"f".repeat(64),"signerCertificateSha256":"1".repeat(64),"timestampCertificateSha256":"2".repeat(64),
            "payload":[{"source":"tool.exe","destination":"App/tool.exe","size":1,"sha256":"3".repeat(64)}]
        })).unwrap();
        let original_hash = request.signed_sha256.clone();
        request.signed_sha256 = "9".repeat(64);
        assert!(write_verified(&request, &signed, None, &root, "wrong").is_err());
        assert!(!root.join("wrong").exists());
        request.signed_sha256 = original_hash;
        let handoff = write_verified(&request, &signed, None, &root, "handoff").unwrap();
        assert!(write_verified(&request, &signed, None, &root, "handoff").is_err());
        assert_eq!(
            std::fs::read(handoff.folder.join("signed.msix")).unwrap(),
            b"inert test bytes; not a package"
        );
        let report_path = root.join("report.json");
        let mut data = json!({"schema":"aiw.dev/signed-msix-lifecycle-result/v1",
            "requestSha256":handoff.request_sha256,"planSha256":request.plan_sha256,
            "signedSha256":request.signed_sha256,"status":"incomplete","isolationTested":false});
        std::fs::write(&report_path, serde_json::to_vec(&data).unwrap()).unwrap();
        let opened = reopen(&handoff.folder, &plain_path(&report_path).unwrap()).unwrap();
        assert_eq!(opened.request_sha256, handoff.request_sha256);
        assert_eq!(opened.result["status"], "incomplete");
        data["requestSha256"] = json!("0".repeat(64));
        std::fs::write(&report_path, serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(reopen(&handoff.folder, &plain_path(&report_path).unwrap()).is_err());
        // The exact protected optional input is committed before the request,
        // with no reference or application output in the handoff.
        let input_path = root.join("source.txt");
        let reference_path = root.join("reference.txt");
        std::fs::write(&input_path, b"reviewed input").unwrap();
        std::fs::write(&reference_path, b"expected output").unwrap();
        let selection = OperatorArtifactSelection {
            input: Some(input_path.clone()),
            expected_reference: reference_path.clone(),
            output_leaf: "saved.txt".into(),
        };
        let contract = measure_operator_selection(&selection).unwrap();

        let measured = request
            .with_operator_use(SignedMsixOperatorUse {
                timeout_seconds: 60,
                task: "Save and close".into(),
            })
            .unwrap()
            .with_operator_artifact(contract.clone())
            .unwrap();
        assert!(write_verified(&measured, &signed, None, &root, "missing-input").is_err());
        assert!(!root.join("missing-input").exists());
        std::fs::write(&input_path, b"changed reviewed input").unwrap();
        assert!(write_verified(&measured, &signed, Some(&input_path), &root, "changed").is_err());
        assert!(!root.join("changed").join("request.json").exists());
        std::fs::write(&input_path, b"reviewed input").unwrap();
        let handoff =
            write_verified(&measured, &signed, Some(&input_path), &root, "measured").unwrap();
        assert_eq!(handoff.operator_artifact, Some(contract));
        let copied_input = handoff.folder.join(SIGNED_MSIX_OPERATOR_INPUT_FILE);
        assert_eq!(std::fs::read(&copied_input).unwrap(), b"reviewed input");
        let mut leaves = std::fs::read_dir(&handoff.folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        leaves.sort();
        assert_eq!(
            leaves,
            ["operator-input.bin", "request.json", "signed.msix"].map(std::ffi::OsString::from)
        );
        let mut data = json!({"schema":measured.result_schema(),"requestSha256":handoff.request_sha256,
            "planSha256":measured.plan_sha256,"signedSha256":measured.signed_sha256,"status":"incomplete","isolationTested":false,
            "operatorUse":measured.operator_use,"operatorArtifact":measured.operator_artifact});
        std::fs::write(&report_path, serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(reopen(&handoff.folder, &plain_path(&report_path).unwrap()).is_ok());
        std::fs::write(&copied_input, b"tampered").unwrap();
        assert!(reopen(&handoff.folder, &plain_path(&report_path).unwrap()).is_err());
        data["verifiedArtifact"] = json!(measured.operator_artifact);
        std::fs::write(&copied_input, b"reviewed input").unwrap();
        std::fs::write(&report_path, serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(reopen(&handoff.folder, &plain_path(&report_path).unwrap()).is_err());
        drop(signed);
        std::fs::remove_dir_all(root).unwrap();
    }
}
