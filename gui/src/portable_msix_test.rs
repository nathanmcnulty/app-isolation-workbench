//! Explicit export of an already verified signed candidate for a separate
//! test PC. Neither export nor opening a report executes the application.
use aiw_admin_workflow::{
    operator_artifact::{
        OperatorArtifactContract, OperatorArtifactSelection, hold_reviewed_operator_file,
        measure_operator_selection,
    },
    portable_msix_receipts::{
        SignedCopyRequest, is_local_dos, prepare_lifecycle_for_worker,
        prepare_lifecycle_for_worker_with_saved_task,
    },
    portable_msix_test::{
        RetainedTestReport, SIGNED_MSIX_ARTIFACT_DATA_SUBPATH, SIGNED_MSIX_OPERATOR_INPUT_FILE,
        SignedMsixLifecycleRequest, SignedMsixOperatorUse, encode_request, hold_request,
        load_report,
    },
};
use aiw_windows_platform::{CreatedWorkspaceDirectory, HeldApplicationFile};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

/// An explicit prior receipt/evidence locator, not caller-supplied task bytes,
/// reference path, input path, approval, or hash of a new expected output.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetainedTaskLocator {
    pub workspace: PathBuf,
    pub run_id: String,
    pub receipt_sha256: String,
    pub evidence_root_hash: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetainedTaskSource {
    pub run_id: String,
    pub receipt_sha256: String,
    pub evidence_root_hash: String,
    pub source_manifest_sha256: String,
    pub prior_window_wait_seconds: u32,
}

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retained_task: Option<RetainedTaskSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_state_scope: Option<aiw_admin_workflow::portable_msix_test::PackageStateScope>,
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

#[allow(clippy::too_many_arguments)]
pub fn export(
    input: SignedCopyRequest,
    worker_id: &str,
    expected_signed_sha256: &str,
    parent: &Path,
    operator_use: Option<SignedMsixOperatorUse>,
    artifact: Option<OperatorArtifactSelection>,
    retained_task: Option<RetainedTaskLocator>,
    package_state_scope: Option<aiw_admin_workflow::portable_msix_test::PackageStateScope>,
) -> Result<TestPackageHandoff, String> {
    if package_state_scope
        .as_ref()
        .is_some_and(|scope| !scope.valid() || (operator_use.is_none() && retained_task.is_none()))
    {
        return Err(
            "Provide one relative package LocalState folder and choose Use it myself.".into(),
        );
    }
    if retained_task.is_some() && (operator_use.is_some() || artifact.is_some()) {
        return Err("Choose either the retained saved-file task or a manual operator/file selection, not both.".into());
    }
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
    if let Some(locator) = retained_task {
        let prior =
            crate::application_assessment::open_operator_run(&locator.workspace, &locator.run_id)
                .map_err(|error| format!("{error:#}"))?
                .ok_or("Choose a verified retained portable saved-file task.")?;
        let prior_root = prior.root.resolved_path();
        let prior_parent = prior_root
            .parent()
            .ok_or("Retained operator workspace parent missing.")?;
        if crate::results::contains_path(
            &plain_path(prior_parent)?,
            &plain_path(destination.resolved_path())?,
        ) {
            return Err(
                "Choose a fresh test destination outside the retained operator evidence.".into(),
            );
        }
        return aiw_runner::with_verified_portable_saved_task(
            prior_root,
            &locator.run_id,
            &prior.project,
            &prior.agent,
            &locator.receipt_sha256,
            &locator.evidence_root_hash,
            |task| {
                let operator = SignedMsixOperatorUse {
                    timeout_seconds: task.timeout_seconds,
                    task: task.task,
                };
                // The signed worker has its own fixed 30-second window
                // admission. Preserve the prior *use* timeout exactly.
                operator.validate()?;
                let (request, package_source) =
                    prepare_lifecycle_for_worker_with_saved_task(input, worker_id, &task.source)
                        .map_err(|error| format!("{error:#}"))?;
                let package_root = package_source
                    .source
                    .parent()
                    .ok_or("Verified source root missing.")?;
                if crate::results::contains_path(
                    &plain_path(package_root)?,
                    &plain_path(destination.resolved_path())?,
                ) {
                    return Err(
                        "Choose a new folder outside the verified application source.".into(),
                    );
                }
                let request = request
                    .with_operator_use(operator)?
                    .with_operator_artifact(task.artifact)?;
                let request = match package_state_scope.clone() {
                    Some(scope) => request.with_package_state(scope)?,
                    None => request,
                };
                let mut handoff = export_verified_copy(
                    &request,
                    &signed_copy,
                    expected_signed_sha256,
                    ReviewedInput::Retained(task.input),
                    destination.resolved_path(),
                )?;
                package_source
                    .revalidate()
                    .map_err(|error| format!("{error:#}"))?;
                handoff.retained_task = Some(RetainedTaskSource {
                    run_id: task.source.run_id,
                    receipt_sha256: locator.receipt_sha256.clone(),
                    evidence_root_hash: task.evidence_root_hash,
                    source_manifest_sha256: task.source.manifest.manifest_sha256,
                    prior_window_wait_seconds: task.window_wait_seconds,
                });
                Ok(handoff)
            },
        )
        .map_err(|error| format!("{error:#}"))?;
    }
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
    let request = match package_state_scope {
        Some(scope) => request.with_package_state(scope)?,
        None => request,
    };
    export_verified_copy(
        &request,
        &signed_copy,
        expected_signed_sha256,
        ReviewedInput::Manual(
            artifact
                .as_ref()
                .and_then(|selected| selected.input.as_deref()),
        ),
        destination.resolved_path(),
    )
}

// Retained input is the exact already-held file from the receipt verifier,
// never an arbitrary replacement path. Manual input follows its existing
// create-first then hold/recheck contract.
#[derive(Clone, Copy)]
enum ReviewedInput<'a> {
    Manual(Option<&'a Path>),
    Retained(Option<&'a HeldApplicationFile>),
}

impl ReviewedInput<'_> {
    fn is_some(self) -> bool {
        match self {
            Self::Manual(path) => path.is_some(),
            Self::Retained(file) => file.is_some(),
        }
    }
}

fn export_verified_copy(
    request: &SignedMsixLifecycleRequest,
    signed_copy: &Path,
    expected_signed_sha256: &str,
    reviewed_input: ReviewedInput<'_>,
    destination: &Path,
) -> Result<TestPackageHandoff, String> {
    if request.signed_sha256 != expected_signed_sha256 {
        return Err(
            "The signed copy changed since verification. Verify the selected copy again.".into(),
        );
    }
    if !is_local_dos(signed_copy) {
        return Err("Choose an ordinary local signed package.".into());
    }
    let source = crate::results::hold_existing_location(
        signed_copy,
        crate::results::LocalLocationKind::File,
    )?;
    let held = HeldApplicationFile::open(source.resolved_path()).map_err(|e| e.to_string())?;
    let leaf = format!("aiw-msix-test-{}", uuid::Uuid::new_v4());
    write_verified(request, &held, reviewed_input, destination, &leaf)
}

fn write_verified(
    request: &SignedMsixLifecycleRequest,
    signed: &HeldApplicationFile,
    reviewed_input: ReviewedInput<'_>,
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
    if input_contract.is_some() != reviewed_input.is_some() {
        return Err("Reviewed input presence differs from the approved file.".into());
    }
    if let ReviewedInput::Retained(Some(input)) = reviewed_input {
        let expected = input_contract.ok_or("Missing reviewed retained input contract.")?;
        if input.observation().sha256 != expected.sha256
            || input.observation().size_bytes != expected.size_bytes
        {
            return Err("Retained operator input differs from the reviewed contract.".into());
        }
        input.revalidate().map_err(|e| e.to_string())?;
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
        let manual_input = match (input_contract, reviewed_input) {
            (Some(expected), ReviewedInput::Manual(Some(path))) => {
                Some(hold_reviewed_operator_file(path, expected)?)
            }
            (None, ReviewedInput::Manual(None)) | (_, ReviewedInput::Retained(_)) => None,
            _ => anyhow::bail!("Reviewed input contract differs."),
        };
        let input_file = match reviewed_input {
            ReviewedInput::Manual(_) => manual_input.as_ref().map(|input| input.file()),
            ReviewedInput::Retained(file) => file,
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
        let copied_input = match (input_contract, input_file) {
            (Some(expected), Some(input)) => {
                let mut target = root.create_file_new(SIGNED_MSIX_OPERATOR_INPUT_FILE)?;
                input.copy_to(target.as_file_mut())?;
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
        if let Some(input) = &manual_input {
            input.revalidate()?;
        }
        if let Some(input) = input_file {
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
        retained_task: None,
        package_state_scope: request.package_state_scope.clone(),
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
    fn retained_task_locator_refuses_manual_task_or_reference_override_before_io() {
        let prior = json!({"workspace":r"C:\Retained","runId":"prior",
            "receiptSha256":"a".repeat(64),"evidenceRootHash":"b".repeat(64)});
        let locator = || serde_json::from_value::<RetainedTaskLocator>(prior.clone()).unwrap();
        let mut hostile = prior.clone();
        hostile["expectedReference"] = json!(r"C:\Other\reference.txt");
        assert!(serde_json::from_value::<RetainedTaskLocator>(hostile).is_err());
        let copy = || SignedCopyRequest {
            receipts: aiw_admin_workflow::portable_msix_receipts::ReceiptPair {
                schema: "invalid".into(),
                review: json!(null),
                build_receipt: json!(null),
            },
            unsigned: PathBuf::new(),
            signed_copy: PathBuf::new(),
        };
        let err = export(
            copy(),
            "unused",
            "unused",
            Path::new("unused"),
            Some(SignedMsixOperatorUse {
                timeout_seconds: 60,
                task: "manual".into(),
            }),
            None,
            Some(locator()),
            None,
        )
        .unwrap_err();
        assert!(err.contains("not both"));
        let err = export(
            copy(),
            "unused",
            "unused",
            Path::new("unused"),
            None,
            Some(OperatorArtifactSelection {
                input: None,
                expected_reference: PathBuf::new(),
                output_leaf: "saved.txt".into(),
            }),
            Some(locator()),
            None,
        )
        .unwrap_err();
        assert!(err.contains("not both"));
    }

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
        assert!(
            write_verified(
                &request,
                &signed,
                ReviewedInput::Manual(None),
                &root,
                "wrong"
            )
            .is_err()
        );
        assert!(!root.join("wrong").exists());
        request.signed_sha256 = original_hash;
        let handoff = write_verified(
            &request,
            &signed,
            ReviewedInput::Manual(None),
            &root,
            "handoff",
        )
        .unwrap();
        assert!(
            write_verified(
                &request,
                &signed,
                ReviewedInput::Manual(None),
                &root,
                "handoff"
            )
            .is_err()
        );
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
        assert!(
            write_verified(
                &measured,
                &signed,
                ReviewedInput::Manual(None),
                &root,
                "missing-input"
            )
            .is_err()
        );
        assert!(!root.join("missing-input").exists());
        std::fs::write(&input_path, b"changed reviewed input").unwrap();
        assert!(
            write_verified(
                &measured,
                &signed,
                ReviewedInput::Manual(Some(&input_path)),
                &root,
                "changed"
            )
            .is_err()
        );
        assert!(!root.join("changed").join("request.json").exists());
        std::fs::write(&input_path, b"reviewed input").unwrap();
        let handoff = write_verified(
            &measured,
            &signed,
            ReviewedInput::Manual(Some(&input_path)),
            &root,
            "measured",
        )
        .unwrap();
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
        // Reuse the existing exact held staged input, not its original
        // reference or a caller-selected replacement. It commits the
        // identical worker contract, with no additional worker protocol.
        let retained_input = HeldApplicationFile::open(&input_path).unwrap();
        let retained = write_verified(
            &measured,
            &signed,
            ReviewedInput::Retained(Some(&retained_input)),
            &root,
            "retained-input",
        )
        .unwrap();
        assert_eq!(retained.request_sha256, handoff.request_sha256);
        assert_eq!(
            std::fs::read(retained.folder.join(SIGNED_MSIX_OPERATOR_INPUT_FILE)).unwrap(),
            b"reviewed input"
        );
        let mut retained_leaves = std::fs::read_dir(&retained.folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        retained_leaves.sort();
        assert_eq!(retained_leaves, leaves);
        let wrong = HeldApplicationFile::open(&reference_path).unwrap();
        assert!(
            write_verified(
                &measured,
                &signed,
                ReviewedInput::Retained(Some(&wrong)),
                &root,
                "wrong-retained-input",
            )
            .is_err()
        );
        assert!(!root.join("wrong-retained-input").exists());
        assert!(
            write_verified(
                &measured,
                &signed,
                ReviewedInput::Retained(None),
                &root,
                "missing-retained-input",
            )
            .is_err()
        );
        assert!(!root.join("missing-retained-input").exists());
        let no_input = measured
            .clone()
            .with_operator_artifact(OperatorArtifactContract {
                input: None,
                output: measured.operator_artifact.as_ref().unwrap().output.clone(),
            })
            .unwrap();
        let retained_no_input = write_verified(
            &no_input,
            &signed,
            ReviewedInput::Retained(None),
            &root,
            "retained-no-input",
        )
        .unwrap();
        assert!(
            !retained_no_input
                .folder
                .join(SIGNED_MSIX_OPERATOR_INPUT_FILE)
                .exists()
        );
        assert_eq!(
            std::fs::read_dir(&retained_no_input.folder)
                .unwrap()
                .count(),
            2
        );
        drop(wrong);
        drop(retained_input);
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
