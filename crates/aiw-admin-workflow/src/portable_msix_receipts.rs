//! Retain the actual review and build records as data. The existing signed-copy
//! verifier, not the JSON container or its filename, decides whether to verify.
use crate::portable_msix::run_fixed_package_program;
use aiw_windows_platform::PackagePowerShellOperation;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub const RECEIPT_SCHEMA: &str = "aiw.dev/portable-msix-receipts/v1";
const RECEIPT_LIMIT: u64 = 4 * 1024 * 1024;
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiptPair {
    pub schema: String,
    pub review: Value,
    pub build_receipt: Value,
}

// Loading/exporting a retained pair intentionally checks only the existing
// minimal binding. Older/display-only receipts may have additional metadata
// or an incomplete plan. Retain their raw JSON until native verification.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReviewPlanBinding<'a> {
    schema: &'a str,
    source_package: &'a str,
    output: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReviewBinding<'a> {
    status: &'a str,
    plan_sha256: &'a str,
    #[serde(borrow)]
    plan: ReviewPlanBinding<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BuildBinding<'a> {
    status: &'a str,
    signed: bool,
    plan_sha256: &'a str,
    sha256: &'a str,
    content_sha256: &'a str,
    path: &'a str,
    #[serde(default)]
    internet_client: bool,
}

struct ReceiptPairBinding<'a> {
    review: ReviewBinding<'a>,
    build: BuildBinding<'a>,
}

fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}

fn invalid_pair() -> anyhow::Error {
    anyhow::anyhow!("Select matching trusted Workbench Review and pre-sign Build receipts.")
}

pub use aiw_probe::signed_msix_is_local_dos as is_local_dos;

impl ReceiptPair {
    /// Basic pair shape; this is *not* canonical plan or signature verification.
    /// Verification always rechecks the exact V1 plan and actual archive bytes.
    fn binding(&self) -> Result<ReceiptPairBinding<'_>> {
        if !self.review.is_object()
            || !self.review["plan"].is_object()
            || !self.build_receipt.is_object()
        {
            return Err(invalid_pair());
        }
        let review = ReviewBinding::deserialize(&self.review).map_err(|_| invalid_pair())?;
        let build = BuildBinding::deserialize(&self.build_receipt).map_err(|_| invalid_pair())?;
        if self.schema != RECEIPT_SCHEMA
            || review.status != "review"
            || match review.plan.schema {
                "aiw.dev/portable-msix-candidate/v1" => {
                    self.review["plan"].get("internetClient").is_some()
                        || self.build_receipt.get("internetClient").is_some()
                }
                "aiw.dev/portable-msix-candidate/v2" => {
                    self.review["plan"]["internetClient"] != true
                        || self.review["plan"]["fullTrust"] != false
                        || !build.internet_client
                }
                _ => true,
            }
            || build.status != "pre-sign candidate"
            || build.signed
            || !digest(review.plan_sha256)
            || build.plan_sha256 != review.plan_sha256
            || !digest(build.sha256)
            || !digest(build.content_sha256)
            || build.path != review.plan.output
            || !is_local_dos(Path::new(build.path))
            || !is_local_dos(Path::new(review.plan.source_package))
        {
            return Err(invalid_pair());
        }
        Ok(ReceiptPairBinding { review, build })
    }

    pub fn validate(&self) -> Result<()> {
        self.binding().map(drop)
    }

    /// The validated recorded location is data, not authority to open it.
    /// Receipt export may use this spelling to exclude the source folder.
    pub fn source_package(&self) -> Result<&str> {
        Ok(self.binding()?.review.plan.source_package)
    }

    pub fn export_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec_pretty(self)?;
        if bytes.len() as u64 > RECEIPT_LIMIT {
            bail!("The receipt pair exceeds the supported file size.");
        }
        Ok(bytes)
    }
}

pub fn load(path: &Path) -> Result<ReceiptPair> {
    if !is_local_dos(path)
        || path
            .extension()
            .and_then(|s| s.to_str())
            .is_none_or(|s| !s.eq_ignore_ascii_case("json"))
    {
        bail!("Choose the previously saved trusted receipt JSON.");
    }
    let held = aiw_windows_platform::hold_existing_fixed_file(path).context(
        "Receipt must be an ordinary file on a local fixed drive; redirects are refused",
    )?;
    let file = aiw_windows_platform::HeldApplicationFile::open_bounded(held.path(), RECEIPT_LIMIT)
        .context("Cannot open that local receipt file")?;
    let bytes = file.read_bounded(RECEIPT_LIMIT)?;
    let pair: ReceiptPair =
        serde_json::from_slice(&bytes).context("Invalid Workbench receipt pair")?;
    pair.validate()?;
    file.revalidate()?;
    held.revalidate()?;
    Ok(pair)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedCopyRequest {
    pub receipts: ReceiptPair,
    pub unsigned: PathBuf,
    pub signed_copy: PathBuf,
}

struct VerifiedSignedReceipt {
    raw: Value,
    binding: aiw_probe::SignedMsixProofBinding,
}

fn matching_proof(
    result: &Value,
    build: &BuildBinding<'_>,
) -> Result<aiw_probe::SignedMsixProofBinding> {
    if !result.is_object() {
        bail!("The verifier returned no matching signed package proof.");
    }
    let proof = aiw_probe::SignedMsixProofBinding::deserialize(result)
        .map_err(|_| anyhow::anyhow!("The verifier returned no matching signed package proof."))?;
    if proof.status != "verified signed candidate"
        || !proof.verified
        || proof.plan_sha256 != build.plan_sha256
        || proof.unsigned_sha256 != build.sha256
        || proof.content_sha256 != build.content_sha256
        || !digest(&proof.signed_sha256)
        || proof.internet_client != build.internet_client
        || (result.get("internetClient").is_some() != build.internet_client)
    {
        bail!("The verifier returned no matching signed package proof.");
    }
    Ok(proof)
}

pub fn verify(request: SignedCopyRequest) -> Result<Value> {
    Ok(verify_bound(&request)?.raw)
}

fn verify_bound(request: &SignedCopyRequest) -> Result<VerifiedSignedReceipt> {
    let binding = request.receipts.binding()?;
    if !matches!(
        request.receipts.review["plan"]["architecture"].as_str(),
        Some("x64" | "x86")
    ) {
        bail!("Signed copy verification requires the reviewed x64 or x86 package architecture.");
    }
    if !is_local_dos(&request.unsigned) || !is_local_dos(&request.signed_copy) {
        bail!("Choose the unchanged original unsigned file and a separately signed copy.");
    }
    let original = aiw_windows_platform::hold_existing_fixed_file(&request.unsigned).context(
        "Original must be an ordinary file on a local fixed drive; redirects are refused",
    )?;
    let signed = aiw_windows_platform::hold_existing_fixed_file(&request.signed_copy).context(
        "Signed copy must be an ordinary file on a local fixed drive; redirects are refused",
    )?;
    let input = serde_json::to_vec(&json!({
        "receipts":&request.receipts, "unsigned":original.path(), "signedCopy":signed.path(),
    }))?;
    if input.len() as u64 > RECEIPT_LIMIT + 256 * 1024 {
        bail!("The receipt pair exceeds the supported file size.");
    }
    let result =
        run_fixed_package_program(PackagePowerShellOperation::VerifySignedCopy, input, || {
            original.revalidate()?;
            signed.revalidate()?;
            Ok(())
        })?;
    original.revalidate()?;
    signed.revalidate()?;
    let proof = matching_proof(&result, &binding.build)?;
    Ok(VerifiedSignedReceipt {
        raw: result,
        binding: proof,
    })
}

/// Create a worker handoff only after repeating the actual trusted signed-copy
/// verification; it does not install, activate, transfer or schedule anything.
pub fn prepare_lifecycle(
    request: SignedCopyRequest,
) -> Result<aiw_probe::SignedMsixLifecycleRequest> {
    prepare_lifecycle_for_worker(request, aiw_probe::MSIX_WORKER_UUID)
}

/// Bind a deliberately chosen test PC, not the PC preparing the package.
pub fn prepare_lifecycle_for_worker(
    request: SignedCopyRequest,
    worker_id: &str,
) -> Result<aiw_probe::SignedMsixLifecycleRequest> {
    prepare_verified_lifecycle_for_worker(request, worker_id).map(|(request, _)| request)
}

/// Explicit reuse only. Authenticate the exact candidate once with the existing
/// verifier, then hold its independently verified source package and corroborate
/// the receipt-bound prior task lineage. No signing, activation or worker RPC.
pub fn prepare_lifecycle_for_worker_with_saved_task(
    request: SignedCopyRequest,
    worker_id: &str,
    prior: &aiw_runner::WsbPortableOperatorPackageSource,
) -> Result<(
    aiw_probe::SignedMsixLifecycleRequest,
    crate::application_package::VerifiedApplicationReplayPackage,
)> {
    let (request, plan) = prepare_verified_lifecycle_for_worker(request, worker_id)?;
    let source = crate::application_package::verify_saved_task_source(&plan, prior)?;
    Ok((request, source))
}

fn prepare_verified_lifecycle_for_worker(
    request: SignedCopyRequest,
    worker_id: &str,
) -> Result<(
    aiw_probe::SignedMsixLifecycleRequest,
    aiw_probe::PortableMsixV1Plan,
)> {
    let worker_uuid = aiw_probe::normalize_msix_worker_id(worker_id).map_err(anyhow::Error::msg)?;
    let controller = aiw_windows_platform::observe_msix_worker_id()
        .map_err(|error| anyhow::anyhow!("Cannot identify this PC: {error}"))?;
    if worker_uuid == controller {
        bail!("Choose a separate test PC, not this Workbench PC.");
    }
    let VerifiedSignedReceipt { raw, binding } = verify_bound(&request)?;
    // Only after the native verifier checks the exact retained V1 plan and
    // trusted archive: use typed projections to build the existing handoff.
    // No reserialization of the plan and no independently computed pin.
    #[derive(Deserialize)]
    struct VerifiedReview {
        plan: aiw_probe::PortableMsixV1Plan,
    }
    let review = VerifiedReview::deserialize(&request.receipts.review)
        .context("Missing verified V1 plan fields")?;
    let certificates = aiw_probe::SignedMsixCertificateProof::deserialize(&raw)
        .context("Missing verified signing certificate fields")?;
    let lifecycle =
        project_verified_lifecycle(worker_uuid, review.plan.clone(), binding, certificates)?;
    Ok((lifecycle, review.plan))
}

fn project_verified_lifecycle(
    worker_uuid: String,
    plan: aiw_probe::PortableMsixV1Plan,
    proof: aiw_probe::SignedMsixProofBinding,
    certificates: aiw_probe::SignedMsixCertificateProof,
) -> Result<aiw_probe::SignedMsixLifecycleRequest> {
    if match plan.schema.as_str() {
        "aiw.dev/portable-msix-candidate/v1" => plan.internet_client,
        "aiw.dev/portable-msix-candidate/v2" => !plan.internet_client || plan.full_trust,
        _ => true,
    } || proof.internet_client != plan.internet_client
    {
        bail!(
            "The reviewed restricted Internet client policy does not match the verified signed package."
        );
    }
    let prepared = aiw_probe::SignedMsixLifecycleRequest {
        schema: if plan.internet_client {
            aiw_probe::SIGNED_MSIX_INTERNET_CLIENT_LIFECYCLE_SCHEMA
        } else {
            aiw_probe::SIGNED_MSIX_LIFECYCLE_SCHEMA
        }
        .into(),
        worker_uuid,
        plan_sha256: proof.plan_sha256,
        unsigned_sha256: proof.unsigned_sha256,
        signed_sha256: proof.signed_sha256,
        content_sha256: proof.content_sha256,
        package_name: plan.name,
        publisher: plan.publisher,
        version: plan.version,
        architecture: plan.architecture,
        full_trust: plan.full_trust,
        internet_client: plan.internet_client,
        executable: plan.executable,
        manifest_sha256: plan.manifest_sha256,
        logo_sha256: plan.logo_sha256,
        signer_certificate_sha256: certificates.signer_certificate_sha256,
        timestamp_certificate_sha256: certificates.timestamp_certificate_sha256,
        payload: plan.payload,
        operator_use: None,
        operator_artifact: None,
        package_state_scope: None,
    };
    prepared.validate().map_err(anyhow::Error::msg)?;
    Ok(prepared)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair() -> ReceiptPair {
        ReceiptPair {
            schema: RECEIPT_SCHEMA.into(),
            review: json!({"status":"review","planSha256":"a".repeat(64),"makeAppxVersion":"10.0.28000.3231",
                "plan":{"schema":"aiw.dev/portable-msix-candidate/v1","sourcePackage":r"C:\Fixture\replay","output":r"C:\Fixture\original.msix"}}),
            build_receipt: json!({"status":"pre-sign candidate","signed":false,"planSha256":"a".repeat(64),
                "sha256":"b".repeat(64),"contentSha256":"c".repeat(64),"path":r"C:\Fixture\original.msix"}),
        }
    }

    #[test]
    fn exact_pair_roundtrips_and_mismatched_receipts_are_refused() {
        let original = pair();
        let bytes = original.export_bytes().unwrap();
        let restored: ReceiptPair = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(original, restored);
        let mut wrong = original.clone();
        wrong.review["plan"]["sourcePackage"] = json!(r"\\server\share\replay");
        assert!(wrong.export_bytes().is_err());
        assert!(!is_local_dos(Path::new(r"\\server\share\candidate.msix")));
        assert!(!is_local_dos(Path::new(r"C:\Fixture\file.msix:stream")));
        assert!(is_local_dos(Path::new(r"D:\Fixture\file.msix")));
        let mut wrong = original.clone();
        wrong.build_receipt["planSha256"] = json!("d".repeat(64));
        assert!(wrong.export_bytes().is_err());
        wrong = original;
        wrong.review["plan"]["output"] = json!(r"C:\Fixture\different.msix");
        assert!(wrong.export_bytes().is_err());
        let extra = json!({"receipts":restored,"unsigned":r"C:\Fixture\original.msix",
            "signedCopy":r"C:\Fixture\signed.msix", "script":"untrusted"});
        assert!(serde_json::from_value::<SignedCopyRequest>(extra).is_err());
    }

    #[test]
    fn x86_receipts_roundtrip_and_signed_verification_keeps_local_file_boundary() {
        let mut original = pair();
        original.review["plan"]["architecture"] = json!("x86");
        let bytes = original.export_bytes().unwrap();
        let restored: ReceiptPair = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(original, restored);
        let request = SignedCopyRequest {
            receipts: restored,
            unsigned: PathBuf::from("not-needed.msix"),
            signed_copy: PathBuf::from("not-needed-signed.msix"),
        };
        let error = verify(request).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Choose the unchanged original unsigned file")
        );
        let mut unsupported = original;
        unsupported.review["plan"]["architecture"] = json!("arm64");
        let error = verify(SignedCopyRequest {
            receipts: unsupported,
            unsigned: PathBuf::from("not-needed.msix"),
            signed_copy: PathBuf::from("not-needed-signed.msix"),
        })
        .unwrap_err();
        assert!(error.to_string().contains("reviewed x64 or x86"));
    }

    #[test]
    fn partial_legacy_pair_keeps_raw_metadata_and_does_not_invent_full_trust() {
        let mut original = pair();
        original.review["historicalReviewMetadata"] = json!({"note":"retained", "count":2});
        original.build_receipt["historicalBuildMetadata"] = json!(["keep", 1, false]);
        let expected = serde_json::to_vec_pretty(&original).unwrap();
        assert_eq!(original.source_package().unwrap(), r"C:\Fixture\replay");
        assert_eq!(original.export_bytes().unwrap(), expected);
        let restored: ReceiptPair = serde_json::from_slice(&expected).unwrap();
        assert_eq!(restored, original);
        assert!(restored.review["plan"].get("fullTrust").is_none());
        // Loading/saving is deliberately not signature authority.
        assert!(aiw_probe::PortableMsixV1Plan::deserialize(&restored.review["plan"]).is_err());

        // serde derives can accept positional struct sequences. The old
        // raw member lookup required actual review/plan/build objects.
        let binding = original.binding().unwrap();
        let mut positional = original.clone();
        positional.review = json!([
            binding.review.status,
            binding.review.plan_sha256,
            original.review["plan"]
        ]);
        assert!(positional.validate().is_err());
        let mut positional = original.clone();
        positional.review["plan"] = json!([
            binding.review.plan.schema,
            binding.review.plan.source_package,
            binding.review.plan.output
        ]);
        assert!(positional.validate().is_err());
        let mut positional = original.clone();
        positional.build_receipt = json!([
            binding.build.status,
            binding.build.signed,
            binding.build.plan_sha256,
            binding.build.sha256,
            binding.build.content_sha256,
            binding.build.path
        ]);
        assert!(positional.validate().is_err());
        for (field, value) in [
            ("signed", json!("false")),
            ("signed", json!(true)),
            ("sha256", json!(64)),
            ("contentSha256", json!("A".repeat(64))),
            ("path", json!(r"D:\Fixture\different.msix")),
        ] {
            let mut wrong = original.clone();
            wrong.build_receipt[field] = value;
            assert!(wrong.validate().is_err(), "Accepted {field}");
        }
    }

    fn synthetic_proof() -> Value {
        json!({
            "status":"verified signed candidate",
            "verified":true,
            "planSha256":"a".repeat(64),
            "unsignedSha256":"b".repeat(64),
            "signedSha256":"d".repeat(64),
            "contentSha256":"c".repeat(64),
            "signerCertificateSha256":"e".repeat(64),
            "timestampCertificateSha256":"f".repeat(64),
            "timestampPresent":true
        })
    }

    #[test]
    fn typed_proof_binding_preserves_refusals_and_raw_proof() {
        let receipts = pair();
        let binding = receipts.binding().unwrap();
        let raw = synthetic_proof();
        let saved = raw.clone();
        let proof = matching_proof(&raw, &binding.build).unwrap();
        assert_eq!(proof.signed_sha256, "d".repeat(64));
        assert_eq!(raw, saved);
        let positional = json!([
            proof.status,
            proof.verified,
            proof.plan_sha256,
            proof.unsigned_sha256,
            proof.signed_sha256,
            proof.content_sha256
        ]);
        assert!(matching_proof(&positional, &binding.build).is_err());
        for (field, value) in [
            ("status", json!("review")),
            ("verified", json!("true")),
            ("verified", json!(false)),
            ("planSha256", json!("0".repeat(64))),
            ("unsignedSha256", json!("0".repeat(64))),
            ("contentSha256", json!("0".repeat(64))),
            ("signedSha256", json!("D".repeat(64))),
        ] {
            let mut wrong = raw.clone();
            wrong[field] = value;
            assert!(
                matching_proof(&wrong, &binding.build).is_err(),
                "Accepted {field}"
            );
        }
        // A UI proof binding did not previously require handoff-only fields.
        let mut missing_certificate = raw.clone();
        missing_certificate
            .as_object_mut()
            .unwrap()
            .remove("timestampCertificateSha256");
        assert!(matching_proof(&missing_certificate, &binding.build).is_ok());
        assert!(aiw_probe::SignedMsixCertificateProof::deserialize(&missing_certificate).is_err());
    }

    fn synthetic_full_plan(full_trust: bool) -> Value {
        json!({
            "schema":"aiw.dev/portable-msix-candidate/v1",
            "sourcePackage":r"C:\Fixture\replay", "sourcePackageSha256":"2".repeat(64),
            "name":"AIW.Test", "publisher":"CN=Test", "version":"1.0.0.0",
            "architecture":"x64", "fullTrust":full_trust, "executable":"tool.exe",
            "payload":[{"source":"tool.exe","destination":"App/tool.exe","size":123,"sha256":"3".repeat(64)}],
            "manifestSha256":"4".repeat(64), "logoSha256":"5".repeat(64),
            "verificationEngine":"workbench","verificationEngineSha256":"6".repeat(64),
            "makeAppxSha256":"7".repeat(64), "output":r"C:\Fixture\original.msix"
        })
    }

    #[test]
    fn verified_v1_projection_preserves_full_and_restricted_mode_and_payload() {
        // Typed projection is downstream of native verification; these
        // synthetic receipts exercise field mapping, not actual signature trust.
        let receipts = pair();
        let raw_proof = synthetic_proof();
        for (mode, architecture) in [(true, "x64"), (false, "x64"), (true, "x86"), (false, "x86")] {
            let mut raw_plan = synthetic_full_plan(mode);
            raw_plan["architecture"] = json!(architecture);
            let original = raw_plan.clone();
            let plan = aiw_probe::PortableMsixV1Plan::deserialize(&raw_plan).unwrap();
            let proof = matching_proof(&raw_proof, &receipts.binding().unwrap().build).unwrap();
            let certificates =
                aiw_probe::SignedMsixCertificateProof::deserialize(&raw_proof).unwrap();
            let request = project_verified_lifecycle(
                aiw_probe::MSIX_WORKER_UUID.into(),
                plan,
                proof,
                certificates,
            )
            .unwrap();
            assert_eq!(request.full_trust, mode);
            assert_eq!(request.architecture, architecture);
            assert_eq!(request.plan_sha256, "a".repeat(64));
            assert_eq!(request.unsigned_sha256, "b".repeat(64));
            assert_eq!(request.signed_sha256, "d".repeat(64));
            assert_eq!(request.content_sha256, "c".repeat(64));
            assert_eq!(request.package_name, "AIW.Test");
            assert_eq!(request.payload[0].destination, "App/tool.exe");
            assert_eq!(request.payload[0].size, 123);
            assert_eq!(request.signer_certificate_sha256, "e".repeat(64));
            assert_eq!(request.timestamp_certificate_sha256, "f".repeat(64));
            assert_eq!(raw_plan, original);
        }
        // Native signed V1 requires fullTrust, so the projection must never
        // invent it or mutate a retained historical plan.
        let mut missing = synthetic_full_plan(true);
        missing.as_object_mut().unwrap().remove("fullTrust");
        assert!(aiw_probe::PortableMsixV1Plan::deserialize(&missing).is_err());
    }

    #[test]
    fn explicit_internet_client_plan_and_signed_proof_project_only_v4() {
        let mut receipts = pair();
        let mut plan = synthetic_full_plan(false);
        plan["schema"] = json!("aiw.dev/portable-msix-candidate/v2");
        plan["internetClient"] = json!(true);
        receipts.review["plan"] = plan.clone();
        assert!(receipts.validate().is_err());
        receipts.build_receipt["internetClient"] = json!(true);
        receipts.validate().unwrap();
        let mut proof_raw = synthetic_proof();
        assert!(matching_proof(&proof_raw, &receipts.binding().unwrap().build).is_err());
        proof_raw["internetClient"] = json!(true);
        let input = aiw_probe::PortableMsixV1Plan::deserialize(&plan).unwrap();
        let proof = matching_proof(&proof_raw, &receipts.binding().unwrap().build).unwrap();
        let certificates = aiw_probe::SignedMsixCertificateProof::deserialize(&proof_raw).unwrap();
        let request = project_verified_lifecycle(
            aiw_probe::MSIX_WORKER_UUID.into(),
            input,
            proof,
            certificates,
        )
        .unwrap();
        assert_eq!(
            request.schema,
            aiw_probe::SIGNED_MSIX_INTERNET_CLIENT_LIFECYCLE_SCHEMA
        );
        assert!(
            request.internet_client
                && !request.full_trust
                && !request.permits_legacy_fixed_worker()
        );
        let mut wrong = receipts.clone();
        wrong.review["plan"]["fullTrust"] = json!(true);
        assert!(wrong.validate().is_err());
        let mut wrong = receipts.clone();
        wrong.review["plan"]["schema"] = json!("aiw.dev/portable-msix-candidate/v1");
        assert!(wrong.validate().is_err());
        let mut wrong = receipts;
        wrong.review["plan"]["internetClient"] = json!(false);
        assert!(wrong.validate().is_err());
    }

    #[test]
    fn held_local_receipt_file_loads_before_any_verification() {
        let root = std::env::temp_dir().join(format!(
            "aiw-receipt-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let file = root.join("receipts.json");
        let original = pair();
        std::fs::write(&file, original.export_bytes().unwrap()).unwrap();
        let canonical = file.canonicalize().unwrap();
        let spelling = canonical.to_str().unwrap();
        let observed = load(Path::new(
            spelling.strip_prefix(r"\\?\").unwrap_or(spelling),
        ));
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_dir(&root).unwrap();
        assert_eq!(observed.unwrap(), original);
    }
}
