//! Retain the actual review and build records as data. The existing signed-copy
//! verifier, not the JSON container or its filename, decides whether to verify.
use crate::portable_msix::{assemble_fixed_program, run_fixed_package_program};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub const RECEIPT_SCHEMA: &str = "aiw.dev/portable-msix-receipts/v1";
const RECEIPT_LIMIT: u64 = 4 * 1024 * 1024;
const FRAGMENTS: [&str; 6] = [
    include_str!("../../../scripts/powershell-runtime.ps1"),
    include_str!("../../../scripts/local-directory.ps1"),
    include_str!("../../../scripts/portable-msix-manifest.ps1"),
    include_str!("../../../scripts/machine-sdk.ps1"),
    include_str!("../../../scripts/portable-msix-verification.ps1"),
    include_str!("../../../scripts/signed-portable-msix-verification.ps1"),
];

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiptPair {
    pub schema: String,
    pub review: Value,
    pub build_receipt: Value,
}

fn digest(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')))
}

/// Validate local DOS spelling before opening a path. A saved receipt is not
/// authority to contact a UNC server or open a device path.
pub fn is_local_dos(path: &Path) -> bool {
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

impl ReceiptPair {
    /// Basic pair shape; this is *not* canonical plan or signature verification.
    /// Verification always rechecks the exact V1 plan and actual archive bytes.
    pub fn validate(&self) -> Result<()> {
        let plan = &self.review["plan"];
        let build = &self.build_receipt;
        if self.schema != RECEIPT_SCHEMA
            || self.review["status"] != "review"
            || plan["schema"] != "aiw.dev/portable-msix-candidate/v1"
            || build["status"] != "pre-sign candidate"
            || build["signed"] != false
            || !digest(&self.review["planSha256"])
            || build["planSha256"] != self.review["planSha256"]
            || !digest(&build["sha256"])
            || !digest(&build["contentSha256"])
            || build["path"] != plan["output"]
            || !build["path"]
                .as_str()
                .is_some_and(|s| is_local_dos(Path::new(s)))
            || !plan["sourcePackage"]
                .as_str()
                .is_some_and(|s| is_local_dos(Path::new(s)))
        {
            bail!("Select matching trusted Workbench Review and pre-sign Build receipts.");
        }
        Ok(())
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

fn fixed_verifier() -> String {
    assemble_fixed_program(
        &FRAGMENTS,
        r#"
$null = Assert-AiwPowerShellRuntime
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json -Depth 100
Test-AiwSignedCopy $request.receipts.review $request.receipts.buildReceipt $request.unsigned $request.signedCopy | ConvertTo-Json -Depth 12 -Compress
"#,
    )
}

pub fn verify(request: SignedCopyRequest) -> Result<Value> {
    request.receipts.validate()?;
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
        "receipts":request.receipts, "unsigned":original.path(), "signedCopy":signed.path(),
    }))?;
    if input.len() as u64 > RECEIPT_LIMIT + 256 * 1024 {
        bail!("The receipt pair exceeds the supported file size.");
    }
    let result =
        run_fixed_package_program(&fixed_verifier(), input, "Signed-copy verification", || {
            original.revalidate()?;
            signed.revalidate()?;
            Ok(())
        })?;
    original.revalidate()?;
    signed.revalidate()?;
    let build = &request.receipts.build_receipt;
    if result["status"] != "verified signed candidate"
        || result["verified"] != true
        || result["planSha256"] != build["planSha256"]
        || result["unsignedSha256"] != build["sha256"]
        || result["contentSha256"] != build["contentSha256"]
        || !digest(&result["signedSha256"])
    {
        bail!("The verifier returned no matching signed package proof.");
    }
    Ok(result)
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
    let worker_uuid = aiw_probe::normalize_msix_worker_id(worker_id).map_err(anyhow::Error::msg)?;
    let controller = aiw_windows_platform::observe_msix_worker_id()
        .map_err(|error| anyhow::anyhow!("Cannot identify this PC: {error}"))?;
    if worker_uuid == controller {
        bail!("Choose a separate test PC, not this Workbench PC.");
    }
    let review = request.receipts.review.clone();
    let proof = verify(request)?;
    let plan = &review["plan"];
    fn string(record: &Value, field: &str) -> Result<String> {
        record[field]
            .as_str()
            .map(str::to_owned)
            .with_context(|| format!("Missing verified {field}"))
    }
    let prepared = aiw_probe::SignedMsixLifecycleRequest {
        schema: aiw_probe::SIGNED_MSIX_LIFECYCLE_SCHEMA.into(),
        worker_uuid,
        plan_sha256: string(&proof, "planSha256")?,
        unsigned_sha256: string(&proof, "unsignedSha256")?,
        signed_sha256: string(&proof, "signedSha256")?,
        content_sha256: string(&proof, "contentSha256")?,
        package_name: string(plan, "name")?,
        publisher: string(plan, "publisher")?,
        version: string(plan, "version")?,
        architecture: string(plan, "architecture")?,
        full_trust: plan["fullTrust"]
            .as_bool()
            .context("Missing verified runtime mode")?,
        executable: string(plan, "executable")?,
        manifest_sha256: string(plan, "manifestSha256")?,
        logo_sha256: string(plan, "logoSha256")?,
        signer_certificate_sha256: string(&proof, "signerCertificateSha256")?,
        timestamp_certificate_sha256: string(&proof, "timestampCertificateSha256")?,
        payload: serde_json::from_value(plan["payload"].clone())?,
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
        assert!(fixed_verifier().contains("Test-AiwSignedCopy $request.receipts.review"));
        assert!(crate::portable_msix::fixed_program_fits(&fixed_verifier()));
        let extra = json!({"receipts":restored,"unsigned":r"C:\Fixture\original.msix",
            "signedCopy":r"C:\Fixture\signed.msix", "script":"untrusted"});
        assert!(serde_json::from_value::<SignedCopyRequest>(extra).is_err());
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
