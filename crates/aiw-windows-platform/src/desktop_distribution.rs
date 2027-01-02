//! Read-only enrollment from the exact current desktop distribution. The
//! independently supplied canonical receipt hash is the trust input; an adjacent
//! receipt alone is never an enrollment authority.
use crate::{
    HeldApplicationFile, HeldPortableDirectory, HeldPowerShell, PackagePowerShellOperation,
};
use aiw_probe::{PortableContentEntry, PortableEntryAuthority};
use aiw_schema::ApplicationArchitecture;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const ALPHA4: &str = "aiw.dev/desktop-package/v0alpha4";
const DESKTOP: &str = "aiw-desktop.exe";
const GUEST: &str = "aiw-guest-agent.exe";
const RECEIPT: &str = "receipt.json";
const RECEIPT_LIMIT: u64 = 1024 * 1024;
const IMAGE_LIMIT: u64 = 256 * 1024 * 1024;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedBundledGuestAgent {
    pub guest_agent: String,
    pub guest_agent_sha256: String,
    pub guest_agent_size_bytes: u64,
    pub receipt_sha256: String,
    pub source_revision: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReceiptProjection {
    schema_version: String,
    source_revision: String,
    receipt_sha256: String,
    desktop_sha256: String,
    guest_agent_sha256: String,
    files: Vec<FileRecord>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FileRecord {
    path: String,
    size_bytes: u64,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Verification {
    schema_version: String,
    package_schema_version: String,
    source_revision: String,
    receipt_sha256: String,
    files_verified: usize,
    exact_inventory: bool,
}

fn canonical_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && value.bytes().any(|b| b != b'0')
}

fn held_entry<'a>(
    held: &'a HeldPortableDirectory,
    name: &str,
) -> Result<(&'a PortableContentEntry, &'a PortableEntryAuthority), String> {
    let content = held
        .manifest()
        .entries
        .iter()
        .find(|entry| entry.relative_path == name)
        .ok_or_else(|| format!("Distribution member {name} is missing"))?;
    let authority = held
        .authority()
        .entries
        .iter()
        .find(|entry| entry.relative_path == name)
        .ok_or_else(|| format!("Distribution member {name} identity is missing"))?;
    Ok((content, authority))
}

fn receipt_record<'a>(
    receipt: &'a ReceiptProjection,
    name: &str,
    content: &PortableContentEntry,
) -> Result<&'a FileRecord, String> {
    let mut records = receipt.files.iter().filter(|entry| entry.path == name);
    let record = records
        .next()
        .ok_or_else(|| format!("Receipt record {name} missing"))?;
    if records.next().is_some()
        || record.size_bytes != content.size_bytes
        || content.sha256.as_deref() != Some(record.sha256.as_str())
    {
        return Err(format!("Receipt member {name} differs from the held file"));
    }
    Ok(record)
}

/// Only the current running image's parent is eligible. No caller path,
/// process start, package write, signature enrollment or app approval.
pub fn verify_current_desktop_bundled_agent(
    receipt_sha256: &str,
) -> Result<VerifiedBundledGuestAgent, String> {
    let desktop = std::env::current_exe().map_err(|e| e.to_string())?;
    verify_at(&desktop, receipt_sha256)
}

fn verify_at(desktop: &Path, receipt_sha256: &str) -> Result<VerifiedBundledGuestAgent, String> {
    if !canonical_hex(receipt_sha256, 64) {
        return Err(
            "Enter the independently obtained canonical final distribution receipt SHA-256.".into(),
        );
    }
    if desktop.file_name().and_then(|name| name.to_str()) != Some(DESKTOP) {
        return Err("This is not the fixed packaged Workbench executable. Choose an independently enrolled agent manually.".into());
    }
    let parent = desktop.parent().ok_or("Packaged desktop parent missing")?;
    let held =
        HeldPortableDirectory::open_desktop_distribution(parent).map_err(|e| e.to_string())?;
    let root = PathBuf::from(&held.manifest().root_path);
    // The original standalone verifier accepts an ordinary DOS path. Do not
    // normalize a verbatim-only trailing-dot/space component into another path.
    if root
        .components()
        .any(|c| c.as_os_str().to_string_lossy().ends_with(['.', ' ']))
    {
        return Err("Distribution must use an ordinary local directory path.".into());
    }
    let (desktop_content, desktop_authority) = held_entry(&held, DESKTOP)?;
    let running =
        HeldApplicationFile::open_bounded(desktop, IMAGE_LIMIT).map_err(|e| e.to_string())?;
    if running.observation().identity != desktop_authority.identity
        || desktop_content.sha256.as_deref() != Some(running.observation().sha256.as_str())
        || desktop_content.size_bytes != running.observation().size_bytes
    {
        return Err("Running desktop does not match the held distribution image.".into());
    }
    let (receipt_content, receipt_authority) = held_entry(&held, RECEIPT)?;
    let receipt_file = HeldApplicationFile::open_bounded(&root.join(RECEIPT), RECEIPT_LIMIT)
        .map_err(|e| e.to_string())?;
    if receipt_file.observation().identity != receipt_authority.identity
        || receipt_content.sha256.as_deref() != Some(receipt_file.observation().sha256.as_str())
    {
        return Err("Distribution receipt changed while opening.".into());
    }
    let receipt: ReceiptProjection = serde_json::from_slice(
        &receipt_file
            .read_bounded(RECEIPT_LIMIT)
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("Distribution receipt is not usable: {e}"))?;
    if receipt.schema_version != ALPHA4
        || receipt.receipt_sha256 != receipt_sha256
        || !canonical_hex(&receipt.source_revision, 40)
    {
        return Err(
            "Distribution receipt does not match the independently supplied canonical identity."
                .into(),
        );
    }
    // sourceRevision is only a candidate until the original verifier
    // recomputes the canonical digest, which binds that exact field.
    let request = serde_json::to_vec(&serde_json::json!({
        "packageRoot":root, "receiptSha256":receipt_sha256, "sourceRevision":receipt.source_revision,
    })).map_err(|e| e.to_string())?;
    let runtime = HeldPowerShell::observe().map_err(|e| e.to_string())?;
    let proof: Verification = serde_json::from_value(
        runtime
            .execute_package_operation(
                PackagePowerShellOperation::VerifyDesktopDistribution,
                request,
            )
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("Distribution verification response refused: {e}"))?;
    if proof.schema_version != "aiw.dev/desktop-package-verification/v0alpha1"
        || proof.package_schema_version != ALPHA4
        || proof.source_revision != receipt.source_revision
        || proof.receipt_sha256 != receipt_sha256
        || proof.files_verified != 8
        || !proof.exact_inventory
    {
        return Err(
            "The original verifier did not confirm the expected exact distribution.".into(),
        );
    }
    let desktop_record = receipt_record(&receipt, DESKTOP, desktop_content)?;
    let (guest_content, guest_authority) = held_entry(&held, GUEST)?;
    let guest_record = receipt_record(&receipt, GUEST, guest_content)?;
    if desktop_record.sha256 != receipt.desktop_sha256
        || guest_record.sha256 != receipt.guest_agent_sha256
        || !canonical_hex(&guest_record.sha256, 64)
        || guest_record.size_bytes == 0
        || held.execution_architecture(GUEST)? != ApplicationArchitecture::X64
    {
        return Err(
            "Verified distribution executable identity or AMD64 guest-agent header differs.".into(),
        );
    }
    // The exact held roster and both physical object identities survived the
    // verifier. The session receives only the actual verified raw agent digest;
    // each subsequent preparation still holds and checks those bytes independently.
    held.revalidate().map_err(|e| e.to_string())?;
    running.revalidate().map_err(|e| e.to_string())?;
    receipt_file.revalidate().map_err(|e| e.to_string())?;
    Ok(VerifiedBundledGuestAgent {
        guest_agent: guest_authority.identity.final_path.clone(),
        guest_agent_sha256: guest_record.sha256.clone(),
        guest_agent_size_bytes: guest_record.size_bytes,
        receipt_sha256: proof.receipt_sha256,
        source_revision: proof.source_revision,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("aiw-bundled-agent-test-{}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn inert_x64_header() -> Vec<u8> {
        let mut bytes = vec![0u8; 64 + 24 + 112];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&112u16.to_le_bytes());
        bytes[86..88].copy_from_slice(&2u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes
    }

    // Test-only canonical fixture author, not a second production verifier.
    fn author_receipt(root: &Path) -> String {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Core {
            schema_version: &'static str,
            source_revision: String,
            product_ids: Vec<String>,
            cli_sha256: String,
            desktop_sha256: String,
            guest_agent_sha256: String,
            files: Vec<FileRecord>,
            receipt_last: bool,
        }
        let paths = [
            "LICENSE",
            "README.txt",
            "THIRD-PARTY-NOTICES.txt",
            DESKTOP,
            GUEST,
            "aiw-msix-worker.exe",
            "aiw.exe",
            "verify-desktop-package.ps1",
        ];
        let files: Vec<FileRecord> = paths
            .into_iter()
            .map(|path| {
                let bytes = fs::read(root.join(path)).unwrap();
                FileRecord {
                    path: path.into(),
                    size_bytes: bytes.len() as u64,
                    sha256: hex::encode(Sha256::digest(&bytes)),
                }
            })
            .collect();
        let get_hash = |path| {
            files
                .iter()
                .find(|record| record.path == path)
                .unwrap()
                .sha256
                .clone()
        };
        let core = Core {
            schema_version: ALPHA4,
            source_revision: "a".repeat(40),
            product_ids: vec![],
            cli_sha256: get_hash("aiw.exe"),
            desktop_sha256: get_hash(DESKTOP),
            guest_agent_sha256: get_hash(GUEST),
            files,
            receipt_last: true,
        };
        let canonical = serde_json::to_string(&core).unwrap();
        let pin = hex::encode(Sha256::digest(canonical.as_bytes()));
        fs::write(
            root.join(RECEIPT),
            format!(
                "{},\"receiptSha256\":\"{}\"}}",
                canonical.strip_suffix('}').unwrap(),
                pin
            ),
        )
        .unwrap();
        pin
    }

    #[test]
    fn bundled_guest_verification_refuses_drift_and_never_executes_adjacent_verifier() {
        let fixture = Fixture::new();
        let package = fixture.0.join("package");
        fs::create_dir(&package).unwrap();
        let root = &package;
        let desktop = root.join(DESKTOP);
        fs::write(&desktop, inert_x64_header()).unwrap();
        // Loose workbench output must refuse before invoking any verifier.
        assert!(
            verify_at(&desktop, &"b".repeat(64))
                .unwrap_err()
                .contains("exact nine")
        );
        for path in [
            "LICENSE",
            "README.txt",
            "THIRD-PARTY-NOTICES.txt",
            "aiw-msix-worker.exe",
            "aiw.exe",
        ] {
            fs::write(root.join(path), b"synthetic fixture only").unwrap();
        }
        fs::write(root.join(GUEST), inert_x64_header()).unwrap();
        // A trusted inert fixture deliberately contains a script which would
        // fail if the product attempted to execute the writable sibling.
        fs::write(
            root.join("verify-desktop-package.ps1"),
            b"throw 'adjacent script must never execute'",
        )
        .unwrap();
        let pin = author_receipt(root);
        let enrolled = verify_at(&desktop, &pin).unwrap();
        assert_eq!(enrolled.source_revision, "a".repeat(40));
        assert_eq!(enrolled.receipt_sha256, pin);
        assert_eq!(
            enrolled.guest_agent_size_bytes,
            inert_x64_header().len() as u64
        );
        assert_eq!(
            enrolled.guest_agent_sha256,
            hex::encode(Sha256::digest(inert_x64_header()))
        );
        assert!(verify_at(&desktop, &"c".repeat(64)).is_err());
        assert!(verify_at(&root.join("aiw.exe"), &pin).is_err());
        assert!(verify_at(&root.join("AIW-DE~1.EXE"), &pin).is_err());
        assert!(verify_at(&root.join("AIW-DESKTOP.EXE"), &pin).is_err());
        let original_receipt = fs::read_to_string(root.join(RECEIPT)).unwrap();
        fs::write(
            root.join(RECEIPT),
            original_receipt.replace(&"a".repeat(40), &"f".repeat(40)),
        )
        .unwrap();
        assert!(verify_at(&desktop, &pin).is_err());
        fs::write(root.join(RECEIPT), original_receipt).unwrap();

        // Alter the running image but leave the trusted receipt unchanged.
        fs::write(&desktop, b"replacement desktop image").unwrap();
        assert!(verify_at(&desktop, &pin).is_err());
        fs::write(&desktop, inert_x64_header()).unwrap();

        // A fully self-consistent adjacent receipt with a new agent cannot
        // enroll under the previously supplied independent canonical hash.
        let mut replacement = inert_x64_header();
        replacement.push(1);
        fs::write(root.join(GUEST), replacement).unwrap();
        let substituted_pin = author_receipt(root);
        assert_ne!(substituted_pin, pin);
        assert!(verify_at(&desktop, &pin).is_err());
        assert!(verify_at(&desktop, &substituted_pin).is_ok());

        // A same-name directory/reparse replacement must refuse before reading
        // its children (the target's canary remains unmodified).
        fs::remove_file(root.join(RECEIPT)).unwrap();
        let target = fixture.0.join("reparse-target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("canary"), b"untouched").unwrap();
        let junction = root.join(RECEIPT);
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(verify_at(&desktop, &substituted_pin).is_err());
        assert_eq!(fs::read(target.join("canary")).unwrap(), b"untouched");
        fs::remove_dir(junction).unwrap();
    }

    #[test]
    #[ignore = "requires the trusted existing extracted desktop distribution and its independent canonical receipt SHA"]
    fn genuine_existing_distribution_verifies_without_running_the_desktop() {
        let root = PathBuf::from(std::env::var("AIW_VERIFIED_DESKTOP_ROOT").unwrap());
        let pin = std::env::var("AIW_VERIFIED_DESKTOP_RECEIPT_SHA256").unwrap();
        let result = verify_at(&root.join(DESKTOP), &pin).unwrap();
        assert_eq!(result.receipt_sha256, pin);
        assert!(canonical_hex(&result.guest_agent_sha256, 64));
        assert!(result.guest_agent_size_bytes > 0);
    }
}
