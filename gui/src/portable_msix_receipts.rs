//! Desktop receipt export uses the same pinned-directory, no-overwrite helper
//! as Results. No file is silently created by building a candidate.
use aiw_admin_workflow::portable_msix_receipts::{ReceiptPair, is_local_dos};
use std::path::{Path, PathBuf};

pub fn save(receipts: &ReceiptPair, destination: &Path) -> Result<(), String> {
    if !is_local_dos(destination)
        || destination
            .extension()
            .and_then(|s| s.to_str())
            .is_none_or(|s| !s.eq_ignore_ascii_case("json"))
    {
        return Err("Choose a new .json receipt filename.".into());
    }
    let bytes = receipts
        .export_bytes()
        .map_err(|error| format!("{error:#}"))?;
    let source = receipts.review["plan"]["sourcePackage"]
        .as_str()
        .map(Path::new)
        .ok_or("Receipt replay location unavailable")?;
    let parent = destination.parent().ok_or("Export parent unavailable")?;
    // The actual Workbench review records a canonical local DOS path.
    // Also reject the same lexical source spelling (e.g. a retained CLI
    // receipt or a temp-directory short alias), before opening anything.
    if crate::results::contains_path(source, parent) {
        return Err("Export must be outside the retained replay package.".into());
    }
    let excluded = receipts.review["plan"]["sourcePackage"]
        .as_str()
        // The real review records the canonical local replay path. Do not
        // open an externally loaded receipt's source path just to export it.
        .map(|s| PathBuf::from(format!(r"\\?\{s}")))
        .into_iter()
        .collect::<Vec<_>>();
    crate::results::write_new(destination, &excluded, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn save_receipts_is_explicit_never_overwrites_and_reopens_exact_pair() {
        let root = std::env::temp_dir().join(format!("aiw-msix-receipt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let replay = root.join("replay");
        std::fs::create_dir(&replay).unwrap();
        let unsigned = root.join("original.msix");
        let pair = ReceiptPair {
            schema: aiw_admin_workflow::portable_msix_receipts::RECEIPT_SCHEMA.into(),
            review: json!({"status":"review","planSha256":"a".repeat(64),"makeAppxVersion":"10.0.28000.3231",
                "plan":{"schema":"aiw.dev/portable-msix-candidate/v1","sourcePackage":replay,"output":unsigned}}),
            build_receipt: json!({"status":"pre-sign candidate","signed":false,"planSha256":"a".repeat(64),
                "sha256":"b".repeat(64),"contentSha256":"c".repeat(64),"path":unsigned}),
        };
        let output = root.join("receipts.json");
        let existing = root.join("existing.json");
        std::fs::write(&existing, b"preserve").unwrap();
        assert!(save(&pair, &existing).is_err());
        assert_eq!(std::fs::read(&existing).unwrap(), b"preserve");
        assert!(save(&pair, &replay.join("receipts.json")).is_err());
        // The real native review records the canonical DOS spelling rather
        // than the environment's potentially short temp-directory spelling.
        let canonical = replay.canonicalize().unwrap();
        let mut canonical_pair = pair.clone();
        let spelling = canonical.to_str().unwrap();
        canonical_pair.review["plan"]["sourcePackage"] =
            json!(spelling.strip_prefix(r"\\?\").unwrap_or(spelling));
        assert!(save(&canonical_pair, &replay.join("receipts.json")).is_err());
        assert!(!output.exists());
        save(&pair, &output).unwrap();
        // The trusted receipt loader intentionally refuses aliases. Read back
        // this owned test file using its canonical ordinary DOS spelling.
        let canonical_output = output.canonicalize().unwrap();
        let spelling = canonical_output.to_str().unwrap();
        let readback = Path::new(spelling.strip_prefix(r"\\?\").unwrap_or(spelling));
        assert_eq!(
            aiw_admin_workflow::portable_msix_receipts::load(readback).unwrap(),
            pair
        );
        assert!(save(&pair, &output).is_err());
        std::fs::remove_file(output).unwrap();
        std::fs::remove_file(existing).unwrap();
        std::fs::remove_dir(replay).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
