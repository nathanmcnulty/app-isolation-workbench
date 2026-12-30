//! Manual VM test: supply the project-owned replay produced by the PowerShell
//! portable MSIX regression test. No application is executed.
#[cfg(not(windows))]
fn main() {}
#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use aiw_admin_workflow::portable_msix::{CandidateRequest, build, review};
    use aiw_admin_workflow::portable_msix_receipts::{
        RECEIPT_SCHEMA, ReceiptPair, SignedCopyRequest, load, verify,
    };
    use anyhow::{Context, ensure};
    use std::{fs, io::Write, path::PathBuf};

    let mut args = std::env::args_os().skip(1);
    let package = PathBuf::from(args.next().context("Replay package required")?);
    let manifest_sha256 = args
        .next()
        .context("Manifest hash required")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("Invalid digest"))?;
    let output = PathBuf::from(args.next().context("New output required")?);
    ensure!(args.next().is_none(), "Unexpected arguments");
    let parent = package.parent().context("Missing scratch parent")?;
    ensure!(
        parent.parent() == Some(std::env::temp_dir().as_path())
            && parent
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with("aiw-portable-msix-test-"))
            && output.parent() == Some(parent)
            && fs::read(package.join("payload/data.txt"))? == b"project-owned control",
        "Use only the scratch fixture from the portable MSIX regression test"
    );
    let request = CandidateRequest {
        package,
        manifest_sha256,
        output,
        executable: "control.exe".into(),
        name: "AIW.PortableControl".into(),
        publisher: "CN=AIW Control".into(),
        version: "1.0.0.0".into(),
    };
    let cancelled = review(request.clone())?;
    ensure!(
        cancelled["status"] == "review" && !request.output.exists(),
        "Review wrote output"
    );
    let approved = review(request.clone())?;
    let pin = approved["planSha256"]
        .as_str()
        .context("Review lacks digest")?
        .to_owned();
    ensure!(cancelled["planSha256"] == pin, "Same reviewed plan changed");
    ensure!(
        build(request.clone(), "0".repeat(64)).is_err() && !request.output.exists(),
        "Wrong pin published output"
    );
    let mut changed = request.clone();
    changed.version = "2.0.0.0".into();
    ensure!(
        build(changed, pin.clone()).is_err() && !request.output.exists(),
        "Changed plan published output"
    );
    let result = build(request.clone(), pin.clone())?;
    ensure!(
        result["status"] == "pre-sign candidate"
            && result["signed"] == false
            && result["planSha256"] == pin
            && request.output.exists(),
        "Expected unsigned candidate"
    );
    let parent = request
        .output
        .parent()
        .context("Missing scratch output parent")?;
    let receipts = ReceiptPair {
        schema: RECEIPT_SCHEMA.into(),
        review: approved,
        build_receipt: result.clone(),
    };
    let saved = parent.join("native-receipts.json");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&saved)?
        .write_all(&receipts.export_bytes()?)?;
    let restored = load(&saved)?;
    ensure!(
        receipts == restored,
        "Saved pair differs from the actual review and build"
    );
    let moved = parent.join("native-moved-original.msix");
    let copy = parent.join("native-unsigned-copy.msix");
    fs::copy(&request.output, &moved)?;
    fs::copy(&request.output, &copy)?;
    let refusal = |pair: ReceiptPair,
                   unsigned: PathBuf,
                   signed_copy: PathBuf,
                   reason: &str|
     -> anyhow::Result<()> {
        let error = verify(SignedCopyRequest {
            receipts: pair,
            unsigned,
            signed_copy,
        })
        .expect_err("Unsigned or altered input must never verify");
        ensure!(
            format!("{error:#}").contains(reason),
            "Unexpected verification refusal: {error:#}"
        );
        Ok(())
    };
    refusal(
        restored.clone(),
        moved.clone(),
        copy.clone(),
        "does not contain an embedded MSIX signature",
    )?;
    refusal(
        restored.clone(),
        moved.clone(),
        moved.clone(),
        "separately signed copy",
    )?;
    let mut altered = restored.clone();
    altered.review["plan"]["name"] = serde_json::json!("AIW.AlteredControl");
    refusal(
        altered,
        moved.clone(),
        copy.clone(),
        "Review plan no longer matches",
    )?;
    let bad_original = parent.join("native-bad-original.msix");
    fs::copy(&moved, &bad_original)?;
    fs::OpenOptions::new()
        .append(true)
        .open(&bad_original)?
        .write_all(b"drift")?;
    refusal(restored, bad_original, copy, "Unsigned file differs")?;
    eprintln!(
        "Native receipt controls: exact pair saved/reopened; moved identical original reached signature check; unsigned copy, same file, altered canonical plan and altered original refused."
    );
    // Test downstream drift using another output, so collision refusal can't
    // accidentally mask a broken package-verification boundary.
    let mut drift = request.clone();
    drift.output.set_file_name("drift-refused.msix");
    let drift_plan = review(drift.clone())?;
    let payload = request.package.join("payload/data.txt");
    let original = fs::read(&payload)?;
    fs::write(&payload, b"modified control")?;
    let refused = build(
        drift.clone(),
        drift_plan["planSha256"]
            .as_str()
            .context("Missing drift pin")?
            .into(),
    );
    fs::write(&payload, original)?;
    ensure!(
        refused.is_err() && !drift.output.exists(),
        "Changed source published output"
    );
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}
