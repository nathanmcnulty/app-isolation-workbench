//! Manual VM test: supply the project-owned replay produced by the PowerShell
//! portable MSIX regression test. No application is executed.
#[cfg(not(windows))]
fn main() {}
#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use aiw_admin_workflow::portable_msix::{CandidateRequest, PackageMode, build, review};
    use aiw_admin_workflow::portable_msix_receipts::{
        RECEIPT_SCHEMA, ReceiptPair, SignedCopyRequest, load, verify,
    };
    use anyhow::{Context, ensure};
    use std::{fs, io::Write, path::PathBuf};

    let mut args = std::env::args_os().skip(1);
    let first = args.next().context("Replay package required")?;
    if first == "--verify-untrusted-signed" {
        let receipt_path = PathBuf::from(args.next().context("Owned receipt pair required")?);
        let signed_copy = PathBuf::from(args.next().context("Owned signed control required")?);
        let parent = receipt_path.parent().context("Missing scratch parent")?;
        ensure!(
            args.next().is_none()
                && parent.parent() == Some(std::env::temp_dir().as_path())
                && parent
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.starts_with("aiw-portable-msix-test-"))
                && receipt_path == parent.join("native-receipts.json")
                && signed_copy == parent.join("signed-copy.msix"),
            "Use only the locally generated signed control and receipt fixture"
        );
        let receipts = load(&receipt_path)?;
        let unsigned = parent.join("native-workbench.msix");
        ensure!(
            receipts.build_receipt["path"].as_str() == unsigned.to_str(),
            "Different original fixture"
        );
        let error = verify(SignedCopyRequest {
            receipts,
            unsigned,
            signed_copy,
        })
        .expect_err("Untrusted, untimestamped control must not verify");
        let message = format!("{error:#}");
        ensure!(
            message.contains("Windows did not validate the embedded signature")
                || message.contains("no trusted timestamp"),
            "Unexpected native trust refusal: {message}"
        );
        eprintln!(
            "Native signed-copy control reached Windows signature/timestamp policy with real SignTool path: {message}"
        );
        return Ok(());
    }
    let package = PathBuf::from(first);
    let manifest_sha256 = args
        .next()
        .context("Manifest hash required")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("Invalid digest"))?;
    let output = PathBuf::from(args.next().context("New output required")?);
    let redirect = args.next().map(PathBuf::from);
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
        package_mode: Default::default(),
        package,
        manifest_sha256,
        output,
        executable: "control.exe".into(),
        name: "AIW.PortableControl".into(),
        publisher: "CN=AIW Control".into(),
        version: "1.0.0.0".into(),
    };
    // Reject missing and redirected output parents before the package program
    // starts. The junction's missing descendant demonstrates root-first
    // rejection rather than a failed deep-path canonicalization.
    for output in [
        request
            .output
            .with_file_name("missing-parent")
            .join("new.msix"),
        request.package.join("not-outside.msix"),
        PathBuf::from(r"\\server\share\no-probe.msix"),
        PathBuf::from(r"\\?\UNC\server\share\no-probe.msix"),
        request
            .output
            .with_file_name("subdir")
            .join("..")
            .join("no-probe.msix"),
    ] {
        let mut invalid = request.clone();
        invalid.output = output;
        ensure!(review(invalid).is_err(), "Unsafe output accepted");
    }
    if let Some(redirect) = &redirect {
        let mut invalid = request.clone();
        invalid.output = redirect.join("absent-descendant").join("new.msix");
        let error = review(invalid).expect_err("Redirected parent must refuse");
        ensure!(
            format!("{error:#}").contains("link, reparse point"),
            "Did not refuse the redirect itself: {error:#}"
        );
    }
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
    let mut restricted = request.clone();
    restricted.package_mode = PackageMode::AppContainer;
    ensure!(
        build(restricted.clone(), pin.clone()).is_err() && !request.output.exists(),
        "Wrong-mode review published output"
    );
    restricted.output.set_file_name("native-restricted.msix");
    let restricted_review = review(restricted.clone())?;
    let restricted_result = build(
        restricted.clone(),
        restricted_review["planSha256"]
            .as_str()
            .context("Restricted review lacks digest")?
            .into(),
    )?;
    ensure!(
        restricted_review["plan"]["fullTrust"] == false && restricted_result["signed"] == false,
        "Did not build requested restricted package"
    );
    let restricted_receipts = ReceiptPair {
        schema: RECEIPT_SCHEMA.into(),
        review: restricted_review,
        build_receipt: restricted_result,
    };
    let restricted_pair = restricted.output.with_extension("json");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&restricted_pair)?
        .write_all(&restricted_receipts.export_bytes()?)?;
    let unsigned_copy = restricted
        .output
        .with_file_name("native-restricted-unsigned-copy.msix");
    fs::copy(&restricted.output, &unsigned_copy)?;
    let rejected = verify(SignedCopyRequest {
        receipts: load(&restricted_pair)?,
        unsigned: restricted.output,
        signed_copy: unsigned_copy,
    })
    .expect_err("Unsigned restricted copy must not verify");
    ensure!(
        format!("{rejected:#}").contains("does not contain an embedded MSIX signature"),
        "Unexpected restricted verification refusal: {rejected:#}"
    );
    let result = build(request.clone(), pin.clone())?;
    ensure!(
        result["status"] == "pre-sign candidate"
            && result["signed"] == false
            && result["planSha256"] == pin
            && request.output.exists(),
        "Expected unsigned candidate"
    );
    let original_candidate = fs::read(&request.output)?;
    ensure!(
        review(request.clone()).is_err(),
        "Existing candidate was reviewable"
    );
    ensure!(
        build(request.clone(), pin.clone()).is_err(),
        "Existing candidate was overwritten"
    );
    ensure!(
        fs::read(&request.output)? == original_candidate,
        "Existing candidate changed"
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
    if let Some(redirect) = redirect {
        ensure!(
            redirect == parent.join("receipt-redirect"),
            "Unexpected redirect fixture"
        );
        let target = parent.join("redirect-target");
        fs::copy(&saved, target.join("receipts.json"))?;
        let err = load(&redirect.join("receipts.json"))
            .expect_err("Ancestor redirect must be refused before receipt open");
        ensure!(
            format!("{err:#}").contains("redirects are refused"),
            "Unexpected redirect refusal: {err:#}"
        );
        fs::copy(&request.output, target.join("original.msix"))?;
        let err = verify(SignedCopyRequest {
            receipts: restored.clone(),
            unsigned: redirect.join("original.msix"),
            signed_copy: request.output.clone(),
        })
        .expect_err("Ancestor redirect must be refused before package verification");
        ensure!(
            format!("{err:#}").contains("redirects are refused"),
            "Unexpected redirected original refusal: {err:#}"
        );
        eprintln!(
            "Native preflight refused the local junction for both saved receipts and unsigned package selection."
        );
    }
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
