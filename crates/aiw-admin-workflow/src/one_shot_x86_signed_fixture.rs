//! Temporary test-only fixed signed qualification fixture. This is unsigned
//! assembly, not a fabricated assessment or retained runtime receipt.
use super::*;
use crate::portable_msix::{self, CandidateRequest, PackageMode};
use anyhow::Context;
use std::io::Write;

#[test]
#[ignore = "fixed project-owned x86 signing workflow; builds only, never executes"]
fn build_fixed_x86_signed_candidate() -> Result<()> {
    let root = PathBuf::from(std::env::var("AIW_X86_FIXTURE_ROOT")?);
    let output = PathBuf::from(std::env::var("AIW_X86_FIXTURE_OUTPUT")?);
    let source = root.join("source");
    let held = aiw_windows_platform::HeldPortableDirectory::open(&source)?;
    let manifest = held.manifest().clone();
    if manifest.entries.len() != 1
        || manifest.entries[0].relative_path != "control.exe"
        || held
            .execution_architecture("control.exe")
            .map_err(anyhow::Error::msg)?
            != ApplicationArchitecture::X86
    {
        bail!("Fixed x86 test-only application inventory differs");
    }
    held.revalidate()?;
    drop(held);
    let mut project = project_for_entry(
        PortableKind::Folder,
        &manifest,
        "control.exe",
        AssessmentMode::ClassicAppContainer,
        ApplicationArchitecture::X86,
    )?;
    project.scenarios[0].steps.pop();
    project.scenarios[0].description =
        "Fixed project-owned x86 signing control; packaging only, no application execution.".into();
    let mut settings = basic_settings(&project);
    settings.assertions.clear();
    let (package, manifest_sha256) = crate::application_package::export_x86_packaging_source(
        &project,
        &settings,
        &source,
        false,
        &manifest.manifest_sha256,
        &root,
        "package",
    )?;
    let request = CandidateRequest {
        package,
        manifest_sha256,
        package_mode: PackageMode::AppContainer,
        executable: "control.exe".into(),
        name: "AIW.RestrictedX86OperatorControl".into(),
        publisher: "CN=Nathan McNulty, O=Nathan McNulty, L=Soldotna, S=Alaska, C=US".into(),
        version: "1.0.0.0".into(),
        output: output.join("approved.msix"),
    };
    let review = portable_msix::review(request.clone())?;
    let approval = review["planSha256"]
        .as_str()
        .context("Missing review pin")?;
    let built = portable_msix::build(request, approval.into())?;
    if review["plan"]["architecture"] != "x86"
        || review["plan"]["fullTrust"] != false
        || built["payloadFiles"] != 1
        || built["signed"] != false
    {
        bail!("Fixed unsigned x86 review/build differs");
    }
    for (name, value) in [("review.json", review), ("build.json", built)] {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(output.join(name))?;
        file.write_all(&serde_json::to_vec_pretty(&value)?)?;
        file.sync_all()?;
    }
    Ok(())
}
