//! Fixed Workbench package operations. The shared compiler and replay verifier have
//! already authenticated the manifest before any data is passed to PowerShell.
use aiw_windows_platform::PackagePowerShellOperation;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
const LOGO: &[u8] = include_bytes!("../../../gui/icons/icon.png");

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
pub enum PackageMode {
    #[default]
    FullTrust,
    AppContainer,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CandidateRequest {
    pub package: PathBuf,
    pub manifest_sha256: String,
    #[serde(default)]
    pub package_mode: PackageMode,
    pub executable: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub output: PathBuf,
}

pub fn review(request: CandidateRequest) -> Result<Value> {
    execute(request, None)
}

pub fn build(request: CandidateRequest, approval: String) -> Result<Value> {
    if approval.len() != 64
        || !approval
            .bytes()
            .all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
    {
        bail!("Enter the exact reviewed plan SHA-256 before creating a candidate.");
    }
    execute(request, Some(approval))
}

fn execute(request: CandidateRequest, approval: Option<String>) -> Result<Value> {
    if !request.package.is_absolute() || !request.output.is_absolute() {
        bail!("Choose a local replay folder and new output file.");
    }
    // Validate the entire output spelling and fixed drive before resolving any
    // output ancestor. Hold the canonical parent through the package subprocess.
    let output = aiw_windows_platform::hold_fixed_output_parent(&request.output)
        .context("Choose an existing local output folder without redirects")?;
    let source = crate::application_package::verify_package_with_manifest_sha256(
        &request.package,
        Some(&request.manifest_sha256),
    )
    .context("The reviewed portable replay no longer verifies")?;
    let package_root = source
        .source
        .parent()
        .context("Verified replay root unavailable")?;
    let package_spelling = package_root
        .to_str()
        .context("Replay root must be valid Unicode")?;
    // The replay verifier already holds its canonical source root. Do not
    // resolve the original caller-supplied path again.
    let package = package_spelling
        .strip_prefix(r"\\?\")
        .unwrap_or(package_spelling);
    let package_compare = package.trim_end_matches('\\').to_lowercase();
    let output_parent = output
        .parent()
        .to_str()
        .context("Output parent must be valid Unicode")?
        .trim_end_matches('\\')
        .to_lowercase();
    if output_parent == package_compare || output_parent.starts_with(&(package_compare + "\\")) {
        bail!("Choose a new output file outside the replay package.");
    }
    // This native executable already contains the same replay verifier used by
    // the CLI, the assembler and artwork. Do not execute a sibling aiw.exe.
    let verifier = aiw_windows_platform::HeldApplicationFile::open(&std::env::current_exe()?)?;
    let input = serde_json::to_vec(&json!({
        "package": package, "manifestSha256": request.manifest_sha256,
        "executable": request.executable, "name": request.name, "publisher": request.publisher,
        "packageMode": request.package_mode, "version": request.version, "output": output.output(), "approval": approval,
        "verifiedSource": source.package, "logo": LOGO,
        "verifierSha256": verifier.observation().sha256,
    }))?;
    let result = run_fixed_package_program(PackagePowerShellOperation::Assemble, input, || {
        output.revalidate()?;
        source.revalidate()?;
        verifier.revalidate()?;
        Ok(())
    })?;
    output.revalidate()?;
    source.revalidate()?;
    verifier.revalidate()?;
    Ok(result)
}

pub(super) fn run_fixed_package_program(
    operation: PackagePowerShellOperation,
    input: Vec<u8>,
    preflight: impl FnOnce() -> Result<()>,
) -> Result<Value> {
    let runtime = aiw_windows_platform::observe_machine_powershell()
        .map_err(|error| anyhow::anyhow!("Stable machine PowerShell 7.6+ is required: {error}"))?;
    preflight()?;
    runtime
        .execute_package_operation(operation, input)
        .map_err(|error| anyhow::anyhow!("{error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_identity_and_operator_parameters_are_data_only() {
        let request = json!({
            "package": r"C:\Replay\O'Neil & $(literal)", "manifestSha256": "a".repeat(64),
            "executable": "bin/tool.exe", "name": "AIW.Test", "publisher": "CN=Test",
            "version": "1.0.0.0", "output": r"C:\Output\example.msix",
        });
        let typed: CandidateRequest = serde_json::from_value(request.clone()).unwrap();
        assert_eq!(typed.package_mode, PackageMode::FullTrust);
        let mut selected = request.clone();
        selected["packageMode"] = json!("AppContainer");
        assert_eq!(
            serde_json::from_value::<CandidateRequest>(selected.clone())
                .unwrap()
                .package_mode,
            PackageMode::AppContainer
        );
        selected["packageMode"] = json!("Unknown");
        assert!(serde_json::from_value::<CandidateRequest>(selected).is_err());
        assert!(typed.package.to_string_lossy().contains("$(literal)"));
        let mut hostile = request;
        hostile["script"] = json!("arbitrary program");
        assert!(serde_json::from_value::<CandidateRequest>(hostile).is_err());
    }
}
