//! Fixed Workbench package operations. The shared compiler and replay verifier have
//! already authenticated the manifest before any data is passed to PowerShell.
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::Write,
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
};

use aiw_probe::powershell::POWERSHELL_EXECUTABLE;
const FRAGMENTS: [&str; 6] = [
    include_str!("../../../scripts/powershell-runtime.ps1"),
    include_str!("../../../scripts/local-directory.ps1"),
    include_str!("../../../scripts/portable-msix-manifest.ps1"),
    include_str!("../../../scripts/machine-sdk.ps1"),
    include_str!("../../../scripts/portable-msix-verification.ps1"),
    include_str!("../../../scripts/portable-msix-candidate.ps1"),
];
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

pub(super) fn assemble_fixed_program(fragments: &[&str], trailer: &str) -> String {
    // Only compile-time repository code becomes PowerShell source. No operator
    // path, package metadata or UI string is interpolated into this program.
    let mut program =
        String::from("$ErrorActionPreference='Stop'; Set-StrictMode -Version Latest\n");
    for fragment in fragments {
        for line in fragment.lines() {
            if !line
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("#requires ")
            {
                program.push_str(line);
                program.push('\n');
            }
        }
    }
    program.push_str(trailer);
    program
}

fn fixed_program() -> String {
    assemble_fixed_program(
        &FRAGMENTS,
        r#"
$null = Assert-AiwPowerShellRuntime
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json -Depth 100
$params = @{
    Package = $request.package; PackageSha256 = $request.manifestSha256
    PackageMode = $request.packageMode; Executable = $request.executable; Name = $request.name
    Publisher = $request.publisher; Version = $request.version; Output = $request.output
    Source = $request.verifiedSource; LogoBytes = [byte[]]$request.logo
    VerificationEngine = 'workbench'; VerificationEngineSha256 = $request.verifierSha256
}
if ($null -ne $request.approval) { $params.ApprovePlanSha256 = $request.approval }
Invoke-AiwPortableMsixCandidate @params | ConvertTo-Json -Depth 12 -Compress
"#,
    )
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
    let result = run_fixed_package_program(&fixed_program(), input, "Package assembly", || {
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

// Shared private transport: callers supply only statically compiled programs.
// UI parameters enter the child solely as JSON data on stdin.
pub(super) fn fixed_program_fits(program: &str) -> bool {
    // Windows quotes the command argument. Quote characters need an escape,
    // and preceding (or final) backslashes are doubled. The fixed executable,
    // switches, enclosing quotes and terminator fit comfortably in 256 units.
    let mut backslashes = 0;
    let mut escapes = 0;
    for character in program.chars() {
        if character == '\\' {
            backslashes += 1;
        } else {
            if character == '"' {
                escapes += backslashes + 1;
            }
            backslashes = 0;
        }
    }
    program.encode_utf16().count() + escapes + backslashes + 256 <= 32_000
}

pub(super) fn run_fixed_package_program(
    program: &str,
    input: Vec<u8>,
    operation: &str,
    preflight: impl FnOnce() -> Result<()>,
) -> Result<Value> {
    let runtime = aiw_windows_platform::observe_machine_powershell()
        .map_err(|error| anyhow::anyhow!("Stable machine PowerShell 7.6+ is required: {error}"))?;
    // The fragments are small, fixed code. Reject changes that outgrow the
    // Windows command-line bound rather than falling back to an external file.
    if !fixed_program_fits(program) {
        bail!("The embedded package assembler exceeds the Windows command-line limit.");
    }
    preflight()?;
    runtime
        .revalidate()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let mut child = Command::new(POWERSHELL_EXECUTABLE)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            program,
        ])
        .creation_flags(0x0800_0000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("{operation} could not start"))?;
    let mut stdin = child.stdin.take().context("Assembler input unavailable")?;
    // Concurrently drain stdout and stderr; the full reviewed manifest can
    // exceed the pipe capacity. There is no UI-authored script or environment.
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let outcome = child.wait_with_output()?;
    let written = writer
        .join()
        .map_err(|_| anyhow::anyhow!("Assembler input failed"))?;
    if !outcome.status.success() {
        bail!(
            "{operation} refused: {}",
            String::from_utf8_lossy(&outcome.stderr)
        );
    }
    written?;
    runtime
        .revalidate()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    serde_json::from_slice(&outcome.stdout)
        .with_context(|| format!("{operation} returned no valid receipt"))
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
        assert!(!fixed_program().contains("$(literal)"));
        assert!(fixed_program().contains("Invoke-AiwPortableMsixCandidate @params"));
        assert!(fixed_program_fits(&fixed_program()));
        assert!(!fixed_program_fits(&"x".repeat(32_000)));
        assert!(!fixed_program_fits(&"\\\"".repeat(16_000)));
        let mut hostile = request;
        hostile["script"] = json!("arbitrary program");
        assert!(serde_json::from_value::<CandidateRequest>(hostile).is_err());
    }
}
