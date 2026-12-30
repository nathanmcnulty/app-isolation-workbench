//! Closed controller package programs, compiled into the native executable.
//! Only their JSON input varies; no request can select a script or command.
use super::{CaptureProfile, HeldPowerShell, capture_process, machine_command};
use std::os::windows::process::CommandExt;

const COMMON_FRAGMENTS: [&str; 5] = [
    include_str!("../../../../scripts/powershell-runtime.ps1"),
    include_str!("../../../../scripts/local-directory.ps1"),
    include_str!("../../../../scripts/portable-msix-manifest.ps1"),
    include_str!("../../../../scripts/machine-sdk.ps1"),
    include_str!("../../../../scripts/portable-msix-verification.ps1"),
];

/// Package operations already authenticated by the admin workflow. This enum
/// selects only the fixed embedded assembler or signed-copy verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackagePowerShellOperation {
    Assemble,
    VerifySignedCopy,
}

impl PackagePowerShellOperation {
    fn label(self) -> &'static str {
        match self {
            Self::Assemble => "Package assembly",
            Self::VerifySignedCopy => "Signed-copy verification",
        }
    }

    fn program(self) -> String {
        let (last, trailer) = match self {
            Self::Assemble => (
                include_str!("../../../../scripts/portable-msix-candidate.ps1"),
                ASSEMBLER_TRAILER,
            ),
            Self::VerifySignedCopy => (
                include_str!("../../../../scripts/signed-portable-msix-verification.ps1"),
                VERIFIER_TRAILER,
            ),
        };
        let mut program =
            String::from("$ErrorActionPreference='Stop'; Set-StrictMode -Version Latest\n");
        for fragment in COMMON_FRAGMENTS.into_iter().chain([last]) {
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
}

impl HeldPowerShell {
    /// No public raw command launcher: operation chooses compiled source and
    /// only the previously verified request/receipt JSON travels over stdin.
    /// This transports an already authenticated admin-workflow operation; it
    /// does not itself grant approval or authenticate the input package.
    pub fn execute_package_operation(
        &self,
        operation: PackagePowerShellOperation,
        input: Vec<u8>,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let program = operation.program();
        if !fixed_program_fits(&program) {
            return Err(
                "The embedded package program exceeds the Windows command-line limit.".into(),
            );
        }
        self.revalidate()?;
        let mut command = machine_command(&program);
        command.creation_flags(0x0800_0000);
        let outcome = capture_process(
            &mut command,
            Some(input),
            CaptureProfile::ControllerPackage.policy(),
        )
        .map_err(|error| format!("{} capture failed: {error}", operation.label()))?;
        if !outcome.status.success() {
            return Err(format!(
                "{} refused: {}",
                operation.label(),
                String::from_utf8_lossy(&outcome.stderr)
            )
            .into());
        }
        self.revalidate()?;
        serde_json::from_slice(&outcome.stdout).map_err(|error| {
            format!("{} returned no valid receipt: {error}", operation.label()).into()
        })
    }
}

const ASSEMBLER_TRAILER: &str = r#"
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
"#;
const VERIFIER_TRAILER: &str = r#"
$null = Assert-AiwPowerShellRuntime
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json -Depth 100
Test-AiwSignedCopy $request.receipts.review $request.receipts.buildReceipt $request.unsigned $request.signedCopy | ConvertTo-Json -Depth 12 -Compress
"#;

fn fixed_program_fits(program: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_package_programs_retain_their_distinct_commands_and_windows_bound() {
        let assemble = PackagePowerShellOperation::Assemble.program();
        let verify = PackagePowerShellOperation::VerifySignedCopy.program();
        assert!(assemble.contains("Invoke-AiwPortableMsixCandidate @params"));
        assert!(verify.contains("Test-AiwSignedCopy $request.receipts.review"));
        assert!(!assemble.contains("Test-AiwSignedCopy $request.receipts.review"));
        assert!(!assemble.contains("$(literal)"));
        assert!(!verify.contains("$(literal)"));
        assert!(fixed_program_fits(&assemble));
        assert!(fixed_program_fits(&verify));
        assert!(!fixed_program_fits(&"x".repeat(32_000)));
        assert!(!fixed_program_fits(&"\\\"".repeat(16_000)));
    }
}
