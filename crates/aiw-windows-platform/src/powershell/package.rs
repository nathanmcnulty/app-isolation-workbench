//! Closed controller package programs, compiled into the native executable.
//! Only their JSON input varies; no request can select a script or command.
use super::{
    COMPILED_SCRIPT_LIMIT, CaptureProfile, HeldPowerShell, capture_process, machine_command,
};
use sha2::{Digest, Sha256};
use std::os::windows::process::CommandExt;

const COMMON_FRAGMENTS: [&str; 5] = [
    include_str!("../../../../scripts/powershell-runtime.ps1"),
    include_str!("../../../../scripts/local-directory.ps1"),
    include_str!("../../../../scripts/portable-msix-manifest.ps1"),
    include_str!("../../../../scripts/machine-sdk.ps1"),
    include_str!("../../../../scripts/portable-msix-verification.ps1"),
];

/// Package operations already authenticated by the admin workflow. This enum
/// selects only fixed embedded assemblers or verifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackagePowerShellOperation {
    Assemble,
    VerifySignedCopy,
    VerifyDesktopDistribution,
}

impl PackagePowerShellOperation {
    fn label(self) -> &'static str {
        match self {
            Self::Assemble => "Package assembly",
            Self::VerifySignedCopy => "Signed-copy verification",
            Self::VerifyDesktopDistribution => "Desktop distribution verification",
        }
    }

    fn program(self) -> String {
        if self == Self::VerifyDesktopDistribution {
            // The standalone verifier is already self-contained. Keep its
            // original param block and body in a fixed literal scriptblock;
            // only the caller's JSON data is supplied as arguments.
            let mut program = String::from(
                "$ErrorActionPreference='Stop'\n$env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules')\n$global:PSModuleAutoLoadingPreference='None'\nforeach($module in @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security','Microsoft.PowerShell.Archive')){Microsoft.PowerShell.Core\\Import-Module ([IO.Path]::Combine($PSHOME,'Modules',$module,($module+'.psd1'))) -SkipEditionCheck -ErrorAction Stop}\n[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)\n$request=[Console]::In.ReadToEnd() | ConvertFrom-Json\n& {\n",
            );
            for line in include_str!("../../../../scripts/verify-desktop-package.ps1").lines() {
                if !line
                    .trim_start()
                    .to_ascii_lowercase()
                    .starts_with("#requires ")
                {
                    program.push_str(line);
                    program.push('\n');
                }
            }
            program.push_str("} -PackageRoot $request.packageRoot -ReceiptSha256 $request.receiptSha256 -SourceRevision $request.sourceRevision\n");
            return program;
        }
        let (last, trailer) = match self {
            Self::Assemble => (
                include_str!("../../../../scripts/portable-msix-candidate.ps1"),
                ASSEMBLER_TRAILER,
            ),
            Self::VerifySignedCopy => (
                include_str!("../../../../scripts/signed-portable-msix-verification.ps1"),
                VERIFIER_TRAILER,
            ),
            Self::VerifyDesktopDistribution => unreachable!("handled self-contained verifier"),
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
        let (bootstrap, framed_input) = frame_fixed_program(&operation.program(), input)?;
        self.revalidate()?;
        let mut command = machine_command(&bootstrap);
        command.creation_flags(0x0800_0000);
        let outcome = capture_process(
            &mut command,
            Some(framed_input),
            if operation == PackagePowerShellOperation::VerifyDesktopDistribution {
                CaptureProfile::RuntimeObservation.policy()
            } else {
                CaptureProfile::ControllerPackage.policy()
            },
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
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json -Depth 100
Test-AiwSignedCopy $request.receipts.review $request.receipts.buildReceipt $request.unsigned $request.signedCopy | ConvertTo-Json -Depth 12 -Compress
"#;

// The command line carries only fixed code, the exact compile-time source
// digest and its bounded hex extent. Our private stdin starts with that exact
// source frame and a single LF; the rest is unchanged JSON data, consumed by
// the same Console.In reader, never parsed as source. This avoids Windows
// command-line growth without a writable script file or a request script path.
const FIXED_SOURCE_BOOTSTRAP: &str = r#"
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false,$true)
if($sourceHexLength -le 0 -or $sourceHexLength -gt $sourceHexLimit -or ($sourceHexLength % 2) -ne 0){throw 'Fixed package source extent refused'}
$reader=[Console]::In
$frame=[char[]]::new($sourceHexLength)
if($reader.ReadBlock($frame,0,$frame.Length) -ne $frame.Length -or $reader.Read() -ne 10){throw 'Fixed package source frame incomplete'}
$source=[Convert]::FromHexString((-join $frame))
if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($source)).ToLowerInvariant() -cne $sourceSha256){throw 'Fixed package source digest differs'}
& ([ScriptBlock]::Create([Text.UTF8Encoding]::new($false,$true).GetString($source)))
"#;

fn frame_fixed_program(
    program: &str,
    input: Vec<u8>,
) -> Result<(String, Vec<u8>), Box<dyn std::error::Error>> {
    if program.is_empty() || program.len() as u64 > COMPILED_SCRIPT_LIMIT {
        return Err("The embedded package program exceeds its fixed source bound.".into());
    }
    let mut framed = hex::encode(program).into_bytes();
    let bootstrap = format!(
        "$sourceHexLength={}\n$sourceHexLimit={}\n$sourceSha256='{}'\n{}",
        framed.len(),
        COMPILED_SCRIPT_LIMIT * 2,
        hex::encode(Sha256::digest(program.as_bytes())),
        FIXED_SOURCE_BOOTSTRAP
    );
    if !fixed_program_fits(&bootstrap) {
        return Err("The fixed package bootstrap exceeds the Windows command-line limit.".into());
    }
    framed.push(b'\n');
    framed.extend(input);
    Ok((bootstrap, framed))
}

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
        let distribution = PackagePowerShellOperation::VerifyDesktopDistribution.program();
        assert!(
            distribution
                .contains("Package receipt identity differs from the independently supplied hash")
        );
        assert!(distribution.contains("} -PackageRoot $request.packageRoot -ReceiptSha256 $request.receiptSha256 -SourceRevision $request.sourceRevision"));
        assert!(!distribution.contains("Test-AiwSignedCopy $request.receipts.review"));
        for program in [&assemble, &verify, &distribution] {
            let (bootstrap, frame) = frame_fixed_program(program, b"{}".to_vec()).unwrap();
            assert!(fixed_program_fits(&bootstrap));
            assert_eq!(&frame[..program.len() * 2], hex::encode(program).as_bytes());
            assert_eq!(&frame[program.len() * 2..], b"\n{}");
        }
        assert!(!fixed_program_fits(&"x".repeat(32_000)));
        assert!(!fixed_program_fits(&"\\\"".repeat(16_000)));
    }
    #[test]
    fn fixed_source_frame_carries_large_authenticated_code_and_literal_json() {
        let program = format!(
            "# {}\n[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)\n[Console]::In.ReadToEnd() | ConvertFrom-Json | ConvertTo-Json -Compress",
            "x".repeat(40_000)
        );
        assert!(!fixed_program_fits(&program));
        assert!(
            frame_fixed_program(&"x".repeat(COMPILED_SCRIPT_LIMIT as usize + 1), vec![]).is_err()
        );
        let data = serde_json::json!({"literal": "雪 $(throw 'not source')\n'quoted'"});
        let (bootstrap, frame) =
            frame_fixed_program(&program, serde_json::to_vec(&data).unwrap()).unwrap();
        let capture = |input| {
            capture_process(
                &mut machine_command(&bootstrap),
                Some(input),
                CaptureProfile::RuntimeObservation.policy(),
            )
            .unwrap()
        };
        let outcome = capture(frame.clone());
        assert!(
            outcome.status.success(),
            "{}",
            String::from_utf8_lossy(&outcome.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&outcome.stdout).unwrap(),
            data
        );
        // Valid hex with changed source, truncated frame, and a wrong frame
        // boundary all refuse before any source is executed.
        let mut substituted = frame.clone();
        substituted[0] = if substituted[0] == b'0' { b'1' } else { b'0' };
        let swapped = capture(substituted);
        assert!(
            !swapped.status.success()
                && String::from_utf8_lossy(&swapped.stderr).contains("source digest differs")
        );
        let mut malformed = frame.clone();
        malformed[0] = b'g';
        assert!(!capture(malformed).status.success());
        let truncated = capture(frame[..100].to_vec());
        assert!(
            !truncated.status.success()
                && String::from_utf8_lossy(&truncated.stderr).contains("source frame incomplete")
        );
        let mut wrong_boundary = frame;
        wrong_boundary[program.len() * 2] = b'x';
        let wrong_boundary = capture(wrong_boundary);
        assert!(
            !wrong_boundary.status.success()
                && String::from_utf8_lossy(&wrong_boundary.stderr)
                    .contains("source frame incomplete")
        );
    }
}
