//! Standalone generic signed-candidate worker. This is not the legacy fixed
//! Notepad dispatcher. It executes only the explicitly transferred, pinned
//! handoff in the existing disposable interactive worker.
use aiw_probe::SignedMsixLifecycleRequest;
use serde_json::{Value, json};
use std::{io::Write, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const REQUEST_LIMIT: u64 = 4 * 1024 * 1024;

fn worker_fragment(source: &str) -> &str {
    // Standalone files declare the repository's exact Core baseline. The
    // combined command asserts that runtime once, preserving fragment bodies.
    source
        .strip_prefix("#Requires -Version 7.6\n#Requires -PSEdition Core\n")
        .or_else(|| source.strip_prefix("#Requires -Version 7.6\r\n#Requires -PSEdition Core\r\n"))
        .expect("stable Core fragment header")
}

fn program() -> String {
    // Reuse the existing native observation helpers, not their historical
    // fixed direct-executable launch class.
    let native = include_str!("research_msix_native.cs")
        .split_once("// Research-only fixed launch")
        .expect("fixed native helper boundary")
        .0;
    let activation = include_str!("msix_worker/packaged-activation.cs");
    // C# using directives belong at the compilation unit's beginning.
    let activation = activation
        .lines()
        .filter(|line| !line.starts_with("using "))
        .collect::<Vec<_>>()
        .join("\n");
    const RUNTIME: &str = include_str!("../../../scripts/powershell-runtime.ps1");
    let runtime = RUNTIME
        .lines()
        .filter(|line| {
            !line
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("#requires ")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let imports = r#"
$null = Assert-AiwPowerShellRuntime
$env:PSModulePath=$PSHOME+'\Modules;C:\Windows\System32\WindowsPowerShell\v1.0\Modules'
foreach ($module in @('CimCmdlets','Appx')) { Import-Module $module -SkipEditionCheck -ErrorAction Stop }
if (@(Get-PSSession | Where-Object Name -eq 'WinPSCompatSession').Count -ne 0) { throw 'Native AppX module required' }
"#;
    format!(
        "#Requires -Version 7.6\n#Requires -PSEdition Core\n$ErrorActionPreference='Stop';\n{runtime}\n{imports}\nAdd-Type -TypeDefinition @'\n{}\n{}\n'@\n{}\n{}\n{}\n{}\n",
        native,
        activation,
        worker_fragment(include_str!("../../../scripts/portable-msix-manifest.ps1")),
        worker_fragment(include_str!("msix_worker/signed-candidate-archive.ps1")),
        worker_fragment(include_str!("msix_worker/signed-candidate-functions.ps1")),
        worker_fragment(include_str!("msix_worker/signed-candidate-lifecycle.ps1")),
    )
}

const SCRIPT_LEAF: &str = "signed-msix-lifecycle-worker.ps1";
const SCRIPT_LIMIT: u64 = crate::powershell::COMPILED_SCRIPT_LIMIT;

/// Both leases represent the same create-new compiled lifecycle script. Only
/// this module can construct the value after checking the exact source digest.
pub(crate) struct VerifiedLifecycleScript {
    location: crate::HeldExistingFixedFile,
    held: crate::HeldApplicationFile,
}

impl VerifiedLifecycleScript {
    pub(crate) fn path(&self) -> &Path {
        self.location.path()
    }

    pub(crate) fn revalidate(&self) -> Result<()> {
        self.held.revalidate()?;
        if self.location.identity()? != self.held.observation().identity {
            return Err("Compiled lifecycle script handles differ".into());
        }
        Ok(())
    }
}

fn open_verified_script(
    path: &Path,
    identity: &aiw_probe::WindowsFileIdentity,
    expected: &[u8],
) -> Result<VerifiedLifecycleScript> {
    let location = crate::hold_existing_fixed_file(path)?;
    if &location.identity()? != identity {
        return Err("Compiled lifecycle script identity changed".into());
    }
    let held = crate::powershell::hold_compiled_script(location.path(), expected)?;
    let script = VerifiedLifecycleScript { location, held };
    script.revalidate()?;
    Ok(script)
}

fn execute_compiled_script(
    request_location: &crate::HeldExistingFixedFile,
    input: Vec<u8>,
    operator_use: Option<&aiw_probe::SignedMsixOperatorUse>,
) -> Result<Value> {
    let script = program();
    if script.len() as u64 > SCRIPT_LIMIT {
        return Err("Compiled lifecycle script exceeds fixed worker source bound".into());
    }
    let path = request_location
        .path()
        .parent()
        .ok_or("Request parent missing")?
        .join(SCRIPT_LEAF);
    let mut created = request_location.create_owned_sibling_file(SCRIPT_LEAF)?;
    let identity = crate::workspace::file_identity(&created)?;
    let operation = (|| -> Result<Value> {
        created.write_all(script.as_bytes())?;
        created.sync_all()?;
        drop(created);
        let verified = open_verified_script(&path, &identity, script.as_bytes())?;
        let outcome = crate::powershell::capture_lifecycle_worker(&verified, input, operator_use);
        verified.revalidate()?;
        outcome
    })();
    // Independent cleanup, including script/PowerShell failures. The same
    // created identity, never an arbitrary or replaced sibling, is removed.
    let cleanup = request_location.remove_owned_sibling_file(SCRIPT_LEAF, &identity);
    match (operation, cleanup) {
        (Ok(mut value), cleanup) => {
            value["workerScriptCleanup"] = json!(if cleanup.is_ok() {
                "removed"
            } else {
                "unverified"
            });
            if let Err(error) = cleanup {
                value["workerScriptCleanupError"] = json!(error.to_string());
            }
            Ok(value)
        }
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(cleanup)) => {
            Err(format!("{error}; compiled lifecycle script cleanup unverified: {cleanup}").into())
        }
    }
}

pub fn run(request_path: &Path, pin: &str, signed_path: &Path) -> Result<()> {
    // All paths must be ordinary fixed local files. Hold every ancestor and
    // both exact byte identities until the operation is complete.
    let request_location = crate::hold_existing_fixed_file(request_path)?;
    let package_location = crate::hold_existing_fixed_file(signed_path)?;
    let held_request =
        crate::HeldApplicationFile::open_bounded(request_location.path(), REQUEST_LIMIT)?;
    if held_request.observation().sha256 != pin {
        return Err("Review handoff SHA-256 differs".into());
    }
    let request: SignedMsixLifecycleRequest =
        serde_json::from_slice(&held_request.read_bounded(REQUEST_LIMIT)?)?;
    request.validate()?;
    let package = crate::HeldApplicationFile::open(package_location.path())?;
    if package.observation().sha256 != request.signed_sha256 {
        return Err("Reviewed signed archive SHA-256 differs".into());
    }
    let token = aiw_token::collect_current_process_token()?;
    if token.is_elevated || token.is_app_container || token.integrity.rid != 8192 {
        return Err("An interactive unelevated ordinary-user worker is required".into());
    }
    let input = serde_json::to_vec(&json!({
        "request":request, "requestSha256":pin, "package":package_location.path()
    }))?;
    held_request.revalidate()?;
    package.revalidate()?;
    request_location.revalidate()?;
    package_location.revalidate()?;
    // Reserve both evidence paths without overwriting anything. The handle
    // remains held while the application executes; a crash cannot invent a
    // terminal success, and the started marker prohibits accidental replay.
    let mut started =
        request_location.create_new_sibling_file("signed-msix-lifecycle-started.json")?;
    let mut result_file =
        request_location.create_new_sibling_file("signed-msix-lifecycle-result.json")?;
    started.write_all(&serde_json::to_vec_pretty(&json!({
        "schema":"aiw.dev/signed-msix-lifecycle-started/v1",
        "requestSha256":pin,"signedSha256":request.signed_sha256,
        "status":"started","installationTested":false,"isolationTested":false
    }))?)?;
    started.sync_all()?;
    if let Some(operator) = request.operator_use.as_ref() {
        eprintln!(
            "After the reviewed app window appears, use it for up to {} seconds and close it normally. Requested task (not independently measured): {}",
            operator.timeout_seconds, operator.task
        );
    }
    let result = execute_compiled_script(&request_location, input, request.operator_use.as_ref());
    held_request.revalidate()?;
    package.revalidate()?;
    request_location.revalidate()?;
    package_location.revalidate()?;
    let result = match result {
        Ok(value) => value,
        Err(error) => {
            let mut result = json!({"schema":request.result_schema(),
                "requestSha256":pin,"signedSha256":request.signed_sha256,"planSha256":request.plan_sha256,
                "status":"incomplete","error":error.to_string(),"installationTested":null,"isolationTested":false,
                "cleanup":{"status":"unverified"}});
            if let Some(operator) = request.operator_use.as_ref() {
                result["operatorUse"] = serde_json::to_value(operator)?;
            }
            result
        }
    };
    if result["schema"] != request.result_schema()
        || result["operatorUse"] != serde_json::to_value(&request.operator_use)?
        || result["requestSha256"] != pin
        || result["signedSha256"] != request.signed_sha256
        || result["planSha256"] != request.plan_sha256
        || (result["status"] != "incomplete" && result["workerUuid"] != request.worker_uuid)
        || (result["status"] == "passed" && result["observedWorkerUuid"] != request.worker_uuid)
        || result["isolationTested"] != false
    {
        return Err("Worker returned an unbound lifecycle result".into());
    }
    result_file.write_all(&serde_json::to_vec_pretty(&result)?)?;
    result_file.sync_all()?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    if result["status"] == "passed" {
        Ok(())
    } else {
        Err("Lifecycle did not pass; inspect retained result".into())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn archive_intent_and_owned_exit_regressions() {
        let script = format!(
            "{}\n{}\n{}\n{}",
            worker_fragment(include_str!("../../../scripts/portable-msix-manifest.ps1")),
            worker_fragment(include_str!("msix_worker/signed-candidate-archive.ps1")),
            worker_fragment(include_str!("msix_worker/signed-candidate-functions.ps1")),
            worker_fragment(include_str!(
                "msix_worker/tests/signed-candidate-lifecycle.ps1"
            ))
        );
        let mut command = std::process::Command::new(crate::powershell::test_executable());
        command.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &script,
        ]);
        let output = crate::powershell::inert_test_output(&mut command).unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    use super::*;
    #[test]
    fn materialized_script_refuses_overwrite_and_drift_then_removes_owned_identity() {
        // Parallel workspace tests hold TEMP with directory-add authority.
        // This test deliberately holds every ancestor without write sharing;
        // use its own fixture beside the writable test binary instead of
        // contending with unrelated tests on the shared TEMP directory.
        let executable = std::env::current_exe().unwrap();
        let root = executable.parent().unwrap().join(format!(
            "aiw-materialized-lifecycle-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let request = root.join("request.json");
        std::fs::write(&request, b"{}").unwrap();
        let request_canonical = request.canonicalize().unwrap();
        let request = Path::new(
            request_canonical
                .to_str()
                .unwrap()
                .trim_start_matches(r"\\?\"),
        );
        let owner = crate::hold_existing_fixed_file(request).unwrap();
        let path = owner.path().parent().unwrap().join(SCRIPT_LEAF);
        let mut file = owner.create_owned_sibling_file(SCRIPT_LEAF).unwrap();
        file.write_all(b"fixed source").unwrap();
        file.sync_all().unwrap();
        let identity = crate::workspace::file_identity(&file).unwrap();
        drop(file);
        let verified = open_verified_script(&path, &identity, b"fixed source").unwrap();
        assert!(owner.create_owned_sibling_file(SCRIPT_LEAF).is_err());
        assert!(std::fs::write(&path, b"drift").is_err());
        drop(verified);
        std::fs::write(&path, b"drift").unwrap();
        assert!(open_verified_script(&path, &identity, b"fixed source").is_err());
        owner
            .remove_owned_sibling_file(SCRIPT_LEAF, &identity)
            .unwrap();
        assert!(!path.exists());
        drop(owner);
        std::fs::remove_file(request).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn fixed_generic_source_uses_packaged_activation_and_bounded_transport() {
        let script = program();
        assert!(script.len() as u64 <= SCRIPT_LIMIT);
        assert!(script.contains("manager.ActivateApplication(aumid,null,0,out pid)"));
        assert!(script.contains("AiwMsixNative]::Observe"));
        assert!(!script.contains("AiwSuspendedNotepad"));
        assert!(!script.contains("AIWResearch.NotepadPP"));
        assert!(script.contains("Remove-AppxPackage -Package $fullName"));
    }
}
