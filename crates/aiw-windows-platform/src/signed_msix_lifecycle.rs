//! Standalone generic signed-candidate worker. This is not the legacy fixed
//! Notepad dispatcher. It executes only the explicitly transferred, pinned
//! handoff in the existing disposable interactive worker.
use aiw_probe::{
    SIGNED_MSIX_OPERATOR_CANDIDATE_FILE, SIGNED_MSIX_OPERATOR_INPUT_FILE,
    SIGNED_MSIX_OPERATOR_OUTPUT_FILE, SignedMsixLifecycleRequest, WindowsFileIdentity,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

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

fn sibling(request: &crate::HeldExistingFixedFile, leaf: &str) -> Result<PathBuf> {
    Ok(request
        .path()
        .parent()
        .ok_or("Request parent missing")?
        .join(leaf))
}

fn refuse_existing_sibling(request: &crate::HeldExistingFixedFile, leaf: &str) -> Result<()> {
    match fs::symlink_metadata(sibling(request, leaf)?) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
        Ok(_) => Err(format!("Refusing preexisting worker file: {leaf}").into()),
    }
}

struct HeldOperatorInput {
    location: crate::HeldExistingFixedFile,
    held: crate::HeldApplicationFile,
}

impl HeldOperatorInput {
    fn open(
        request: &crate::HeldExistingFixedFile,
        expected: &aiw_schema::OperatorArtifactFile,
    ) -> Result<Self> {
        let location =
            crate::hold_existing_fixed_file(&sibling(request, SIGNED_MSIX_OPERATOR_INPUT_FILE)?)?;
        let held = crate::HeldApplicationFile::open_bounded(
            location.path(),
            aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES,
        )?;
        let value = Self { location, held };
        value.revalidate()?;
        let observed = value.held.observation();
        if observed.sha256 != expected.sha256 || observed.size_bytes != expected.size_bytes {
            return Err("Transferred operator input differs from the reviewed hash or size".into());
        }
        Ok(value)
    }

    fn revalidate(&self) -> Result<()> {
        self.location.revalidate()?;
        self.held.revalidate()?;
        if self.location.identity()? != self.held.observation().identity {
            return Err("Transferred operator input identity changed".into());
        }
        Ok(())
    }
}

/// Exactly one create-new, initially empty candidate. Share writes, not
/// deletion, while the verified fixed script fills this same object.
struct OwnedOperatorCandidate {
    file: File,
    identity: WindowsFileIdentity,
    path: PathBuf,
}

impl OwnedOperatorCandidate {
    fn create(request: &crate::HeldExistingFixedFile) -> Result<Self> {
        let path = sibling(request, SIGNED_MSIX_OPERATOR_CANDIDATE_FILE)?;
        let file =
            request.create_owned_mutable_sibling_file(SIGNED_MSIX_OPERATOR_CANDIDATE_FILE)?;
        let identity = crate::workspace::file_identity(&file)?;
        Ok(Self {
            file,
            identity,
            path,
        })
    }

    fn read_expected(&mut self, expected: &aiw_schema::OperatorArtifactFile) -> Result<Vec<u8>> {
        let maximum = aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES;
        let before =
            crate::source_inspection::observe_bounded_ordinary_handle(&self.file, maximum)?;
        if before.identity != self.identity
            || before.sha256 != expected.sha256
            || before.size_bytes != expected.size_bytes
        {
            return Err("Worker candidate identity, reviewed hash or extent differs".into());
        }
        self.file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::with_capacity(usize::try_from(before.size_bytes)?);
        (&mut self.file).take(maximum + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != expected.size_bytes
            || hex::encode(Sha256::digest(&bytes)) != expected.sha256
            || crate::source_inspection::observe_bounded_ordinary_handle(&self.file, maximum)?
                != before
        {
            return Err("Worker candidate changed during independent copy verification".into());
        }
        Ok(bytes)
    }

    fn remove(self, request: &crate::HeldExistingFixedFile) -> Result<()> {
        let Self { file, identity, .. } = self;
        drop(file);
        request.remove_owned_sibling_file(SIGNED_MSIX_OPERATOR_CANDIDATE_FILE, &identity)?;
        refuse_existing_sibling(request, SIGNED_MSIX_OPERATOR_CANDIDATE_FILE)?;
        Ok(())
    }
}

struct PublishedOperatorArtifact {
    held: crate::HeldApplicationFile,
    identity: WindowsFileIdentity,
}

impl PublishedOperatorArtifact {
    fn publish(
        request: &crate::HeldExistingFixedFile,
        bytes: &[u8],
        expected: &aiw_schema::OperatorArtifactFile,
    ) -> Result<Self> {
        let path = sibling(request, SIGNED_MSIX_OPERATOR_OUTPUT_FILE)?;
        let mut file = request.create_owned_sibling_file(SIGNED_MSIX_OPERATOR_OUTPUT_FILE)?;
        let identity = crate::workspace::file_identity(&file)?;
        let operation = (|| -> Result<crate::HeldApplicationFile> {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            let held = crate::HeldApplicationFile::open_bounded(
                &path,
                aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES,
            )?;
            let observed = held.observation();
            if observed.identity != identity
                || observed.size_bytes != expected.size_bytes
                || observed.sha256 != expected.sha256
            {
                return Err("Published operator output differs from the measured candidate".into());
            }
            held.revalidate()?;
            Ok(held)
        })();
        match operation {
            Ok(held) => Ok(Self { held, identity }),
            Err(error) => {
                match request.remove_owned_sibling_file(SIGNED_MSIX_OPERATOR_OUTPUT_FILE, &identity)
                {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(format!(
                        "{error}; exact incomplete output cleanup unverified: {cleanup}"
                    )
                    .into()),
                }
            }
        }
    }

    fn remove(self, request: &crate::HeldExistingFixedFile) -> Result<()> {
        let Self { held, identity } = self;
        drop(held);
        request.remove_owned_sibling_file(SIGNED_MSIX_OPERATOR_OUTPUT_FILE, &identity)?;
        Ok(())
    }
}

fn artifact_failed(result: &mut Value, detail: impl std::fmt::Display) {
    if result["status"] == "passed" {
        result["status"] = json!("failed");
    }
    result["verifiedArtifact"] = Value::Null;
    result["artifactError"] = json!(detail.to_string());
}

fn settle_operator_artifact(
    request_location: &crate::HeldExistingFixedFile,
    request: &SignedMsixLifecycleRequest,
    result: &mut Value,
    candidate: OwnedOperatorCandidate,
) -> Result<Option<PublishedOperatorArtifact>> {
    let Some(contract) = request.operator_artifact.as_ref() else {
        candidate.remove(request_location)?;
        return Err("Measured file contract missing".into());
    };
    let claimed = result["status"] == "passed"
        && serde_json::to_value(contract)
            .is_ok_and(|expected| result["verifiedArtifact"] == expected);
    let mut candidate = candidate;
    let read = if claimed {
        candidate.read_expected(&contract.output).map(Some)
    } else {
        Ok(None)
    };
    let cleanup = candidate.remove(request_location);
    result["candidateCleanup"] = json!(if cleanup.is_ok() {
        "removed"
    } else {
        "unverified"
    });
    if let Err(error) = cleanup {
        result["candidateCleanupError"] = json!(error.to_string());
        artifact_failed(
            result,
            "Exact worker candidate cleanup could not be verified",
        );
        return Ok(None);
    }
    let bytes = match read {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            if result["status"] == "passed" {
                artifact_failed(
                    result,
                    "Worker did not report the exact reviewed file check",
                );
            } else {
                result["verifiedArtifact"] = Value::Null;
            }
            return Ok(None);
        }
        Err(error) => {
            artifact_failed(result, error);
            return Ok(None);
        }
    };
    // The shared retained-result predicate verifies the same complete
    // reviewed activation, natural close, token and cleanup facts before
    // the worker can publish any matching bytes.
    if !aiw_probe::signed_msix_recorded_pass_matches(request, result) {
        artifact_failed(
            result,
            "Recorded lifecycle pass is inconsistent; no output was published",
        );
        return Ok(None);
    }
    match PublishedOperatorArtifact::publish(request_location, &bytes, &contract.output) {
        Ok(output) => Ok(Some(output)),
        Err(error) => {
            artifact_failed(result, error);
            Ok(None)
        }
    }
}

fn incomplete_result(
    request: &SignedMsixLifecycleRequest,
    pin: &str,
    error: impl std::fmt::Display,
) -> Result<Value> {
    let mut result = json!({"schema":request.result_schema(),
        "requestSha256":pin,"signedSha256":request.signed_sha256,"planSha256":request.plan_sha256,
        "status":"incomplete","error":error.to_string(),"installationTested":null,"isolationTested":false,
        "cleanup":{"status":"unverified"}});
    if request.internet_client {
        result["internetClient"] = json!(true);
    }
    if let Some(operator) = request.operator_use.as_ref() {
        result["operatorUse"] = serde_json::to_value(operator)?;
    }
    if let Some(contract) = request.operator_artifact.as_ref() {
        result["operatorArtifact"] = serde_json::to_value(contract)?;
        result["verifiedArtifact"] = Value::Null;
    }
    if let Some(scope) = request.package_state_scope.as_ref() {
        result["packageStateScope"] = serde_json::to_value(scope)?;
        result["packageStateObservation"] = Value::Null;
    }
    Ok(result)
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
    let artifact_input = request
        .operator_artifact
        .as_ref()
        .and_then(|contract| contract.input.as_ref())
        .map(|expected| HeldOperatorInput::open(&request_location, expected))
        .transpose()?;
    held_request.revalidate()?;
    package.revalidate()?;
    request_location.revalidate()?;
    package_location.revalidate()?;
    if let Some(input) = &artifact_input {
        input.revalidate()?;
    }
    let mut candidate = if request.operator_artifact.is_some() {
        for leaf in [
            SIGNED_MSIX_OPERATOR_CANDIDATE_FILE,
            SIGNED_MSIX_OPERATOR_OUTPUT_FILE,
            "signed-msix-lifecycle-started.json",
            "signed-msix-lifecycle-result.json",
        ] {
            refuse_existing_sibling(&request_location, leaf)?;
        }
        Some(OwnedOperatorCandidate::create(&request_location)?)
    } else {
        None
    };
    let mut published = None;
    let operation = (|| -> Result<()> {
        let mut input_data = json!({
            "request":request, "requestSha256":pin, "package":package_location.path()
        });
        if let Some(candidate) = candidate.as_ref() {
            input_data["operatorCandidatePath"] = serde_json::to_value(&candidate.path)?;
            if let Some(input) = &artifact_input {
                input_data["operatorInputPath"] = serde_json::to_value(input.location.path())?;
            }
        }
        let input = serde_json::to_vec(&input_data)?;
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
        let result =
            execute_compiled_script(&request_location, input, request.operator_use.as_ref());
        let post_run = (|| -> Result<()> {
            held_request.revalidate()?;
            package.revalidate()?;
            request_location.revalidate()?;
            package_location.revalidate()?;
            if let Some(input) = &artifact_input {
                input.revalidate()?;
            }
            Ok(())
        })();
        let mut result = match post_run {
            Err(error) if request.operator_artifact.is_some() => {
                incomplete_result(&request, pin, error)?
            }
            Err(error) => return Err(error),
            Ok(()) => match result {
                Ok(value) => value,
                Err(error) => incomplete_result(&request, pin, error)?,
            },
        };
        if result["schema"] != request.result_schema()
            || (request.internet_client && result["internetClient"] != true)
            || (!request.internet_client && result.get("internetClient").is_some())
            || result["operatorUse"] != serde_json::to_value(&request.operator_use)?
            || aiw_probe::signed_msix_package_state_changes(&request, &result).is_err()
            || result["requestSha256"] != pin
            || result["signedSha256"] != request.signed_sha256
            || result["planSha256"] != request.plan_sha256
            || (result["status"] != "incomplete" && result["workerUuid"] != request.worker_uuid)
            || (result["status"] == "passed" && result["observedWorkerUuid"] != request.worker_uuid)
            || result["isolationTested"] != false
            || (request.operator_artifact.is_some()
                && (result["operatorArtifact"]
                    != serde_json::to_value(&request.operator_artifact)?
                    || !matches!(
                        result["status"].as_str(),
                        Some("passed" | "failed" | "inconclusive" | "incomplete")
                    )))
        {
            if request.operator_artifact.is_some() {
                result = incomplete_result(
                    &request,
                    pin,
                    "Worker returned an unbound lifecycle result",
                )?;
            } else {
                return Err("Worker returned an unbound lifecycle result".into());
            }
        }
        // Explicit x86 architecture or Internet client policy cannot earn a
        // passed result without the shared measured runtime checks.
        // Artifact results already use this same predicate when publishing.
        if (request.architecture == "x86" || request.internet_client)
            && request.operator_artifact.is_none()
            && result["status"] == "passed"
            && !aiw_probe::signed_msix_recorded_pass_matches(&request, &result)
        {
            result["status"] = json!("failed");
            result["error"] = json!("Worker returned an inconsistent reviewed lifecycle result");
        }
        if let Some(owned) = candidate.take() {
            published = settle_operator_artifact(&request_location, &request, &mut result, owned)?;
            if let Some(output) = &published {
                output.held.revalidate()?;
            }
        }
        result_file.write_all(&serde_json::to_vec_pretty(&result)?)?;
        result_file.sync_all()?;
        if let Some(output) = &published {
            output.held.revalidate()?;
        }
        println!("{}", serde_json::to_string_pretty(&result)?);
        if result["status"] == "passed" {
            Ok(())
        } else {
            Err("Lifecycle did not pass; inspect retained result".into())
        }
    })();
    // Before execution or publication exceptions, retire only the exact
    // create-new candidate/output identity. Never delete a replacement.
    let mut cleanup_errors = Vec::new();
    if let Some(candidate) = candidate
        && let Err(error) = candidate.remove(&request_location)
    {
        cleanup_errors.push(format!("candidate cleanup unverified: {error}"));
    }
    if operation.is_err()
        && let Some(output) = published
        && let Err(error) = output.remove(&request_location)
    {
        cleanup_errors.push(format!("output cleanup unverified: {error}"));
    }
    if cleanup_errors.is_empty() {
        operation
    } else {
        let reason = operation
            .err()
            .map(|error| error.to_string())
            .unwrap_or_else(|| "Worker cleanup failed".into());
        Err(format!("{reason}; {}", cleanup_errors.join("; ")).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    struct OwnedArtifactTestRoot(PathBuf);
    impl OwnedArtifactTestRoot {
        fn new() -> Self {
            let executable = std::env::current_exe().unwrap();
            let root = executable.parent().unwrap().join(format!(
                "aiw-file-custody-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }

        fn request(&self) -> crate::HeldExistingFixedFile {
            let path = self.0.join("request.json");
            fs::write(&path, b"{}").unwrap();
            let canonical = path.canonicalize().unwrap();
            crate::hold_existing_fixed_file(Path::new(
                canonical.to_str().unwrap().trim_start_matches(r"\\?\"),
            ))
            .unwrap()
        }
    }
    impl Drop for OwnedArtifactTestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn measured(leaf: &str, bytes: &[u8]) -> aiw_schema::OperatorArtifactFile {
        aiw_schema::OperatorArtifactFile {
            leaf: leaf.into(),
            sha256: hex::encode(Sha256::digest(bytes)),
            size_bytes: bytes.len() as u64,
        }
    }

    fn fill_candidate(candidate: &OwnedOperatorCandidate, bytes: &[u8]) {
        use windows::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
        let mut writer = fs::OpenOptions::new()
            .write(true)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .open(&candidate.path)
            .unwrap();
        writer.write_all(bytes).unwrap();
        writer.sync_all().unwrap();
    }

    #[test]
    fn operator_candidate_and_output_preserve_exact_owned_custody() {
        let root = OwnedArtifactTestRoot::new();
        let owner = root.request();
        let expected = measured("saved.txt", b"measured output");
        let candidate_path = root.0.join(SIGNED_MSIX_OPERATOR_CANDIDATE_FILE);
        fs::write(&candidate_path, b"stale").unwrap();
        assert!(OwnedOperatorCandidate::create(&owner).is_err());
        assert_eq!(fs::read(&candidate_path).unwrap(), b"stale");
        fs::remove_file(&candidate_path).unwrap();
        let mut candidate = OwnedOperatorCandidate::create(&owner).unwrap();
        assert_eq!(candidate.file.metadata().unwrap().len(), 0);
        assert!(OwnedOperatorCandidate::create(&owner).is_err());
        assert!(fs::rename(&candidate.path, root.0.join("other.bin")).is_err());
        assert!(fs::remove_file(&candidate.path).is_err());
        fill_candidate(&candidate, b"measured output");
        assert_eq!(
            candidate.read_expected(&expected).unwrap(),
            b"measured output"
        );
        assert!(
            candidate
                .read_expected(&measured("saved.txt", b"changed output!"))
                .is_err()
        );
        candidate.remove(&owner).unwrap();
        assert!(!candidate_path.exists());

        let output_path = root.0.join(SIGNED_MSIX_OPERATOR_OUTPUT_FILE);
        let output =
            PublishedOperatorArtifact::publish(&owner, b"measured output", &expected).unwrap();
        assert_eq!(output.held.read_bounded(64).unwrap(), b"measured output");
        assert!(PublishedOperatorArtifact::publish(&owner, b"measured output", &expected).is_err());
        assert!(fs::write(&output_path, b"changed").is_err());
        output.remove(&owner).unwrap();
        assert!(!output_path.exists());
        assert!(PublishedOperatorArtifact::publish(&owner, b"wrong", &expected).is_err());
        assert!(!output_path.exists());

        let input_path = root.0.join(SIGNED_MSIX_OPERATOR_INPUT_FILE);
        fs::write(&input_path, b"reviewed input").unwrap();
        assert!(HeldOperatorInput::open(&owner, &measured("source.txt", b"wrong")).is_err());
        let input =
            HeldOperatorInput::open(&owner, &measured("source.txt", b"reviewed input")).unwrap();
        input.revalidate().unwrap();
        assert!(fs::write(&input_path, b"changed").is_err());
    }

    #[test]
    fn inconsistent_operator_lifecycle_cannot_publish_matching_candidate_bytes() {
        let root = OwnedArtifactTestRoot::new();
        let owner = root.request();
        let contract = aiw_schema::OperatorArtifactContract {
            input: None,
            output: measured("saved.txt", b"measured output"),
        };
        let request = SignedMsixLifecycleRequest {
            schema: aiw_probe::SIGNED_MSIX_LIFECYCLE_SCHEMA.into(),
            worker_uuid: aiw_probe::MSIX_WORKER_UUID.into(),
            plan_sha256: "a".repeat(64),
            unsigned_sha256: "b".repeat(64),
            signed_sha256: "c".repeat(64),
            content_sha256: "d".repeat(64),
            package_name: "AIW.Test".into(),
            publisher: "CN=Test".into(),
            version: "1.0.0.0".into(),
            architecture: "x64".into(),
            full_trust: true,
            internet_client: false,
            executable: "bin/tool.exe".into(),
            manifest_sha256: "e".repeat(64),
            logo_sha256: "f".repeat(64),
            signer_certificate_sha256: "1".repeat(64),
            timestamp_certificate_sha256: "2".repeat(64),
            payload: vec![aiw_probe::SignedMsixPayload {
                source: "bin/tool.exe".into(),
                destination: "App/bin/tool.exe".into(),
                size: 12,
                sha256: "3".repeat(64),
            }],
            operator_use: None,
            operator_artifact: None,
            package_state_scope: None,
        }
        .with_operator_use(aiw_probe::SignedMsixOperatorUse {
            timeout_seconds: 60,
            task: "Save and close normally.".into(),
        })
        .unwrap()
        .with_operator_artifact(contract.clone())
        .unwrap();
        let old_incomplete = incomplete_result(&request, "pin", "inert refusal").unwrap();
        assert!(old_incomplete.get("internetClient").is_none());
        let mut opted_in = request.clone();
        opted_in.schema = aiw_probe::SIGNED_MSIX_INTERNET_CLIENT_LIFECYCLE_SCHEMA.into();
        opted_in.full_trust = false;
        opted_in.internet_client = true;
        opted_in.validate().unwrap();
        let incomplete = incomplete_result(&opted_in, "pin", "inert refusal").unwrap();
        assert_eq!(incomplete["internetClient"], true);
        assert_eq!(
            incomplete["schema"],
            aiw_probe::SIGNED_MSIX_INTERNET_CLIENT_RESULT_SCHEMA
        );
        for status in ["passed", "failed", "incomplete"] {
            let candidate = OwnedOperatorCandidate::create(&owner).unwrap();
            fill_candidate(&candidate, b"measured output");
            let mut result = json!({
                "status": status, "operatorArtifact":contract, "verifiedArtifact":contract,
                "cleanup":{"status":"unverified"}, "workerScriptCleanup":"removed",
            });
            assert!(
                settle_operator_artifact(&owner, &request, &mut result, candidate)
                    .unwrap()
                    .is_none()
            );
            assert_ne!(result["status"], "passed");
            assert_eq!(result["candidateCleanup"], "removed");
            assert!(result["verifiedArtifact"].is_null());
            assert!(!root.0.join(SIGNED_MSIX_OPERATOR_OUTPUT_FILE).exists());
            assert!(!root.0.join(SIGNED_MSIX_OPERATOR_CANDIDATE_FILE).exists());
        }
    }

    fn inert_worker_fixture(name: &str) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/msix_worker/tests")
            .join(name);
        let mut command = std::process::Command::new(crate::powershell::test_executable());
        command
            .args(["-NoProfile", "-NonInteractive", "-File"])
            .arg(path);
        let output = crate::powershell::inert_test_output(&mut command).unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn archive_intent_and_owned_exit_regressions() {
        inert_worker_fixture("signed-candidate-lifecycle.ps1");
    }

    #[test]
    fn signed_candidate_x86_held_architecture_regressions() {
        inert_worker_fixture("signed-candidate-x86.ps1");
    }

    #[test]
    fn signed_candidate_native_artifact_regressions() {
        inert_worker_fixture("signed-candidate-artifact.ps1");
    }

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
