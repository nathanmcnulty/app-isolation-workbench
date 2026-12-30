use super::*;
use aiw_provider_wsb::{
    ImportedMsiDocumentTransferResult, ImportedMsiGuestRequest, ImportedMsiScenarioResult,
    MAX_INTERACTIVE_DOCUMENT_BYTES,
};

/// Verify the result and its separate document artifact before accepting evidence.
/// Receipt verification alone only binds each artifact to its own digest.
pub(crate) fn verify_output(
    output: &Path,
    request: &ImportedMsiGuestRequest,
    result: &ImportedMsiScenarioResult,
) -> Result<Option<ImportedMsiDocumentTransferResult>, RunnerError> {
    result
        .validate_for_request(request)
        .map_err(|error| RunnerError::Receipt(error.to_string()))?;
    if let Some(payload) = &result.captured_payload {
        crate::msi_capture::verify_output(output, payload)?;
    }
    if let Some(artifact) = &result.operator_artifact {
        let bytes = read_bounded_bytes(
            &output.join(aiw_provider_wsb::OPERATOR_ARTIFACT_OUTPUT_FILE),
            aiw_schema::MAX_OPERATOR_ARTIFACT_BYTES,
        )?;
        verify_operator_artifact_bytes(&bytes, &artifact.output)?;
    }
    let Some(transfer) = &result.document_transfer else {
        return Ok(None);
    };
    let bytes = read_bounded_bytes(
        &output.join("document-output.txt"),
        MAX_INTERACTIVE_DOCUMENT_BYTES,
    )?;
    verify_bytes(&bytes, transfer)?;
    Ok(Some(transfer.clone()))
}

pub(crate) fn verify_operator_artifact_bytes(
    bytes: &[u8],
    output: &aiw_schema::OperatorArtifactFile,
) -> Result<(), RunnerError> {
    if !output.valid()
        || bytes.len() as u64 != output.size_bytes
        || hex::encode(Sha256::digest(bytes)) != output.sha256
    {
        return Err(RunnerError::Receipt(
            "retained operator artifact differs from the expected output hash or size".into(),
        ));
    }
    Ok(())
}

pub(crate) fn verify_bytes(
    bytes: &[u8],
    transfer: &ImportedMsiDocumentTransferResult,
) -> Result<(), RunnerError> {
    transfer
        .validate()
        .map_err(|error| RunnerError::Receipt(error.to_string()))?;
    if bytes.len() as u64 > MAX_INTERACTIVE_DOCUMENT_BYTES
        || bytes.len() as u64 != transfer.output_size_bytes
        || hex::encode(Sha256::digest(bytes)) != transfer.output_sha256
        || std::str::from_utf8(bytes).is_err()
        || bytes.contains(&0)
    {
        return Err(RunnerError::Receipt(
            "interactive document output is not the receipt-bound bounded UTF-8 artifact".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod operator_artifact_tests {
    use super::*;
    #[test]
    fn expected_reference_matches_exact_binary_bytes_not_newline_normalization() {
        let bytes = b"line\n\0binary";
        let file = aiw_schema::OperatorArtifactFile {
            leaf: "result.bin".into(),
            size_bytes: bytes.len() as u64,
            sha256: hex::encode(Sha256::digest(bytes)),
        };
        verify_operator_artifact_bytes(bytes, &file).unwrap();
        assert!(verify_operator_artifact_bytes(b"line\r\n\0binary", &file).is_err());
        assert!(verify_operator_artifact_bytes(b"line\n\0binarx", &file).is_err());
    }
}
