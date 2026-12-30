//! Shared read-only custody of receipt-bound interactive Sandbox results.
//! Scenario-specific report readers still validate their own typed contracts.
use super::*;
use aiw_orchestrator::RetainedRunSnapshot;
use aiw_windows_platform::{BoundWorkspaceFile, HeldApplicationFile, HeldRunWorkspace};

pub(crate) struct RetainedInteractiveRun {
    layout: RunLayout,
    before: RetainedRunSnapshot,
    pub(crate) held: HeldRunWorkspace,
    receipt_file: BoundWorkspaceFile,
    plan_files: Vec<BoundWorkspaceFile>,
    pub(crate) artifacts: PreparedWsbArtifacts,
    pub(crate) agent_file: BoundWorkspaceFile,
    agent: HeldApplicationFile,
    inspection: session::SessionRecoveryInspection,
}

impl RetainedInteractiveRun {
    pub(crate) fn open(
        root: &Path,
        run_id: &str,
        project: &Project,
        expected_agent: &str,
    ) -> Result<Self, RunnerError> {
        let layout = RunLayout::new(root, run_id).map_err(journal_error)?;
        let before = layout.retained_snapshot().map_err(journal_error)?;
        let (_, receipt) =
            preparation::open_preparation_receipt(root).map_err(|_| RunnerError::Drift)?;
        let held =
            HeldRunWorkspace::reopen_bound(&receipt.workspace).map_err(|_| RunnerError::Drift)?;
        if !same_windows_path(
            root.canonicalize().map_err(|_| RunnerError::Drift)?,
            held.root_path(),
        ) {
            return Err(RunnerError::Drift);
        }
        let receipt_file = preparation::hold_matching_preparation_receipt(&held, &receipt)
            .map_err(|_| RunnerError::Drift)?;
        let plan_files = ["plan.json", "wsb-plan.json"]
            .into_iter()
            .map(|leaf| {
                held.reopen_root_file_readonly(leaf)
                    .map_err(|_| RunnerError::Drift)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let artifacts = PreparedWsbArtifacts {
            receipt,
            run_plan: read_bounded_json(&root.join("plan.json"), 2 * 1024 * 1024)?,
            wsb_plan: read_bounded_json(&root.join("wsb-plan.json"), 2 * 1024 * 1024)?,
        };
        artifacts
            .validate()
            .map_err(|e| RunnerError::Preparation(e.to_string()))?;
        let import: WsbPlanningImportReceipt = read_bounded_json(
            &layout.run_dir().join("wsb-planning-import.json"),
            1024 * 1024,
        )?;
        if before.plan != artifacts.run_plan
            || artifacts.receipt.run_id != run_id
            || artifacts.receipt.guest_agent.sha256 != expected_agent
            || artifacts.receipt.project_revision_sha256
                != project_revision_hash(project).map_err(journal_error)?
            || import.preparation_receipt_sha256 != canonical_hash(&artifacts.receipt)?
        {
            return Err(RunnerError::ApprovalBinding);
        }
        let agent_file = held
            .reopen_tools_file_readonly("aiw-guest-agent.exe")
            .map_err(|_| RunnerError::Drift)?;
        let agent =
            HeldApplicationFile::open(agent_file.final_path()).map_err(|_| RunnerError::Drift)?;
        if agent.observation().identity != *agent_file.identity()
            || agent.observation().sha256 != expected_agent
            || agent.observation().size_bytes != artifacts.receipt.guest_agent.size_bytes
        {
            return Err(RunnerError::Drift);
        }
        let inspection = session::inspect_for_recovery(&layout)?;
        Ok(Self {
            layout,
            before,
            held,
            receipt_file,
            plan_files,
            artifacts,
            agent_file,
            agent,
            inspection,
        })
    }

    pub(crate) fn has_transaction(&self) -> bool {
        self.inspection.transaction.is_some()
    }

    /// The fixed typed request digest and leaf are supplied by the caller's
    /// reconstructed request; never accept a caller-authored recovery path.
    pub(crate) fn terminal(
        &self,
        session_id: &str,
        config_sha256: &str,
        request_sha256: &str,
        request_leaf: &str,
    ) -> Result<(Option<bool>, Option<&RunResult>), RunnerError> {
        let receipt = &self.artifacts.receipt;
        let mut cleanup = None;
        if let Some(transaction) = &self.inspection.transaction {
            let recovery = transaction.recovery.as_ref().ok_or(RunnerError::Drift)?;
            if self.before.approval.is_none()
                || transaction.descriptor_sha256.is_some()
                || transaction.run_id != receipt.run_id
                || transaction.plan_hash != self.before.plan.hash().map_err(journal_error)?
                || transaction.project_revision_hash != receipt.project_revision_sha256
                || transaction.provider_sha256 != receipt.provider.sha256
                || transaction.workspace_identity_sha256 != receipt.workspace_identity_sha256
                || transaction.session_id != session_id
                || transaction.config_sha256 != config_sha256
                || transaction.request_sha256 != request_sha256
                || recovery.workspace != receipt.workspace
                || recovery.provider_protocol != receipt.provider_protocol
                || recovery.request_relative_path != request_leaf
            {
                return Err(RunnerError::Drift);
            }
            if !self.inspection.pending_present()
                && transaction.current_state() == SessionTransactionState::CleanupVerified
                && start_settled(transaction)
                && !recovery_request_present(&self.held.tools_path().join(request_leaf))?
                && !recovery_request_present(
                    &self
                        .held
                        .tools_path()
                        .join(format!("{request_leaf}.pending")),
                )?
            {
                cleanup = Some(true);
            }
        }
        let terminal = if let aiw_orchestrator::RecoveryStatus::Terminal { result, .. } =
            &self.before.status
        {
            if result.cleanup_complete && cleanup != Some(true) {
                return Err(RunnerError::Drift);
            }
            if !result.cleanup_complete {
                cleanup = None;
            }
            Some(result)
        } else {
            None
        };
        Ok((cleanup, terminal))
    }

    pub(crate) fn revalidate(&self) -> Result<(), RunnerError> {
        self.agent_file
            .revalidate()
            .map_err(|_| RunnerError::Drift)?;
        self.agent.revalidate().map_err(|_| RunnerError::Drift)?;
        for file in std::iter::once(&self.receipt_file).chain(&self.plan_files) {
            file.revalidate().map_err(|_| RunnerError::Drift)?;
        }
        self.held.revalidate().map_err(|_| RunnerError::Drift)?;
        if self.layout.retained_snapshot().map_err(journal_error)? != self.before
            || session::inspect_for_recovery(&self.layout)? != self.inspection
        {
            return Err(RunnerError::Drift);
        }
        Ok(())
    }
}
