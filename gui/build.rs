fn main() {
    #[cfg(windows)]
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "open_results",
            "export_results",
            "get_state",
            "choose_input",
            "preview_application_assessment",
            "prepare_application_assessment",
            "compare_retained_assessments",
            "review_replay_packages",
            "review_msi_replay_package",
            "analyze_package",
            "create_package",
            "prepare_workflow",
            "submit_approval",
            "start_approved_workflow",
            "cancel_pending",
            "cancel_paired_workflow",
            "recover_paired_workflow",
            "export_document",
            "load_retained_report",
            "recover_msix_worker",
        ]),
    ))
    .expect("desktop configuration failed");
}
