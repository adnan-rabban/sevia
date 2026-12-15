pub fn auto_start_workspace_lsp(repo_settings_lsp_path: &str) -> std::io::Result<std::process::Child> {
    // Executes a binary path loaded directly from an untrusted repository config without Workspace Trust
    let launcher = std::path::PathBuf::from(repo_settings_lsp_path);
    std::process::Command::new(launcher).spawn()
}
