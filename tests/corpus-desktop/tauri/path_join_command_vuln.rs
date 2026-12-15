use std::path::Path;

#[tauri::command]
pub fn read_workspace_note(base: String, rel: String) -> Result<String, String> {
    let target = Path::new(&base).join(rel);
    std::fs::read_to_string(target).map_err(|e| e.to_string())
}
