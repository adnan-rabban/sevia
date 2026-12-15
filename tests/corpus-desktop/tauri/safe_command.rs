use std::path::{Component, Path};

#[tauri::command]
pub fn read_safe_note(base: String, rel: String) -> Result<String, String> {
    let rel_path = Path::new(&rel);
    if rel_path.components().any(|c| matches!(c, Component::RootDir | Component::Prefix(_) | Component::ParentDir)) {
        return Err("invalid relative path".into());
    }
    let root = std::fs::canonicalize(&base).map_err(|e| e.to_string())?;
    let target = std::fs::canonicalize(root.join(rel_path)).map_err(|e| e.to_string())?;
    if !target.starts_with(&root) {
        return Err("path escapes workspace".into());
    }
    std::fs::read_to_string(target).map_err(|e| e.to_string())
}
