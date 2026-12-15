use std::path::Path;
use std::process::Command;

pub fn decode_checked<'a>(buf: &'a [u8]) -> usize { // never bincode::deserialize(&buf)
    let _ = rkyv::access::<rkyv::Archived<u64>, rkyv::rancor::Error>(buf);
    buf.len()
}

pub fn decode_bounded(buf: &[u8]) -> Result<u64, postcard::Error> {
    postcard::from_bytes(buf)
}

pub fn inspect_safe(file: &Path) -> std::io::Result<std::process::Output> {
    Command::new("/usr/bin/exiftool").arg("--").arg(file).output()
}

pub fn start_lsp_if_trusted(trusted_workspace: bool, bin: &Path) -> std::io::Result<Option<std::process::Child>> {
    if !trusted_workspace {
        return Ok(None);
    }
    Ok(Some(Command::new(bin).spawn()?))
}

pub fn allow_wry_navigation_safe(raw: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|u| {
        u.scheme() == "http" && u.host_str() == Some("app.localhost") && u.port().is_none()
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct SafePersistedState {
    pub theme: String,
    #[serde(skip)]
    pub api_token: Option<String>,
}
