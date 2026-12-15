#[derive(serde::Serialize, serde::Deserialize)]
pub struct PersistedAppState {
    pub theme: String,
    // Missing #[serde(skip)] persists plaintext OAuth token into eframe state file
    pub api_token: Option<String>,
}
