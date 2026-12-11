// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
pub fn build_insecure_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
}
