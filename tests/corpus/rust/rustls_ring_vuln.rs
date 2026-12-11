// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
pub fn init_legacy_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
