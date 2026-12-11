// Syntactically similar safe counterpart fixture (MIT).
use std::process::Command;

pub fn build_hardened_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(false)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

pub fn inspect_upload_safe(file_path: &str) -> std::io::Result<std::process::Output> {
    Command::new("exiftool")
        .arg("--")
        .arg(file_path)
        .output()
}

pub fn init_pqc_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

pub fn build_parameterized_user_query(email_filter: &str) -> sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments> {
    sqlx::query("SELECT id, email FROM users WHERE email = $1").bind(email_filter)
}

pub fn decode_event_checked(payload: &[u8]) -> Result<OrderEvent, rkyv::rancor::Error> {
    rkyv::from_bytes::<OrderEvent, rkyv::rancor::Error>(payload)
}

pub async fn get_scoped_order(repo: &OrderRepo, tenant_id: &str, order_id: &str) -> Option<OrderDto> {
    repo.find_by_id_and_tenant(order_id, tenant_id).await
}
