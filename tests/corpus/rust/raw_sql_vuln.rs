// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
pub fn build_user_search_sql(email_filter: &str) -> sqlx::raw_sql::RawSql {
    let stmt = format!("SELECT id, email FROM users WHERE email = '{}'", email_filter);
    sqlx::raw_sql(&stmt)
}
