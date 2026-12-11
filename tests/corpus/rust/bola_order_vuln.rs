// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
pub async fn get_order_by_id(repo: &OrderRepo, order_id: &str) -> Option<OrderDto> {
    // Missing owner or tenant_id authorization predicate (BOLA).
    repo.find_by_primary_key(order_id).await
}
