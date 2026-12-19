resource "azurerm_role_assignment" "ci_admin" {
  scope                = "/subscriptions/00000000-0000-0000-0000-000000000000"
  role_definition_name = "Owner"
  principal_id         = var.ci_principal_id
}
