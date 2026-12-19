resource "azurerm_role_assignment" "ci_reader" {
  scope                = azurerm_resource_group.app.id
  role_definition_name = "Reader"
  principal_id         = var.ci_principal_id
}
