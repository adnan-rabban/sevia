resource "azurerm_key_vault" "app" {
  name                        = "kv-app-prod"
  location                    = "eastus"
  resource_group_name         = "rg-app"
  tenant_id                   = var.tenant_id
  sku_name                    = "standard"
  purge_protection_enabled    = false
  enable_rbac_authorization   = true
}
