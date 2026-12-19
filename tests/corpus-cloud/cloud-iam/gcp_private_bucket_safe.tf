resource "google_storage_bucket" "private_reports" {
  name                        = "example-private-reports"
  location                    = "US"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
}
