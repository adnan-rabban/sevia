resource "google_storage_bucket_iam_member" "public_reports" {
  bucket = "example-reports"
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}
