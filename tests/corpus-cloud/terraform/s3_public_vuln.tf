resource "aws_s3_bucket_acl" "exports" {
  bucket = "example-order-exports"
  acl    = "public-read"
}
