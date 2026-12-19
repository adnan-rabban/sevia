resource "aws_launch_template" "api" {
  name_prefix = "api-"
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}
