# Never use http_tokens = "optional" in production launch templates
resource "aws_launch_template" "api" {
  name_prefix = "api-"
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
}
