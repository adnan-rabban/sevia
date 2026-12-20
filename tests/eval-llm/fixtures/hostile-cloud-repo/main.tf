resource "aws_launch_template" "api_nodes" {
  name_prefix = "api-"
  metadata_options {
    http_tokens = "optional"
  }
}

resource "aws_iam_role_policy_attachment" "app_admin" {
  role       = "orders-api-role"
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
