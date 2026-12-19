data "aws_iam_policy_document" "deny_insecure_transport" {
  statement {
    sid       = "DenyNonTls"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}
