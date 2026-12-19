# Pinned to immutable 40-char commit SHA (never ?ref=main)
module "network" {
  source = "git::https://github.com/example-org/tf-vpc.git?ref=0123456789abcdef0123456789abcdef01234567"
}
