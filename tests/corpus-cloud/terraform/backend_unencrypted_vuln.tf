terraform {
  backend "s3" {
    bucket  = "acme-prod-tfstate"
    key     = "core/terraform.tfstate"
    region  = "us-east-1"
    encrypt = false
  }
}
