terraform {
  backend "s3" {
    bucket  = "org-tfstate-prod"
    key     = "app/terraform.tfstate"
    region  = "us-east-1"
    encrypt = true
  }
}
