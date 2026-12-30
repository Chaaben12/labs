# Terraform AWS Auto Remediation Lab
# Default: targets LocalStack (use_localstack = true) for $0 local testing.
# Set use_localstack = false to target real AWS (requires credentials — costs may apply).

terraform {
  required_version = ">= 1.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region                      = var.aws_region
  skip_credentials_validation = var.use_localstack
  skip_metadata_api_check     = var.use_localstack
  skip_requesting_account_id  = var.use_localstack
  access_key                  = var.use_localstack ? "test" : null
  secret_key                  = var.use_localstack ? "test" : null

  # LocalStack endpoint (only used when use_localstack = true)
  endpoints {
    ec2 = var.use_localstack ? var.localstack_endpoint : null
    iam = var.use_localstack ? var.localstack_endpoint : null
    sts = var.use_localstack ? var.localstack_endpoint : null
  }
}