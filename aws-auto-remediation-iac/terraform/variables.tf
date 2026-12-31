# Terraform variables — AWS Auto Remediation Lab
# All values are synthetic defaults. Override via .tfvars or environment.

variable "aws_region" {
  description = "AWS region for deployment"
  type        = string
  default     = "us-east-1"
}

variable "use_localstack" {
  description = "Set to true to target LocalStack (local, $0) instead of real AWS"
  type        = bool
  default     = true
}

variable "localstack_endpoint" {
  description = "LocalStack endpoint URL (only used when use_localstack = true)"
  type        = string
  default     = "http://127.0.0.1:4566"
}

variable "project_name" {
  description = "Prefix for all created resources"
  type        = string
  default     = "auto-remediation-lab"
}

variable "allowed_cidr_blocks" {
  description = "Allowed CIDR blocks for security group ingress (no 0.0.0.0/0 allowed)"
  type        = list(string)
  default     = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
}

variable "egress_cidr_blocks" {
  description = "Allowed CIDR blocks for HTTPS egress (restricted by default; prefer VPC Endpoints for AWS APIs)"
  type        = list(string)
  default     = ["10.0.0.0/16"]
}

# IAM Least Privilege
variable "remediation_role_name" {
  description = "Name of the IAM role for the auto-remediation Lambda"
  type        = string
  default     = "AutoRemediationLabRole"
}