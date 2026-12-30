# Terraform outputs

output "remediation_role_arn" {
  description = "ARN of the auto-remediation IAM role"
  value       = aws_iam_role.remediation_role.arn
}

output "web_security_group_id" {
  description = "ID of the web security group"
  value       = aws_security_group.web_sg.id
}

output "db_security_group_id" {
  description = "ID of the database security group"
  value       = aws_security_group.db_sg.id
}

output "use_localstack" {
  description = "Whether LocalStack is used"
  value       = var.use_localstack
}