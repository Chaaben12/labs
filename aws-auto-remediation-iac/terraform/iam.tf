# IAM Least Privilege — Auto Remediation Role
# Only the permissions needed to remediate open security groups.

data "aws_caller_identity" "current" {}

locals {
  remediation_log_group     = "/aws/lambda/${var.project_name}-remediation"
  remediation_log_group_arn = "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:${local.remediation_log_group}"
}

resource "aws_iam_role" "remediation_role" {
  name = var.remediation_role_name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      },
    ]
  })
}

resource "aws_iam_role_policy" "remediation_policy" {
  name = "AutoRemediationLabPolicy"
  role = aws_iam_role.remediation_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DescribeSecurityGroups"
        Effect = "Allow"
        Action = [
          "ec2:DescribeSecurityGroups",
          "ec2:DescribeSecurityGroupRules"
        ]
        Resource = "*"
      },
      {
        Sid    = "RevokeIngress"
        Effect = "Allow"
        Action = [
          "ec2:RevokeSecurityGroupIngress"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "ec2:ResourceTag/AutoRemediationLab" : "true"
          }
        }
      },
      {
        Sid    = "CreateRemediationLogGroup"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup"
        ]
        Resource = local.remediation_log_group_arn
      },
      {
        Sid    = "WriteRemediationLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "${local.remediation_log_group_arn}:*"
      },
    ]
  })
}