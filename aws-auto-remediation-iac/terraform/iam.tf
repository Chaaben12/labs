# IAM Least Privilege — Auto Remediation Role
# Only the permissions needed to remediate open security groups.

resource "aws_iam_role" "remediation_role" {
  name               = var.remediation_role_name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      },
    ]
  })
}

resource "aws_iam_role_policy" "remediation_policy" {
  name   = "AutoRemediationLabPolicy"
  role   = aws_iam_role.remediation_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "DescribeSecurityGroups"
        Effect = "Allow"
        Action = [
          "ec2:DescribeSecurityGroups",
          "ec2:DescribeSecurityGroupRules"
        ]
        Resource = "*"
      },
      {
        Sid = "RevokeIngress"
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
        Sid = "CreateLogGroup"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:*"
      },
    ]
  })
}

resource "aws_iam_instance_profile" "remediation_profile" {
  name  = "AutoRemediationLabProfile"
  role  = aws_iam_role.remediation_role.name
}