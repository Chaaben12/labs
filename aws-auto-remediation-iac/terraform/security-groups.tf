# Security Groups — Least Privilege
# NOTE: 0.0.0.0/0 is NOT allowed for any ingress rule in this lab.
# The remediation Python script detects and closes any 0.0.0.0/0 rules (Dry-Run by default).

resource "aws_security_group" "web_sg" {
  name        = "${var.project_name}-web-sg"
  description = "Web tier security group — least privilege, no 0.0.0.0/0 ingress"
  vpc_id      = data.aws_vpc.default.id

  # Ingress: only from allowed CIDR blocks (private ranges)
  dynamic "ingress" {
    for_each = var.allowed_cidr_blocks
    content {
      from_port   = 80
      to_port     = 80
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
      description = "HTTP from ${ingress.value}"
    }
  }

  # Egress: restricted to configured private CIDR (use VPC Endpoints for AWS API traffic)
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.egress_cidr_blocks
    description = "HTTPS outbound to restricted CIDR"
  }

  tags = {
    Name               = "${var.project_name}-web-sg"
    AutoRemediationLab = "true"
  }
}

resource "aws_security_group" "db_sg" {
  name        = "${var.project_name}-db-sg"
  description = "Database tier security group — least privilege, no 0.0.0.0/0 ingress"
  vpc_id      = data.aws_vpc.default.id

  # Ingress: only from web security group (not from 0.0.0.0/0)
  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.web_sg.id]
    description     = "PostgreSQL from web tier only"
  }

  # Egress: explicit and restricted (an omitted egress block would create
  # a default allow-all 0.0.0.0/0 egress rule). Security groups are stateful,
  # so database replies need no inbound-initiated outbound rule.
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.egress_cidr_blocks
    description = "HTTPS outbound to restricted private CIDR only"
  }

  tags = {
    Name               = "${var.project_name}-db-sg"
    AutoRemediationLab = "true"
  }
}

# Default VPC reference (read-only, not created)
data "aws_vpc" "default" {
  default = true
}