"""
Tests for AWS Auto Remediation using moto (mock AWS) + pytest.

These tests run entirely offline — no real AWS account, $0 cost.
They verify that:
  1. Open 0.0.0.0/0 ingress rules are detected.
  2. Dry-Run mode does NOT modify anything.
  3. Live mode revokes the forbidden rules.
"""

import os
import boto3
from moto import mock_aws
import remediation


@mock_aws
def test_detect_open_0_0_0_0_rule():
    """A security group with 0.0.0.0/0 ingress should be detected."""
    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(
        GroupName="test-sg",
        Description="test",
        TagSpecifications=[
            {
                "ResourceType": "security-group",
                "Tags": [
                    {"Key": "AutoRemediationLab", "Value": "true"},
                ],
            }
        ],
    )
    sg_id = sg["GroupId"]

    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "SSH open"}],
            }
        ],
    )

    findings = remediation.find_open_rules(ec2)
    assert len(findings) == 1
    assert findings[0]["GroupId"] == sg_id
    assert findings[0]["CidrIp"] == "0.0.0.0/0"


@mock_aws
def test_no_open_rule_when_restricted():
    """A security group with private CIDR only should produce no findings."""
    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(
        GroupName="restricted-sg",
        Description="restricted",
        TagSpecifications=[
            {
                "ResourceType": "security-group",
                "Tags": [
                    {"Key": "AutoRemediationLab", "Value": "true"},
                ],
            }
        ],
    )
    sg_id = sg["GroupId"]

    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8", "Description": "SSH internal only"}],
            }
        ],
    )

    findings = remediation.find_open_rules(ec2)
    assert len(findings) == 0


@mock_aws
def test_dry_run_does_not_revoke():
    """Dry-Run mode must not actually revoke any rules."""
    os.environ["DRY_RUN"] = "true"
    os.environ["USE_LOCALSTACK"] = "false"

    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(
        GroupName="dry-run-sg",
        Description="dry run",
        TagSpecifications=[
            {
                "ResourceType": "security-group",
                "Tags": [
                    {"Key": "AutoRemediationLab", "Value": "true"},
                ],
            }
        ],
    )
    sg_id = sg["GroupId"]

    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "SSH open"}],
            }
        ],
    )

    findings = remediation.find_open_rules(ec2)
    assert len(findings) == 1

    revoked = remediation.remediate(ec2, findings)
    assert revoked == 0  # Dry-run: nothing actually revoked

    # Verify rule still exists
    sgs = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"]
    perms = sgs[0]["IpPermissions"]
    open_rules = [p for p in perms if any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges", []))]
    assert len(open_rules) == 1  # Still open — dry run did not change anything

    os.environ.pop("DRY_RUN", None)
    os.environ.pop("USE_LOCALSTACK", None)


@mock_aws
def test_live_mode_revokes_rule():
    """Live mode (DRY_RUN=false) must revoke the forbidden rule."""
    os.environ["DRY_RUN"] = "false"
    os.environ["USE_LOCALSTACK"] = "false"

    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(
        GroupName="live-sg",
        Description="live",
        TagSpecifications=[
            {
                "ResourceType": "security-group",
                "Tags": [
                    {"Key": "AutoRemediationLab", "Value": "true"},
                ],
            }
        ],
    )
    sg_id = sg["GroupId"]

    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "SSH open"}],
            }
        ],
    )

    findings = remediation.find_open_rules(ec2)
    assert len(findings) == 1

    revoked = remediation.remediate(ec2, findings)
    assert revoked == 1

    # Verify rule is gone
    sgs = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"]
    perms = sgs[0]["IpPermissions"]
    open_rules = [p for p in perms if any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges", []))]
    assert len(open_rules) == 0  # Rule revoked

    os.environ.pop("DRY_RUN", None)
    os.environ.pop("USE_LOCALSTACK", None)