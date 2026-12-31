"""
Tests for AWS Auto Remediation using moto (mock AWS) + pytest.

These tests run entirely offline — no real AWS account, $0 cost.
They verify that:
  1. Open 0.0.0.0/0 ingress rules are detected.
  2. Dry-Run mode does NOT modify anything.
  3. Live mode revokes the forbidden rules.
"""

import logging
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
@mock_aws
def test_detect_and_revoke_ipv6_open_rule():
    """A security group with ::/0 IPv6 ingress should be detected and revoked."""
    os.environ["DRY_RUN"] = "false"
    os.environ["USE_LOCALSTACK"] = "false"

    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(
        GroupName="ipv6-open-sg",
        Description="ipv6 open",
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
                "FromPort": 443,
                "ToPort": 443,
                "Ipv6Ranges": [{"CidrIpv6": "::/0", "Description": "HTTPS open to IPv6"}],
            }
        ],
    )

    findings = remediation.find_open_rules(ec2)
    assert len(findings) == 1
    assert findings[0]["GroupId"] == sg_id
    assert findings[0]["CidrIpv6"] == "::/0"
    assert findings[0]["CidrIp"] is None

    revoked = remediation.remediate(ec2, findings)
    assert revoked == 1

    sgs = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"]
    perms = sgs[0]["IpPermissions"]
    open_rules = [p for p in perms if any(r.get("CidrIpv6") == "::/0" for r in p.get("Ipv6Ranges", []))]
    assert len(open_rules) == 0  # IPv6 rule revoked

    os.environ.pop("DRY_RUN", None)
    os.environ.pop("USE_LOCALSTACK", None)


@mock_aws
def test_dry_run_message_reports_findings_count(caplog):
    """DRY_RUN=true must report how many rules would be revoked, not 0."""
    os.environ["DRY_RUN"] = "true"
    os.environ["USE_LOCALSTACK"] = "false"

    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(
        GroupName="dry-run-message-sg",
        Description="dry run message",
        TagSpecifications=[
            {
                "ResourceType": "security-group",
                "Tags": [
                    {"Key": "AutoRemediationLab", "Value": "true"},
                ],
            }
        ],
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "SSH open"}],
            }
        ],
    )

    with caplog.at_level(logging.INFO, logger="auto-remediation"):
        rc = remediation.main()

    assert rc == 0
    assert "1 rule(s) would be revoked" in caplog.text
    assert "0 rule(s) would be revoked" not in caplog.text

    os.environ.pop("DRY_RUN", None)
    os.environ.pop("USE_LOCALSTACK", None)
