#!/usr/bin/env python3
"""
AWS Auto Remediation — Detect and close open security group rules (0.0.0.0/0).

Default mode: Dry-Run (no changes made). Set DRY_RUN=false to actually remediate.
Targets real AWS by default (USE_LOCALSTACK=false), or LocalStack for free local testing.
"""

import os
import sys
import logging
from typing import List, Dict, Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("auto-remediation")

# --- Configuration ---
USE_LOCALSTACK = os.getenv("USE_LOCALSTACK", "false").lower() == "true"
DRY_RUN = os.getenv("DRY_RUN", "true").lower() == "true"
AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
LOCALSTACK_ENDPOINT = os.getenv("LOCALSTACK_ENDPOINT", "http://127.0.0.1:4566")

# Least privilege: only describe/revoke on tagged resources
AUTO_REMEDIATION_TAG_KEY = "AutoRemediationLab"
AUTO_REMEDIATION_TAG_VALUE = "true"

# Forbidden CIDR: open to the internet
FORBIDDEN_CIDR = "0.0.0.0/0"


def get_ec2_client():
    """Return boto3 EC2 client configured for LocalStack or real AWS."""
    if USE_LOCALSTACK:
        return boto3.client(
            "ec2",
            region_name=AWS_REGION,
            endpoint_url=LOCALSTACK_ENDPOINT,
            aws_access_key_id="test",
            aws_secret_access_key="test",
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return boto3.client("ec2", region_name=AWS_REGION)


def find_open_rules(ec2) -> List[Dict[str, Any]]:
    """
    Find security group ingress rules allowing 0.0.0.0/0.
    Only considers resources tagged with AutoRemediationLab=true (least privilege scope).
    """
    findings: List[Dict[str, Any]] = []
    paginator = ec2.get_paginator("describe_security_groups")

    for page in paginator.paginate(
        Filters=[{"Name": f"tag:{AUTO_REMEDIATION_TAG_KEY}", "Values": [AUTO_REMEDIATION_TAG_VALUE]}]
    ):
        for sg in page["SecurityGroups"]:
            sg_id = sg["GroupId"]
            for perm in sg.get("IpPermissions", []):
                for ip_range in perm.get("IpRanges", []):
                    if ip_range.get("CidrIp") == FORBIDDEN_CIDR:
                        findings.append({
                            "GroupId": sg_id,
                            "GroupName": sg.get("GroupName", ""),
                            "IpProtocol": perm.get("IpProtocol"),
                            "FromPort": perm.get("FromPort"),
                            "ToPort": perm.get("ToPort"),
                            "CidrIp": ip_range["CidrIp"],
                            "Description": ip_range.get("Description", ""),
                        })
    return findings


def remediate(ec2, findings: List[Dict[str, Any]]) -> int:
    """
    Revoke forbidden ingress rules. Returns count of rules revoked.
    Dry-Run mode logs only, makes no changes.
    """
    revoked = 0
    for finding in findings:
        sg_id = finding["GroupId"]
        if DRY_RUN:
            logger.info(
                "[DRY-RUN] Would revoke %s:%s-%s/%s on %s (%s)",
                finding["IpProtocol"],
                finding["FromPort"],
                finding["ToPort"],
                finding["CidrIp"],
                sg_id,
                finding["GroupName"],
            )
            continue

        try:
            ec2.revoke_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=[
                    {
                        "IpProtocol": finding["IpProtocol"],
                        "FromPort": finding["FromPort"],
                        "ToPort": finding["ToPort"],
                        "IpRanges": [{"CidrIp": finding["CidrIp"], "Description": finding["Description"]}],
                    }
                ],
            )
            logger.info(
                "[REMEDIATED] Revoked %s/%s on %s",
                finding["CidrIp"],
                sg_id,
                finding["GroupName"],
            )
            revoked += 1
        except ClientError as exc:
            logger.error("Failed to revoke %s: %s", sg_id, exc)

    return revoked


def main() -> int:
    mode = "DRY-RUN" if DRY_RUN else "LIVE"
    target = "LocalStack" if USE_LOCALSTACK else "real AWS"
    logger.info("Auto-remediation started — mode=%s target=%s", mode, target)

    ec2 = get_ec2_client()
    findings = find_open_rules(ec2)

    if not findings:
        logger.info("No open 0.0.0.0/0 rules found. Nothing to remediate.")
        return 0

    logger.warning("Found %d open 0.0.0.0/0 rule(s).", len(findings))
    revoked = remediate(ec2, findings)

    if DRY_RUN:
        logger.info("Dry-run complete. %d rule(s) would be revoked (no changes made).", revoked)
    else:
        logger.info("Remediation complete. %d rule(s) revoked.", revoked)

    return 0


if __name__ == "__main__":
    sys.exit(main())