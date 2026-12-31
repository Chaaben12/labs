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

# --- Configuration (read at call time, not import time, so tests can override) ---

def _get_env(name: str, default: str = "") -> str:
    return os.getenv(name, default)


def is_dry_run() -> bool:
    return _get_env("DRY_RUN", "true").lower() == "true"


def use_localstack() -> bool:
    return _get_env("USE_LOCALSTACK", "false").lower() == "true"


def get_aws_region() -> str:
    return _get_env("AWS_REGION", "us-east-1")


def get_localstack_endpoint() -> str:
    return _get_env("LOCALSTACK_ENDPOINT", "http://127.0.0.1:4566")

# Least privilege: only describe/revoke on tagged resources
AUTO_REMEDIATION_TAG_KEY = "AutoRemediationLab"
AUTO_REMEDIATION_TAG_VALUE = "true"

# Forbidden CIDRs: open to the internet (IPv4 and IPv6)
FORBIDDEN_CIDR = "0.0.0.0/0"
FORBIDDEN_CIDR_IPV6 = "::/0"


def get_ec2_client():
    """Return boto3 EC2 client configured for LocalStack or real AWS."""
    if use_localstack():
        return boto3.client(
            "ec2",
            region_name=get_aws_region(),
            endpoint_url=get_localstack_endpoint(),
            aws_access_key_id="test",
            aws_secret_access_key="test",
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return boto3.client("ec2", region_name=get_aws_region())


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
                            "CidrIpv6": None,
                            "Description": ip_range.get("Description", ""),
                        })
                for ipv6_range in perm.get("Ipv6Ranges", []):
                    if ipv6_range.get("CidrIpv6") == FORBIDDEN_CIDR_IPV6:
                        findings.append({
                            "GroupId": sg_id,
                            "GroupName": sg.get("GroupName", ""),
                            "IpProtocol": perm.get("IpProtocol"),
                            "FromPort": perm.get("FromPort"),
                            "ToPort": perm.get("ToPort"),
                            "CidrIp": None,
                            "CidrIpv6": ipv6_range["CidrIpv6"],
                            "Description": ipv6_range.get("Description", ""),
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
        cidr = finding.get("CidrIp") or finding.get("CidrIpv6")
        if is_dry_run():
            logger.info(
                "[DRY-RUN] Would revoke %s:%s-%s/%s on %s (%s)",
                finding["IpProtocol"],
                finding["FromPort"],
                finding["ToPort"],
                cidr,
                sg_id,
                finding["GroupName"],
            )
            continue

        try:
            from_port = int(finding["FromPort"]) if finding["FromPort"] is not None else None
            to_port = int(finding["ToPort"]) if finding["ToPort"] is not None else None
            ip_permission = {"IpProtocol": str(finding["IpProtocol"])}
            if from_port is not None:
                ip_permission["FromPort"] = from_port
            if to_port is not None:
                ip_permission["ToPort"] = to_port
            description = finding.get("Description") or ""
            if finding.get("CidrIpv6"):
                ipv6_range = {"CidrIpv6": finding["CidrIpv6"]}
                if description:
                    ipv6_range["Description"] = description
                ip_permission["Ipv6Ranges"] = [ipv6_range]
            else:
                ipv4_range = {"CidrIp": finding["CidrIp"]}
                if description:
                    ipv4_range["Description"] = description
                ip_permission["IpRanges"] = [ipv4_range]
            # IpPermissions form works for both IPv4 and IPv6 and matches the
            # rule description too (required by LocalStack 3.8 rule matching).
            ec2.revoke_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=[ip_permission],
            )
            logger.info(
                "[REMEDIATED] Revoked %s on %s (%s)",
                cidr,
                sg_id,
                finding["GroupName"],
            )
            revoked += 1
        except ClientError as exc:
            logger.error("Failed to revoke %s: %s", sg_id, exc)

    return revoked


def main() -> int:
    mode = "DRY-RUN" if is_dry_run() else "LIVE"
    target = "LocalStack" if use_localstack() else "real AWS"
    logger.info("Auto-remediation started — mode=%s target=%s", mode, target)

    ec2 = get_ec2_client()
    findings = find_open_rules(ec2)

    if not findings:
        logger.info("No open 0.0.0.0/0 rules found. Nothing to remediate.")
        return 0

    logger.warning("Found %d open 0.0.0.0/0 or ::/0 rule(s).", len(findings))
    revoked = remediate(ec2, findings)

    if is_dry_run():
        logger.info("Dry-run complete. %d rule(s) would be revoked (no changes made).", len(findings))
    else:
        logger.info("Remediation complete. %d rule(s) revoked.", revoked)

    return 0


if __name__ == "__main__":
    sys.exit(main())