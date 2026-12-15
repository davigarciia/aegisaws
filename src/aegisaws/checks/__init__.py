import boto3

from aegisaws.checks.iam import run_iam_checks
from aegisaws.checks.logging_backup import run_logging_backup_checks
from aegisaws.checks.network import run_network_checks
from aegisaws.checks.s3 import run_s3_checks
from aegisaws.models import Finding


def run_all_checks(session: boto3.Session, account_id: str, regions: list[str]) -> list[Finding]:
    findings = run_iam_checks(session, account_id) + run_s3_checks(session, account_id)
    for region in regions:
        findings += run_network_checks(session, region)
        findings += run_logging_backup_checks(session, account_id, region)
    return findings
