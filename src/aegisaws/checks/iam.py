import json
from datetime import UTC, datetime

import boto3

from aegisaws.models import AWS_ERRORS, Finding, Rule, Severity
from aegisaws.session import get_boto_config

MAX_KEY_AGE_DAYS = 90
MAX_KEY_UNUSED_DAYS = 90

ROOT_MFA = Rule(
    "IAM-001",
    "Root account MFA enabled",
    "iam",
    Severity.CRITICAL,
    "Enable hardware or virtual MFA on the AWS root account immediately.",
)
KEY_ROTATION = Rule(
    "IAM-002",
    f"IAM user access key rotation (<= {MAX_KEY_AGE_DAYS} days)",
    "iam",
    Severity.HIGH,
    f"Rotate IAM access keys every {MAX_KEY_AGE_DAYS} days or migrate workloads to IAM Roles / SSO.",
)
KEY_UNUSED = Rule(
    "IAM-003",
    f"IAM user access key used in the last {MAX_KEY_UNUSED_DAYS} days",
    "iam",
    Severity.MEDIUM,
    "Deactivate the unused access key and delete it once nothing depends on it.",
)
ADMIN_POLICY = Rule(
    "IAM-004",
    "Customer managed policy without full admin (*:*)",
    "iam",
    Severity.HIGH,
    "Replace the wildcard statement with only the actions and resources the workload needs.",
)


def run_iam_checks(session: boto3.Session, account_id: str) -> list[Finding]:
    iam = session.client("iam", config=get_boto_config())
    return [_check_root_mfa(iam, account_id), *_check_access_keys(iam), *_check_policies(iam)]


def _check_root_mfa(iam, account_id: str) -> Finding:
    resource = f"arn:aws:iam::{account_id}:root"
    try:
        summary = iam.get_account_summary()["SummaryMap"]
    except AWS_ERRORS as exc:
        return ROOT_MFA.inconclusive(resource, exc)

    if summary.get("AccountMFAEnabled", 0) == 1:
        return ROOT_MFA.result(True, resource, "MFA is enabled on root account.")
    # Organizations can remove root credentials from member accounts: no login, so nothing to protect.
    if summary.get("AccountPasswordPresent", 1) == 0 and summary.get("AccountAccessKeysPresent", 1) == 0:
        return ROOT_MFA.result(True, resource, "Root account has no password or access keys.")
    return ROOT_MFA.result(False, resource, "Root account does not have MFA enabled.")


def _check_access_keys(iam) -> list[Finding]:
    try:
        pages = iam.get_paginator("list_users").paginate()
        usernames = [user["UserName"] for page in pages for user in page["Users"]]
    except AWS_ERRORS as exc:
        return [rule.inconclusive("users", exc) for rule in (KEY_ROTATION, KEY_UNUSED)]

    findings: list[Finding] = []
    now = datetime.now(UTC)
    for username in usernames:
        try:
            keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
        except AWS_ERRORS as exc:
            findings += [rule.inconclusive(f"user/{username}", exc) for rule in (KEY_ROTATION, KEY_UNUSED)]
            continue
        for key in keys:
            if key["Status"] == "Active":
                findings += _check_active_key(iam, username, key, now)
    return findings


def _check_active_key(iam, username: str, key: dict, now: datetime) -> list[Finding]:
    resource = f"user/{username} ({key['AccessKeyId']})"
    age_days = (now - key["CreateDate"]).days
    rotation = KEY_ROTATION.result(
        age_days <= MAX_KEY_AGE_DAYS, resource, f"Active access key age is {age_days} days."
    )

    try:
        last_used = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])["AccessKeyLastUsed"]
    except AWS_ERRORS as exc:
        return [rotation, KEY_UNUSED.inconclusive(resource, exc)]

    if used_at := last_used.get("LastUsedDate"):
        idle_days = (now - used_at).days
        details = f"Active access key was last used {idle_days} days ago."
    else:
        idle_days = age_days
        details = f"Active access key was created {age_days} days ago and never used."
    return [rotation, KEY_UNUSED.result(idle_days <= MAX_KEY_UNUSED_DAYS, resource, details)]


def _check_policies(iam) -> list[Finding]:
    try:
        pages = iam.get_paginator("list_policies").paginate(Scope="Local")
        policies = [policy for page in pages for policy in page["Policies"]]
    except AWS_ERRORS as exc:
        return [ADMIN_POLICY.inconclusive("policies", exc)]

    findings: list[Finding] = []
    for policy in policies:
        arn = policy["Arn"]
        try:
            version = iam.get_policy_version(PolicyArn=arn, VersionId=policy["DefaultVersionId"])
        except AWS_ERRORS as exc:
            findings.append(ADMIN_POLICY.inconclusive(arn, exc))
            continue
        is_admin = allows_full_admin(version["PolicyVersion"]["Document"])
        details = (
            "Policy allows Action '*' on Resource '*'."
            if is_admin
            else "No statement allows Action '*' on Resource '*'."
        )
        findings.append(ADMIN_POLICY.result(not is_admin, arn, details))
    return findings


def allows_full_admin(document: dict | str) -> bool:
    if isinstance(document, str):
        document = json.loads(document)
    return any(
        statement.get("Effect") == "Allow"
        and bool({"*", "*:*"} & set(_as_list(statement.get("Action", []))))
        and "*" in _as_list(statement.get("Resource", []))
        for statement in _as_list(document.get("Statement", []))
    )


def _as_list(value) -> list:
    """IAM allows a single item wherever a list is accepted."""
    return value if isinstance(value, list) else [value]
