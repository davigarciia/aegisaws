import boto3
from botocore.exceptions import ClientError

from aegisaws.models import AWS_ERRORS, Finding, Rule, Severity
from aegisaws.session import get_boto_config

PUBLIC_ACCESS = Rule(
    "S3-001",
    "S3 Bucket Block Public Access enabled",
    "s3",
    Severity.CRITICAL,
    "Enable all four S3 Block Public Access settings unless public hosting is strictly intentional.",
)
ENCRYPTION = Rule(
    "S3-002",
    "S3 Bucket default encryption configured",
    "s3",
    Severity.MEDIUM,
    "Configure default encryption (SSE-S3 or SSE-KMS) on the bucket.",
)

PAB_SETTINGS = {"BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"}


def run_s3_checks(session: boto3.Session, account_id: str) -> list[Finding]:
    s3 = session.client("s3", config=get_boto_config())
    try:
        buckets = [bucket["Name"] for bucket in s3.list_buckets().get("Buckets", [])]
    except AWS_ERRORS as exc:
        return [rule.inconclusive("buckets", exc) for rule in (PUBLIC_ACCESS, ENCRYPTION)]
    if not buckets:
        return []

    findings: list[Finding] = []
    account_settings, account_note = _get_account_settings(session, account_id)
    for name in buckets:
        findings.append(_check_public_access(s3, name, account_settings, account_note))
        findings.append(_check_encryption(s3, name))
    return findings


def _enabled_settings(response: dict) -> set[str]:
    config = response["PublicAccessBlockConfiguration"]
    return {setting for setting in PAB_SETTINGS if config.get(setting)}


def _get_account_settings(session: boto3.Session, account_id: str) -> tuple[set[str], str]:
    """Return the account-wide settings, plus a note when they could not be read."""
    s3control = session.client("s3control", config=get_boto_config())
    try:
        return _enabled_settings(s3control.get_public_access_block(AccountId=account_id)), ""
    except AWS_ERRORS as exc:
        if _error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
            return set(), ""
        return set(), " Account-level settings could not be read."


def _check_public_access(s3, name: str, account_settings: set[str], account_note: str) -> Finding:
    resource = f"arn:aws:s3:::{name}"
    # AWS applies the most restrictive combination of account and bucket settings.
    if account_settings == PAB_SETTINGS:
        return PUBLIC_ACCESS.result(True, resource, "Block Public Access is fully enabled for the account.")

    try:
        bucket_settings = _enabled_settings(s3.get_public_access_block(Bucket=name))
    except AWS_ERRORS as exc:
        if _error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
            return PUBLIC_ACCESS.inconclusive(resource, exc)
        bucket_settings = set()

    missing = sorted(PAB_SETTINGS - account_settings - bucket_settings)
    if not missing:
        return PUBLIC_ACCESS.result(True, resource, "All 4 Block Public Access settings are enabled.")
    return PUBLIC_ACCESS.result(False, resource, f"Settings not enabled: {', '.join(missing)}.{account_note}")


def _check_encryption(s3, name: str) -> Finding:
    resource = f"arn:aws:s3:::{name}"
    try:
        s3.get_bucket_encryption(Bucket=name)
    except AWS_ERRORS as exc:
        if _error_code(exc) == "ServerSideEncryptionConfigurationNotFoundError":
            return ENCRYPTION.result(False, resource, "Bucket has no default encryption configured.")
        return ENCRYPTION.inconclusive(resource, exc)
    return ENCRYPTION.result(True, resource, "Default encryption is configured.")


def _error_code(error: Exception) -> str:
    return error.response.get("Error", {}).get("Code", "") if isinstance(error, ClientError) else ""
