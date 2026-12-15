import pytest

from aegisaws.checks.s3 import run_s3_checks
from aegisaws.models import Status
from tests.helpers import ACCOUNT_ID, deny, statuses


def block_config(**overrides):
    names = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    return dict.fromkeys(names, True) | overrides


@pytest.fixture
def s3(session):
    client = session.client("s3")
    client.create_bucket(Bucket="data")
    client.delete_public_access_block(Bucket="data")
    return client


def test_no_buckets_returns_no_findings(session):
    assert run_s3_checks(session, ACCOUNT_ID) == []


def test_bucket_without_block_fails(session, s3):
    assert statuses(run_s3_checks(session, ACCOUNT_ID), "S3-001") == [Status.FAIL]


def test_bucket_fully_blocked_passes(session, s3):
    s3.put_public_access_block(Bucket="data", PublicAccessBlockConfiguration=block_config())
    assert statuses(run_s3_checks(session, ACCOUNT_ID), "S3-001") == [Status.PASS]


def test_partial_block_fails_and_names_the_missing_setting(session, s3):
    config = block_config(BlockPublicPolicy=False)
    s3.put_public_access_block(Bucket="data", PublicAccessBlockConfiguration=config)
    finding = next(f for f in run_s3_checks(session, ACCOUNT_ID) if f.check_id == "S3-001")
    assert finding.status == Status.FAIL
    assert finding.details == "Settings not enabled: BlockPublicPolicy."


def test_account_level_block_covers_bucket(session, s3):
    session.client("s3control").put_public_access_block(
        AccountId=ACCOUNT_ID, PublicAccessBlockConfiguration=block_config()
    )
    assert statuses(run_s3_checks(session, ACCOUNT_ID), "S3-001") == [Status.PASS]


def test_encryption(session, s3):
    default = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
    s3.put_bucket_encryption(Bucket="data", ServerSideEncryptionConfiguration={"Rules": [default]})
    assert statuses(run_s3_checks(session, ACCOUNT_ID), "S3-002") == [Status.PASS]

    s3.delete_bucket_encryption(Bucket="data")
    assert statuses(run_s3_checks(session, ACCOUNT_ID), "S3-002") == [Status.FAIL]


def test_access_denied_is_reported_as_warn(session, s3, monkeypatch):
    deny(monkeypatch, "GetPublicAccessBlock", "GetBucketEncryption")
    assert [f.status for f in run_s3_checks(session, ACCOUNT_ID)] == [Status.WARN, Status.WARN]
