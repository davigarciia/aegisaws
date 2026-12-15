import json
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest

from aegisaws.checks import iam as iam_checks
from aegisaws.checks.iam import allows_full_admin, run_iam_checks
from aegisaws.models import Status
from tests.helpers import ACCOUNT_ID, deny, statuses


@pytest.mark.parametrize(
    ("summary", "expected"),
    [
        ({"AccountMFAEnabled": 1}, Status.PASS),
        ({"AccountMFAEnabled": 0}, Status.FAIL),
        ({"AccountMFAEnabled": 0, "AccountPasswordPresent": 0, "AccountAccessKeysPresent": 0}, Status.PASS),
        ({"AccountMFAEnabled": 0, "AccountPasswordPresent": 0, "AccountAccessKeysPresent": 1}, Status.FAIL),
    ],
)
def test_root_mfa(summary, expected):
    client = Mock()
    client.get_account_summary.return_value = {"SummaryMap": summary}
    assert iam_checks._check_root_mfa(client, ACCOUNT_ID).status == expected


@pytest.mark.parametrize(
    ("age_days", "idle_days", "rotation", "unused"),
    [
        (90, 1, Status.PASS, Status.PASS),
        (91, 1, Status.FAIL, Status.PASS),
        (200, 91, Status.FAIL, Status.FAIL),
        (10, None, Status.PASS, Status.PASS),
        (91, None, Status.FAIL, Status.FAIL),
    ],
)
def test_active_key(age_days, idle_days, rotation, unused):
    now = datetime.now(UTC)
    last_used = {} if idle_days is None else {"LastUsedDate": now - timedelta(days=idle_days)}
    client = Mock()
    client.get_access_key_last_used.return_value = {"AccessKeyLastUsed": last_used}
    key = {"AccessKeyId": "AKIAEXAMPLE", "CreateDate": now - timedelta(days=age_days)}

    findings = iam_checks._check_active_key(client, "alice", key, now)

    assert [f.status for f in findings] == [rotation, unused]


def test_inactive_keys_are_ignored(session):
    iam = session.client("iam")
    iam.create_user(UserName="alice")
    key = iam.create_access_key(UserName="alice")["AccessKey"]
    assert statuses(run_iam_checks(session, ACCOUNT_ID), "IAM-002") == [Status.PASS]

    iam.update_access_key(UserName="alice", AccessKeyId=key["AccessKeyId"], Status="Inactive")
    assert statuses(run_iam_checks(session, ACCOUNT_ID), "IAM-002") == []


def test_customer_managed_policies(session):
    iam = session.client("iam")
    for name, action in (("admin", "*"), ("reader", "s3:GetObject")):
        statement = {"Effect": "Allow", "Action": action, "Resource": "*"}
        document = {"Version": "2012-10-17", "Statement": [statement]}
        iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(document))

    findings = [f for f in run_iam_checks(session, ACCOUNT_ID) if f.check_id == "IAM-004"]

    assert {f.resource.rsplit("/")[-1]: f.status for f in findings} == {
        "admin": Status.FAIL,
        "reader": Status.PASS,
    }


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        ({"Effect": "Allow", "Action": "*", "Resource": "*"}, True),
        ([{"Effect": "Allow", "Action": ["s3:Get*", "*:*"], "Resource": ["*"]}], True),
        ({"Effect": "Deny", "Action": "*", "Resource": "*"}, False),
        ({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}, False),
        ({"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::bucket"}, False),
        ({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}, False),
    ],
)
def test_allows_full_admin(statement, expected):
    assert allows_full_admin({"Statement": statement}) is expected
    assert allows_full_admin(json.dumps({"Statement": statement})) is expected


def test_access_denied_is_reported_as_warn(session, monkeypatch):
    deny(monkeypatch, "GetAccountSummary", "ListUsers", "ListPolicies")
    findings = run_iam_checks(session, ACCOUNT_ID)
    assert [(f.check_id, f.status) for f in findings] == [
        (check_id, Status.WARN) for check_id in ("IAM-001", "IAM-002", "IAM-003", "IAM-004")
    ]
