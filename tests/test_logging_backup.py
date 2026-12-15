import pytest
from botocore.stub import Stubber

from aegisaws.checks import logging_backup
from aegisaws.checks.logging_backup import run_logging_backup_checks
from aegisaws.models import Status
from tests.conftest import REGION
from tests.helpers import ACCOUNT_ID, deny


def run(session, title, region=REGION):
    return [f for f in run_logging_backup_checks(session, ACCOUNT_ID, region) if f.title == title]


def create_trail(session, validation=True, logging=True, multi_region=False):
    session.client("s3").create_bucket(Bucket="trail-logs")
    cloudtrail = session.client("cloudtrail")
    cloudtrail.create_trail(
        Name="main",
        S3BucketName="trail-logs",
        EnableLogFileValidation=validation,
        IsMultiRegionTrail=multi_region,
    )
    if logging:
        cloudtrail.start_logging(Name="main")


@pytest.mark.parametrize(
    ("validation", "logging", "expected", "details"),
    [
        (True, True, Status.PASS, "Trail is logging"),
        (False, True, Status.FAIL, "validation is disabled"),
        (True, False, Status.FAIL, "No active trail"),
    ],
)
def test_cloudtrail(session, validation, logging, expected, details):
    create_trail(session, validation, logging)
    [finding] = run(session, logging_backup.CLOUDTRAIL.title)
    assert finding.status == expected
    assert details in finding.details


def test_no_trail_fails(session):
    assert run(session, logging_backup.CLOUDTRAIL.title)[0].status == Status.FAIL


@pytest.mark.parametrize(("multi_region", "expected"), [(True, Status.PASS), (False, Status.FAIL)])
def test_cloudtrail_coverage_of_other_regions(session, multi_region, expected):
    create_trail(session, multi_region=multi_region)
    assert run(session, logging_backup.CLOUDTRAIL.title, "eu-west-1")[0].status == expected


def test_unreadable_trail_is_inconclusive(session, monkeypatch):
    create_trail(session)
    deny(monkeypatch, "GetTrailStatus")
    assert run(session, logging_backup.CLOUDTRAIL.title)[0].status == Status.WARN


@pytest.mark.parametrize(("ids", "expected"), [([], Status.PASS), (["snap-1", "snap-2"], Status.FAIL)])
def test_public_ebs_snapshots(session, ids, expected):
    # moto ignores RestorableByUserIds, so the response is stubbed and the filter asserted.
    ec2 = session.client("ec2")
    with Stubber(ec2) as stub:
        stub.add_response(
            "describe_snapshots",
            {"Snapshots": [{"SnapshotId": snapshot_id} for snapshot_id in ids]},
            {"OwnerIds": ["self"], "RestorableByUserIds": ["all"]},
        )
        findings = logging_backup._check_ebs_snapshots(ec2, REGION)
    assert [f.status for f in findings] == [expected] * max(len(ids), 1)


DB = {"Engine": "postgres", "MasterUsername": "root", "MasterUserPassword": "password123"}


def create_db_snapshot(rds):
    rds.create_db_instance(
        DBInstanceIdentifier="db", DBInstanceClass="db.t3.micro", AllocatedStorage=20, **DB
    )
    rds.create_db_snapshot(DBInstanceIdentifier="db", DBSnapshotIdentifier="snap")
    return lambda accounts: rds.modify_db_snapshot_attribute(
        DBSnapshotIdentifier="snap", AttributeName="restore", ValuesToAdd=accounts
    )


def create_cluster_snapshot(rds):
    rds.create_db_cluster(DBClusterIdentifier="cluster", **(DB | {"Engine": "aurora-postgresql"}))
    rds.create_db_cluster_snapshot(DBClusterIdentifier="cluster", DBClusterSnapshotIdentifier="snap")
    return lambda accounts: rds.modify_db_cluster_snapshot_attribute(
        DBClusterSnapshotIdentifier="snap", AttributeName="restore", ValuesToAdd=accounts
    )


@pytest.mark.parametrize(
    ("create", "check"),
    [
        (create_db_snapshot, logging_backup._check_rds_snapshots),
        (create_cluster_snapshot, logging_backup._check_rds_cluster_snapshots),
    ],
)
def test_public_rds_snapshots(session, create, check):
    rds = session.client("rds")
    share = create(rds)
    share(["111122223333"])  # Sharing with one account is not public.
    assert [f.status for f in check(rds, REGION)] == [Status.PASS]

    share(["all"])
    assert [f.status for f in check(rds, REGION)] == [Status.FAIL]


def test_backup_plan(session):
    title = logging_backup.BACKUP_PLAN.title
    assert run(session, title)[0].status == Status.PASS  # Nothing to protect.

    session.client("ec2").create_volume(AvailabilityZone=f"{REGION}a", Size=1)
    assert run(session, title)[0].status == Status.FAIL

    backup = session.client("backup")
    backup.create_backup_vault(BackupVaultName="vault")
    plan = {"BackupPlanName": "daily", "Rules": [{"RuleName": "daily", "TargetBackupVaultName": "vault"}]}
    backup.create_backup_plan(BackupPlan=plan)
    assert run(session, title)[0].status == Status.PASS


def test_access_denied_is_reported_as_warn(session, monkeypatch):
    deny(
        monkeypatch,
        "DescribeTrails",
        "DescribeSnapshots",
        "DescribeDBSnapshots",
        "DescribeDBClusterSnapshots",
        "ListBackupPlans",
    )
    findings = run_logging_backup_checks(session, ACCOUNT_ID, REGION)
    assert [f.status for f in findings] == [Status.WARN] * 5
