import boto3

from aegisaws.models import AWS_ERRORS, Finding, Rule, Severity
from aegisaws.session import get_boto_config

CLOUDTRAIL = Rule(
    "LOG-001",
    "CloudTrail active with log file validation",
    "cloudtrail",
    Severity.HIGH,
    "Enable a multi-region CloudTrail trail with log file validation.",
)
PUBLIC_SNAPSHOT = Rule(
    "BAK-001",
    "EBS/RDS snapshots are not public",
    "ec2/rds",
    Severity.HIGH,
    "Remove public sharing from the snapshot and treat its data as exposed.",
)
BACKUP_PLAN = Rule(
    "BAK-001",
    "AWS Backup plan configured",
    "backup",
    Severity.HIGH,
    "Create an AWS Backup plan covering the critical resources in this region.",
)


def run_logging_backup_checks(session: boto3.Session, account_id: str, region: str) -> list[Finding]:
    def client(service: str):
        return session.client(service, region_name=region, config=get_boto_config())

    ec2, rds = client("ec2"), client("rds")
    return [
        _check_cloudtrail(client("cloudtrail"), account_id, region),
        *_check_ebs_snapshots(ec2, region),
        *_check_rds_snapshots(rds, region),
        *_check_rds_cluster_snapshots(rds, region),
        _check_backup_plans(client("backup"), ec2, rds, account_id, region),
    ]


def _check_cloudtrail(cloudtrail, account_id: str, region: str) -> Finding:
    resource = f"account/{account_id}"
    try:
        # Includes multi-region trails created in other regions.
        trails = cloudtrail.describe_trails(includeShadowTrails=True)["trailList"]
    except AWS_ERRORS as exc:
        return CLOUDTRAIL.inconclusive(resource, exc, region)

    without_validation: list[str] = []
    error: Exception | None = None
    for trail in trails:
        try:
            is_logging = cloudtrail.get_trail_status(Name=trail["TrailARN"])["IsLogging"]
        except AWS_ERRORS as exc:
            error = exc
            continue
        if is_logging and trail.get("LogFileValidationEnabled"):
            details = "Trail is logging with log file validation."
            return CLOUDTRAIL.result(True, trail["TrailARN"], details, region)
        if is_logging:
            without_validation.append(trail["Name"])

    if error:  # The trail we could not read may be the compliant one.
        return CLOUDTRAIL.inconclusive(resource, error, region)
    if without_validation:
        details = f"Log file validation is disabled on active trails: {', '.join(without_validation)}."
    else:
        details = "No active trail covers this region."
    return CLOUDTRAIL.result(False, resource, details, region)


def _check_ebs_snapshots(ec2, region: str) -> list[Finding]:
    try:
        # Owned by this account AND restorable by everyone.
        pages = ec2.get_paginator("describe_snapshots").paginate(
            OwnerIds=["self"], RestorableByUserIds=["all"]
        )
        public = [snapshot["SnapshotId"] for page in pages for snapshot in page["Snapshots"]]
    except AWS_ERRORS as exc:
        return [PUBLIC_SNAPSHOT.inconclusive("ebs-snapshots", exc, region)]
    return _snapshot_findings(public, [], "ebs-snapshots", region)


def _check_rds_snapshots(rds, region: str) -> list[Finding]:
    group = "rds-snapshots"
    try:
        # Only manual snapshots can be shared.
        pages = rds.get_paginator("describe_db_snapshots").paginate(SnapshotType="manual")
        ids = [snapshot["DBSnapshotIdentifier"] for page in pages for snapshot in page["DBSnapshots"]]
    except AWS_ERRORS as exc:
        return [PUBLIC_SNAPSHOT.inconclusive(group, exc, region)]

    public: list[str] = []
    errors: list[Finding] = []
    for snapshot_id in ids:
        try:
            response = rds.describe_db_snapshot_attributes(DBSnapshotIdentifier=snapshot_id)
        except AWS_ERRORS as exc:
            errors.append(PUBLIC_SNAPSHOT.inconclusive(snapshot_id, exc, region))
            continue
        if _is_shared_with_everyone(response["DBSnapshotAttributesResult"]["DBSnapshotAttributes"]):
            public.append(snapshot_id)
    return _snapshot_findings(public, errors, group, region)


def _check_rds_cluster_snapshots(rds, region: str) -> list[Finding]:
    group = "rds-cluster-snapshots"
    try:
        pages = rds.get_paginator("describe_db_cluster_snapshots").paginate(SnapshotType="manual")
        ids = [
            snapshot["DBClusterSnapshotIdentifier"]
            for page in pages
            for snapshot in page["DBClusterSnapshots"]
        ]
    except AWS_ERRORS as exc:
        return [PUBLIC_SNAPSHOT.inconclusive(group, exc, region)]

    public: list[str] = []
    errors: list[Finding] = []
    for snapshot_id in ids:
        try:
            response = rds.describe_db_cluster_snapshot_attributes(DBClusterSnapshotIdentifier=snapshot_id)
        except AWS_ERRORS as exc:
            errors.append(PUBLIC_SNAPSHOT.inconclusive(snapshot_id, exc, region))
            continue
        attributes = response["DBClusterSnapshotAttributesResult"]["DBClusterSnapshotAttributes"]
        if _is_shared_with_everyone(attributes):
            public.append(snapshot_id)
    return _snapshot_findings(public, errors, group, region)


def _is_shared_with_everyone(attributes: list[dict]) -> bool:
    return any(
        item["AttributeName"] == "restore" and "all" in item.get("AttributeValues", []) for item in attributes
    )


def _snapshot_findings(public: list[str], errors: list[Finding], group: str, region: str) -> list[Finding]:
    """One finding per problem, or a single PASS for the group when everything was inspected."""
    if not public and not errors:
        return [PUBLIC_SNAPSHOT.result(True, group, "No public snapshots.", region)]
    return errors + [
        PUBLIC_SNAPSHOT.result(False, f"{group}/{snapshot_id}", "Snapshot is public.", region)
        for snapshot_id in public
    ]


def _check_backup_plans(backup, ec2, rds, account_id: str, region: str) -> Finding:
    resource = f"account/{account_id}"
    try:
        if backup.list_backup_plans()["BackupPlansList"]:
            return BACKUP_PLAN.result(True, resource, "At least one AWS Backup plan exists.", region)
        # An empty region needs no plan; failing there would be noise when scanning all regions.
        has_data = (
            ec2.describe_volumes(MaxResults=5)["Volumes"]
            or rds.describe_db_instances(MaxRecords=20)["DBInstances"]
        )
    except AWS_ERRORS as exc:
        return BACKUP_PLAN.inconclusive(resource, exc, region)

    if has_data:
        details = "Region has EBS volumes or RDS instances but no AWS Backup plan."
    else:
        details = "No AWS Backup plan, but no EBS volumes or RDS instances to protect."
    return BACKUP_PLAN.result(not has_data, resource, details, region)
