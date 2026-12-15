import boto3
from botocore.config import Config


def create_aws_session(profile: str | None = None, region: str | None = None) -> boto3.Session:
    """Create a session from the default AWS credential chain."""
    return boto3.Session(profile_name=profile, region_name=region)


def get_boto_config() -> Config:
    return Config(
        retries={"max_attempts": 5, "mode": "standard"},
        connect_timeout=5,
        read_timeout=15,
    )


def get_account_id(session: boto3.Session) -> str:
    sts = session.client("sts", config=get_boto_config())
    return sts.get_caller_identity()["Account"]


def get_enabled_regions(session: boto3.Session) -> list[str]:
    """List the regions enabled for the account."""
    ec2 = session.client("ec2", config=get_boto_config())
    return sorted(region["RegionName"] for region in ec2.describe_regions()["Regions"])
