import pytest

from aegisaws.checks.network import run_network_checks
from aegisaws.models import Status
from tests.conftest import REGION
from tests.helpers import deny

PASS, FAIL = Status.PASS, Status.FAIL


def rule(protocol, start=None, end=None, cidr="0.0.0.0/0"):
    ranges = {"Ipv6Ranges": [{"CidrIpv6": cidr}]} if ":" in cidr else {"IpRanges": [{"CidrIp": cidr}]}
    ports = {} if start is None else {"FromPort": start, "ToPort": end or start}
    return {"IpProtocol": protocol, **ports, **ranges}


@pytest.mark.parametrize(
    ("permission", "admin", "database"),
    [
        (rule("tcp", 22), FAIL, PASS),
        (rule("tcp", 3389, cidr="::/0"), FAIL, PASS),
        (rule("udp", 3389), FAIL, PASS),
        (rule("udp", 22), PASS, PASS),
        (rule("tcp", 5432), PASS, FAIL),
        (rule("tcp", 27017, cidr="::/0"), PASS, FAIL),
        (rule("tcp", 3000, 4000), FAIL, FAIL),
        (rule("-1"), FAIL, FAIL),
        (rule("tcp", 443), PASS, PASS),
        (rule("tcp", 22, cidr="10.0.0.0/8"), PASS, PASS),
    ],
)
def test_security_group(session, permission, admin, database):
    ec2 = session.client("ec2")
    group_id = ec2.create_security_group(GroupName="app", Description="test")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[permission])

    findings = [f for f in run_network_checks(session, REGION) if f.resource.startswith(group_id)]

    assert {f.check_id: f.status for f in findings} == {"NET-001": admin, "NET-002": database}


def test_access_denied_is_reported_as_warn(session, monkeypatch):
    deny(monkeypatch, "DescribeSecurityGroups")
    assert [f.status for f in run_network_checks(session, REGION)] == [Status.WARN, Status.WARN]
