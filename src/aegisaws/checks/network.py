import boto3

from aegisaws.models import AWS_ERRORS, Finding, Rule, Severity
from aegisaws.session import get_boto_config

ADMIN_PORTS = Rule(
    "NET-001",
    "Security Group does not expose SSH/RDP to the internet",
    "ec2",
    Severity.CRITICAL,
    "Restrict SSH/RDP to trusted CIDRs, or use SSM Session Manager and remove the rule.",
)
DATABASE_PORTS = Rule(
    "NET-002",
    "Security Group does not expose databases to the internet",
    "ec2",
    Severity.CRITICAL,
    "Allow database ports only from the application Security Groups or private CIDRs.",
)

PORTS_BY_RULE = {
    ADMIN_PORTS: {22: "SSH", 3389: "RDP"},
    DATABASE_PORTS: {1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB"},
}


def run_network_checks(session: boto3.Session, region: str) -> list[Finding]:
    ec2 = session.client("ec2", region_name=region, config=get_boto_config())
    try:
        pages = ec2.get_paginator("describe_security_groups").paginate()
        groups = [group for page in pages for group in page["SecurityGroups"]]
    except AWS_ERRORS as exc:
        return [rule.inconclusive("security-groups", exc, region) for rule in PORTS_BY_RULE]

    findings: list[Finding] = []
    for group in groups:
        resource = f"{group['GroupId']} ({group['GroupName']})"
        public_permissions = [perm for perm in group["IpPermissions"] if _is_public(perm)]
        for rule, ports in PORTS_BY_RULE.items():
            exposed = [
                f"{port} ({name})"
                for port, name in ports.items()
                if any(_covers_port(perm, port) for perm in public_permissions)
            ]
            details = (
                f"Open to the internet on: {', '.join(exposed)}."
                if exposed
                else "Monitored ports are not open to the internet."
            )
            findings.append(rule.result(not exposed, resource, details, region))
    return findings


def _is_public(permission: dict) -> bool:
    ipv4 = {item.get("CidrIp") for item in permission.get("IpRanges", [])}
    ipv6 = {item.get("CidrIpv6") for item in permission.get("Ipv6Ranges", [])}
    return "0.0.0.0/0" in ipv4 or "::/0" in ipv6


def _covers_port(permission: dict, port: int) -> bool:
    protocol = permission["IpProtocol"]
    if protocol == "-1":  # All protocols and ports.
        return True
    # RDP also runs over UDP.
    if protocol != "tcp" and not (protocol == "udp" and port == 3389):
        return False
    return permission.get("FromPort", 0) <= port <= permission.get("ToPort", 65535)
