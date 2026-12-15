from botocore.exceptions import ClientError

from aegisaws.models import Finding, Status

ACCOUNT_ID = "123456789012"


def statuses(findings: list[Finding], check_id: str) -> list[Status]:
    return [f.status for f in findings if f.check_id == check_id]


def deny(monkeypatch, *operations: str) -> None:
    """Make the given API operations fail with AccessDenied."""
    from botocore.client import BaseClient

    original = BaseClient._make_api_call

    def fake(self, operation, kwargs):
        if operation in operations:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, operation)
        return original(self, operation, kwargs)

    monkeypatch.setattr(BaseClient, "_make_api_call", fake)
