from dataclasses import asdict, dataclass
from enum import Enum

from botocore.exceptions import BotoCoreError, ClientError

# Everything boto3 raises for a failed call (API errors, timeouts, missing credentials...).
AWS_ERRORS = (ClientError, BotoCoreError)


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        """Position by importance: 0 is the most severe."""
        return list(Severity).index(self)


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"  # The check could not be completed, e.g. missing permission.


@dataclass
class Finding:
    check_id: str
    title: str
    service: str
    severity: Severity
    status: Status
    resource: str
    region: str
    details: str
    recommendation: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["status"] = self.status.value
        return data


@dataclass(frozen=True)
class Rule:
    """Fixed metadata of a check; builds the findings that share it."""

    check_id: str
    title: str
    service: str
    severity: Severity
    recommendation: str

    def result(self, passed: bool, resource: str, details: str, region: str = "global") -> Finding:
        status = Status.PASS if passed else Status.FAIL
        return self._finding(status, resource, region, details, self.recommendation)

    def inconclusive(self, resource: str, error: Exception, region: str = "global") -> Finding:
        if isinstance(error, ClientError):
            reason = error.response.get("Error", {}).get("Code", "Unknown")
            recommendation = (
                f"Ensure the scanner identity is allowed to call {error.operation_name} and run again."
            )
        else:
            reason = str(error)
            recommendation = "Check connectivity and the selected region, then run again."
        return self._finding(Status.WARN, resource, region, f"Could not inspect: {reason}", recommendation)

    def _finding(
        self, status: Status, resource: str, region: str, details: str, recommendation: str
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=self.title,
            service=self.service,
            severity=self.severity,
            status=status,
            resource=resource,
            region=region,
            details=details,
            recommendation=recommendation,
        )
