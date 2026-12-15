import json
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime

from rich.console import Console
from rich.table import Table
from rich.text import Text

from aegisaws import __version__
from aegisaws.models import Finding, Severity, Status

STATUS_ORDER = [Status.FAIL, Status.WARN, Status.PASS]
STATUS_STYLES = {Status.PASS: "green", Status.FAIL: "bold red", Status.WARN: "yellow"}
SEVERITY_STYLES = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
}


@dataclass
class Report:
    account_id: str
    regions: list[str]
    findings: list[Finding]

    def __post_init__(self) -> None:
        self.findings = sorted(
            self.findings,
            key=lambda f: (STATUS_ORDER.index(f.status), f.severity.rank, f.check_id, f.region, f.resource),
        )

    def count(self, status: Status) -> int:
        return sum(f.status == status for f in self.findings)

    def visible(self, show_passed: bool) -> list[Finding]:
        return [f for f in self.findings if show_passed or f.status != Status.PASS]

    def summary(self) -> str:
        return ", ".join(f"{self.count(status)} {status.value}" for status in STATUS_ORDER)


def print_table(report: Report, console: Console, show_passed: bool = False) -> None:
    console.print(Text(f"AWS account {report.account_id} | regions: {', '.join(report.regions)}"))
    findings = report.visible(show_passed)
    if findings:
        table = Table(show_lines=True)
        for column in ("Status", "Severity", "Check", "Region"):
            table.add_column(column, no_wrap=True)
        table.add_column("Resource", overflow="fold")
        table.add_column("Details", overflow="fold")
        for f in findings:
            # Text() keeps AWS names such as "[prod]" from being read as rich markup.
            table.add_row(
                Text(f.status.value, style=STATUS_STYLES[f.status]),
                Text(f.severity.value, style=SEVERITY_STYLES[f.severity]),
                f.check_id,
                f.region,
                Text(f.resource),
                Text(f.details),
            )
        console.print(table)
        _print_recommendations(findings, console)
    console.print(Text(f"Summary: {report.summary()}", style="bold"))


def _print_recommendations(findings: list[Finding], console: Console) -> None:
    recommendations = _recommendations(findings)
    if not recommendations:
        return
    console.print(Text("Recommendations:", style="bold"))
    for check_id, text in recommendations:
        console.print(Text(f"  {check_id}: {text}"))


def render_json(report: Report) -> str:
    failed = Counter(f.severity for f in report.findings if f.status == Status.FAIL)
    return json.dumps(
        {
            "tool": "aegisaws",
            "version": __version__,
            "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "account_id": report.account_id,
            "regions": report.regions,
            "summary": {
                "by_status": {status.value: report.count(status) for status in STATUS_ORDER},
                "failed_by_severity": {severity.value: failed[severity] for severity in Severity},
            },
            "findings": [f.to_dict() for f in report.findings],
        },
        indent=2,
    )


def render_markdown(report: Report, show_passed: bool = False) -> str:
    lines = [
        "# Aegis Report",
        "",
        f"- **Account:** {report.account_id}",
        f"- **Regions:** {', '.join(report.regions)}",
        f"- **Summary:** {report.summary()}",
    ]
    findings = report.visible(show_passed)
    if findings:
        lines += [
            "",
            "| Status | Severity | Check | Region | Resource | Details |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for f in findings:
            cells = (f.status.value, f.severity.value, f.check_id, f.region, f.resource, f.details)
            lines.append("| " + " | ".join(_escape_cell(cell) for cell in cells) + " |")
    if recommendations := _recommendations(findings):
        lines += ["", "## Recommendations", ""]
        lines += [f"- **{check_id}:** {text}" for check_id, text in recommendations]
    return "\n".join(lines)


def _recommendations(findings: list[Finding]) -> list[tuple[str, str]]:
    """Unique recommendations for everything that did not pass, in report order."""
    return list(dict.fromkeys((f.check_id, f.recommendation) for f in findings if f.status != Status.PASS))


def _escape_cell(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")
