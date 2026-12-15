import html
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

# Relative weight of a check in the score, by its severity. A check counts once
# regardless of how many resources it evaluated, so accounts with many resources
# aren't penalized harder than accounts with few.
SEVERITY_WEIGHT = {Severity.CRITICAL: 10, Severity.HIGH: 5, Severity.MEDIUM: 2, Severity.LOW: 1}

GRADE_BANDS = [(90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")]
GRADE_COLORS = {
    "A": "#4ade80",
    "B": "#a3e635",
    "C": "#facc15",
    "D": "#fb923c",
    "F": "#f87171",
}
SEVERITY_HTML_COLORS = {
    Severity.CRITICAL: "#f87171",
    Severity.HIGH: "#fb923c",
    Severity.MEDIUM: "#facc15",
    Severity.LOW: "#60a5fa",
}


def _grade(value: int) -> str:
    return next(letter for threshold, letter in GRADE_BANDS if value >= threshold)


@dataclass
class Score:
    value: int
    grade: str
    verified: int
    total: int

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "grade": self.grade,
            "checks_verified": self.verified,
            "checks_total": self.total,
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

    def score(self) -> Score:
        by_check: dict[str, list[Finding]] = {}
        for f in self.findings:
            by_check.setdefault(f.check_id, []).append(f)

        verified = []  # (severity, passed) for every check that could be judged
        for items in by_check.values():
            if any(f.status == Status.FAIL for f in items):
                verified.append((items[0].severity, False))
            elif any(f.status == Status.PASS for f in items):
                verified.append((items[0].severity, True))
            # A check with only WARN findings couldn't be judged either way.

        total = len(by_check)
        if not verified:
            return Score(value=100, grade="A", verified=0, total=total)

        possible = sum(SEVERITY_WEIGHT[severity] for severity, _ in verified)
        earned = sum(SEVERITY_WEIGHT[severity] for severity, passed in verified if passed)
        value = round(100 * earned / possible)
        return Score(value=value, grade=_grade(value), verified=len(verified), total=total)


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
    score = report.score()
    style = f"bold {GRADE_COLORS[score.grade]}"
    console.print(Text(f"Score: {score.value}/100 (grade {score.grade})", style=style))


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
            "score": report.score().to_dict(),
            "findings": [f.to_dict() for f in report.findings],
        },
        indent=2,
    )


def render_markdown(report: Report, show_passed: bool = False) -> str:
    score = report.score()
    lines = [
        "# Aegis Report",
        "",
        f"- **Account:** {report.account_id}",
        f"- **Regions:** {', '.join(report.regions)}",
        f"- **Summary:** {report.summary()}",
        f"- **Score:** {score.value}/100 (grade {score.grade})",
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


def _redact_account(account_id: str) -> str:
    tail = account_id[-4:] if len(account_id) >= 4 else account_id
    return f"••••-••••-{tail}"


_HTML_STYLE = """
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 48px 16px; min-height: 100vh;
    display: flex; flex-direction: column; align-items: center; gap: 24px;
    background: #0f172a; color: #e2e8f0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
  }
  .card {
    width: 100%; max-width: 480px; padding: 32px; border-radius: 20px;
    background: linear-gradient(160deg, #1e293b, #141c2e);
    border: 1px solid #334155; box-shadow: 0 20px 50px rgba(0,0,0,0.45);
    text-align: center;
  }
  .brand { font-size: 13px; font-weight: 700; letter-spacing: 0.18em; color: #94a3b8; }
  .score-row { display: flex; align-items: center; justify-content: center; gap: 18px; margin: 18px 0 8px; }
  .score-value { font-size: 88px; font-weight: 800; line-height: 1; color: GRADE_COLOR; }
  .score-max { font-size: 22px; font-weight: 600; color: #64748b; align-self: flex-end; margin-bottom: 14px; }
  .grade-badge {
    width: 56px; height: 56px; border-radius: 50%; display: flex; align-items: center;
    justify-content: center; font-size: 28px; font-weight: 800; color: #0f172a; background: GRADE_COLOR;
  }
  .meta { font-size: 13px; color: #94a3b8; margin-bottom: 18px; }
  .chips { display: flex; flex-wrap: wrap; gap: 8px; justify-content: center; margin-bottom: 14px; }
  .chip {
    font-size: 12px; font-weight: 700; padding: 4px 10px; border-radius: 999px;
    background: rgba(255,255,255,0.08); border: 1px solid rgba(255,255,255,0.12);
  }
  .summary-line { font-size: 14px; color: #cbd5e1; }
  details.findings {
    width: 100%; max-width: 480px; background: #141c2e; border: 1px solid #334155;
    border-radius: 14px; padding: 14px 18px;
  }
  details.findings summary { cursor: pointer; font-weight: 600; color: #e2e8f0; }
  table { width: 100%; border-collapse: collapse; margin-top: 14px; font-size: 12px; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #334155; vertical-align: top; }
  th { color: #94a3b8; font-weight: 600; }
  footer { font-size: 12px; color: #64748b; text-align: center; }
  footer a { color: #94a3b8; }
"""


def render_html(report: Report, show_passed: bool = False, show_account_id: bool = False) -> str:
    score = report.score()
    color = GRADE_COLORS[score.grade]
    account = report.account_id if show_account_id else _redact_account(report.account_id)

    def scrub(text: str) -> str:
        # The account ID can also show up inside a resource ARN or a check's
        # details, not just in the header; redact it there too when hiding it.
        return text if show_account_id else text.replace(report.account_id, account)

    failed = Counter(f.severity for f in report.findings if f.status == Status.FAIL)
    chips = "".join(
        f'<span class="chip" style="color:{SEVERITY_HTML_COLORS[sev]}">'
        f"{html.escape(sev.value)}: {failed[sev]}</span>"
        for sev in Severity
        if failed[sev]
    )
    findings = report.visible(show_passed)
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(f.status.value)}</td>"
        f"<td>{html.escape(f.severity.value)}</td>"
        f"<td>{html.escape(f.check_id)}</td>"
        f"<td>{html.escape(f.region)}</td>"
        f"<td>{html.escape(scrub(f.resource))}</td>"
        f"<td>{html.escape(scrub(f.details))}</td>"
        "</tr>"
        for f in findings
    )
    table = (
        f"""
    <details class="findings" open>
      <summary>Findings ({len(findings)})</summary>
      <table>
        <thead><tr><th>Status</th><th>Severity</th><th>Check</th><th>Region</th>
        <th>Resource</th><th>Details</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </details>"""
        if findings
        else ""
    )
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    style = _HTML_STYLE.replace("GRADE_COLOR", color)
    regions = html.escape(", ".join(report.regions))
    meta = f"AWS account {html.escape(account)} &middot; regions: {regions} &middot; {generated_at}"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aegis Security Score — {html.escape(account)}</title>
<style>{style}</style>
</head>
<body>
  <div class="card">
    <div class="brand">AEGIS SECURITY SCORE</div>
    <div class="score-row">
      <div class="score-value">{score.value}</div>
      <div class="score-max">/100</div>
      <div class="grade-badge">{html.escape(score.grade)}</div>
    </div>
    <div class="meta">{meta}</div>
    <div class="chips">{chips}</div>
    <div class="summary-line">{html.escape(report.summary())}</div>
  </div>
  {table}
  <footer>
    Generated by <a href="https://github.com/davigarciia/aegisaws">Aegis</a> &mdash;
    free, read-only AWS security audit. Run your own: <code>pip install aegisaws</code>
  </footer>
</body>
</html>
"""
