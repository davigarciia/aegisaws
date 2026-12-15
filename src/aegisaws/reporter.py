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
# Brand palette: indigo is deliberately outside red/green, which are reserved for
# status (FAIL/PASS), so the brand color never reads as a status color by accident.
GRADE_COLORS = {
    "A": "#34d399",
    "B": "#a3e635",
    "C": "#fbbf24",
    "D": "#fb923c",
    "F": "#f87171",
}
SEVERITY_HTML_COLORS = {
    Severity.CRITICAL: "#f87171",
    Severity.HIGH: "#fb923c",
    Severity.MEDIUM: "#fbbf24",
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


# Design tokens for the HTML report's visual identity.
_HTML_STYLE = """
  :root {
    color-scheme: dark;
    --aegis-accent: #6366f1;
    --aegis-accent-strong: #4f46e5;
    --aegis-accent-soft: #818cf8;
    --aegis-bg: #0b1120;
    --aegis-surface: #141b2d;
    --aegis-surface-2: #1c2438;
    --aegis-border: #2a3550;
    --aegis-text: #e6e9f2;
    --aegis-text-muted: #94a3b8;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 48px 16px; min-height: 100vh;
    display: flex; flex-direction: column; align-items: center; gap: 24px;
    background: var(--aegis-bg); color: var(--aegis-text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
  }
  .card {
    width: 100%; max-width: 480px; padding: 32px; border-radius: 20px;
    background: linear-gradient(160deg, var(--aegis-surface-2), var(--aegis-surface));
    border: 1px solid var(--aegis-border); box-shadow: 0 24px 60px rgba(0,0,0,0.5);
    text-align: center;
  }
  .wordmark { display: flex; align-items: center; justify-content: center; gap: 8px; margin-bottom: 4px; }
  .wordmark span {
    font-size: 17px; font-weight: 700; letter-spacing: 0.01em; color: var(--aegis-text);
  }
  .eyebrow {
    font-size: 11px; font-weight: 700; letter-spacing: 0.18em; color: var(--aegis-text-muted);
  }
  .score-row { display: flex; align-items: center; justify-content: center; gap: 18px; margin: 20px 0 8px; }
  .score-value {
    font-size: 88px; font-weight: 800; line-height: 1; color: GRADE_COLOR;
    font-variant-numeric: tabular-nums;
  }
  .score-max {
    font-size: 22px; font-weight: 600; color: var(--aegis-text-muted);
    align-self: flex-end; margin-bottom: 14px;
  }
  .grade-badge {
    width: 56px; height: 56px; border-radius: 50%; display: flex; align-items: center;
    justify-content: center; font-size: 28px; font-weight: 800; color: #0b1120; background: GRADE_COLOR;
  }
  .meta { font-size: 13px; color: var(--aegis-text-muted); margin-bottom: 18px; }
  .chips { display: flex; flex-wrap: wrap; gap: 8px; justify-content: center; margin-bottom: 14px; }
  .chip {
    display: inline-flex; align-items: center; gap: 6px;
    font-size: 12px; font-weight: 700; padding: 4px 12px 4px 10px; border-radius: 999px;
    background: rgba(255,255,255,0.06); border: 1px solid rgba(255,255,255,0.12); color: var(--aegis-text);
  }
  .chip::before {
    content: ""; width: 7px; height: 7px; border-radius: 50%; background: currentColor;
  }
  .score-detail { font-size: 12px; color: var(--aegis-text-muted); margin-bottom: 14px; }
  .summary-line { font-size: 14px; color: #cbd5e1; }
  details.findings {
    width: 100%; max-width: 760px; background: var(--aegis-surface); border: 1px solid var(--aegis-border);
    border-radius: 14px; padding: 14px 18px;
  }
  details.findings summary { cursor: pointer; font-weight: 600; color: var(--aegis-text); }
  .table-scroll { max-height: 70vh; overflow: auto; margin-top: 14px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; table-layout: fixed; }
  th, td {
    text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--aegis-border);
    vertical-align: top; overflow-wrap: break-word; word-break: break-word;
  }
  th {
    color: var(--aegis-text-muted); font-weight: 600;
    position: sticky; top: 0; background: var(--aegis-surface);
  }
  footer {
    font-size: 12px; color: #64748b; text-align: center; display: flex; align-items: center; gap: 6px;
  }
  footer a { color: var(--aegis-accent-soft); text-decoration: none; }
  footer a:hover { text-decoration: underline; }
  footer code {
    background: var(--aegis-surface-2); border: 1px solid var(--aegis-border);
    border-radius: 6px; padding: 1px 6px; color: var(--aegis-text);
  }
"""

_MARK_SVG = """<svg viewBox="0 0 48 56" width="{size}" height="{size}" xmlns="http://www.w3.org/2000/svg">
  <path d="M24 2 L44 10 V26 C44 40 36 50 24 54 C12 50 4 40 4 26 V10 Z" fill="url(#aegisMark)" />
  <path d="M15 27 L21 33 L33 19" stroke="#f8fafc" stroke-width="3.4" fill="none"
        stroke-linecap="round" stroke-linejoin="round" />
  <defs>
    <linearGradient id="aegisMark" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#818cf8" />
      <stop offset="1" stop-color="#4f46e5" />
    </linearGradient>
  </defs>
</svg>"""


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
    mark = _MARK_SVG.format(size=28)
    footer_mark = _MARK_SVG.format(size=16)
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
      <div class="table-scroll">
        <table>
          <colgroup>
            <col style="width:8%"><col style="width:9%"><col style="width:9%">
            <col style="width:10%"><col style="width:28%"><col style="width:36%">
          </colgroup>
          <thead><tr><th>Status</th><th>Severity</th><th>Check</th><th>Region</th>
          <th>Resource</th><th>Details</th></tr></thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
    </details>"""
        if findings
        else ""
    )
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    style = _HTML_STYLE.replace("GRADE_COLOR", color)
    regions = (
        f"{len(report.regions)} regions scanned"
        if len(report.regions) > 4
        else f"regions: {html.escape(', '.join(report.regions))}"
    )
    meta = f"AWS account {html.escape(account)} &middot; {regions} &middot; {generated_at}"
    score_detail = (
        f'<div class="score-detail">{score.verified}/{score.total} checks verified'
        f" &mdash; the rest couldn't be judged (see WARN findings)</div>"
        if score.verified < score.total
        else ""
    )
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
    <div class="wordmark">{mark}<span>Aegis</span></div>
    <div class="eyebrow">AWS SECURITY SCORE</div>
    <div class="score-row">
      <div class="score-value">{score.value}</div>
      <div class="score-max">/100</div>
      <div class="grade-badge">{html.escape(score.grade)}</div>
    </div>
    <div class="meta">{meta}</div>
    {score_detail}
    <div class="chips">{chips}</div>
    <div class="summary-line">{html.escape(report.summary())}</div>
  </div>
  {table}
  <footer>
    {footer_mark}
    Generated by <a href="https://github.com/davigarciia/aegisaws">Aegis v{__version__}</a> &mdash;
    free, read-only AWS security audit. Run your own: <code>pip install aegisaws</code>
  </footer>
</body>
</html>
"""
