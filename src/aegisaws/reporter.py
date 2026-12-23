import html
import json
import math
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
# Brand palette: signal teal is deliberately outside red/green, which are reserved
# for status (FAIL/PASS), so the brand color never reads as a status color by accident.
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


# Design tokens for the HTML report's visual identity: a monitoring-console look,
# not a generic SaaS gradient card. Signal teal reads as "Aegis"; it never appears
# on a verdict (grade/severity colors stay in their own warm-to-cool scale).
_FONT_LINK = (
    '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?'
    "family=Unbounded:wght@700;800&family=Hanken+Grotesk:wght@400;500;600;700"
    '&family=JetBrains+Mono:wght@400;500;600&display=swap">'
)
_HTML_STYLE = """
  :root {
    color-scheme: dark;
    --aegis-accent: #35e0c2;
    --aegis-accent-strong: #14b8a6;
    --aegis-accent-soft: #9df2e2;
    --aegis-bg: #070b0f;
    --aegis-surface: #0d1317;
    --aegis-surface-2: #121a1f;
    --aegis-border: #1b262b;
    --aegis-text: #e7f2f0;
    --aegis-text-muted: #7a9492;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 48px 16px; min-height: 100vh;
    display: flex; flex-direction: column; align-items: center; gap: 24px;
    background: var(--aegis-bg); color: var(--aegis-text);
    font-family:
      "Hanken Grotesk", -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
  }
  .toolbar { width: 100%; max-width: 760px; display: flex; justify-content: flex-end; }
  .btn-export {
    font-family: "JetBrains Mono", monospace; font-size: 12px; font-weight: 600;
    letter-spacing: 0.04em; color: var(--aegis-accent); background: transparent;
    border: 1px solid var(--aegis-accent); border-radius: 4px; padding: 7px 14px;
    cursor: pointer;
  }
  .btn-export:hover { background: var(--aegis-accent); color: #070b0f; }
  .btn-export:focus-visible { outline: 2px solid var(--aegis-accent); outline-offset: 2px; }
  .card {
    position: relative;
    width: 100%; max-width: 760px; padding: 32px; border-radius: 4px;
    background: linear-gradient(165deg, var(--aegis-surface-2), var(--aegis-surface));
    border: 1px solid var(--aegis-border); box-shadow: 0 24px 60px rgba(0,0,0,0.5);
    text-align: left;
  }
  .card::before, .card::after {
    content: ""; position: absolute; width: 16px; height: 16px;
    border: 2px solid var(--aegis-accent); opacity: 0.7;
  }
  .card::before { top: -1px; left: -1px; border-right: none; border-bottom: none; }
  .card::after { bottom: -1px; right: -1px; border-left: none; border-top: none; }
  .card-grid {
    display: flex; align-items: center; justify-content: space-between; gap: 32px; flex-wrap: wrap;
  }
  .card-info { flex: 1 1 320px; min-width: 260px; }
  .card-chart { flex: 0 0 auto; display: flex; align-items: center; gap: 20px; }
  .wordmark {
    display: flex; align-items: center; justify-content: center; gap: 8px; margin-bottom: 24px;
  }
  .wordmark span {
    font-family: "Unbounded", sans-serif; font-size: 16px; font-weight: 700;
    letter-spacing: 0.01em; color: var(--aegis-text);
  }
  .eyebrow {
    font-family: "JetBrains Mono", monospace; font-size: 10.5px; font-weight: 600;
    letter-spacing: 0.17em; color: GRADE_COLOR; margin-bottom: 2px; text-align: center;
    text-transform: uppercase;
  }
  .score-row { display: flex; align-items: center; justify-content: center; gap: 18px; margin: 0 0 8px; }
  .score-value {
    font-family: "Unbounded", sans-serif; font-size: 78px; font-weight: 800; line-height: 1;
    color: GRADE_COLOR; font-variant-numeric: tabular-nums;
  }
  .score-max {
    font-size: 20px; font-weight: 600; color: var(--aegis-text-muted);
    align-self: flex-end; margin-bottom: 14px;
  }
  .grade-badge {
    width: 54px; height: 54px; border-radius: 50%; display: flex; align-items: center;
    justify-content: center; font-family: "Unbounded", sans-serif; font-size: 24px; font-weight: 800;
    color: #070b0f; background: GRADE_COLOR;
  }
  .meta {
    font-family: "JetBrains Mono", monospace; font-size: 12px; color: var(--aegis-text-muted);
    margin-bottom: 18px; text-align: center;
  }
  .score-detail {
    font-family: "JetBrains Mono", monospace; font-size: 11.5px; color: var(--aegis-text-muted);
    margin-bottom: 14px; text-align: center;
  }
  .summary-line { font-size: 14px; color: #cde9e4; text-align: center; }
  .legend { display: flex; flex-direction: column; gap: 7px; }
  .legend-item {
    display: flex; align-items: center; gap: 8px;
    font-family: "JetBrains Mono", monospace; font-size: 11.5px; font-weight: 600; color: var(--aegis-text);
  }
  .legend-dot { width: 9px; height: 9px; border-radius: 50%; flex: none; }
  .legend-pct { color: var(--aegis-text-muted); font-weight: 500; }
  @media (max-width: 620px) {
    .card-grid { flex-direction: column; align-items: flex-start; }
    .card-chart { align-self: center; }
  }
  details.findings {
    width: 100%; max-width: 760px; background: var(--aegis-surface); border: 1px solid var(--aegis-border);
    border-radius: 4px; padding: 14px 18px;
  }
  details.findings summary {
    cursor: pointer; font-weight: 600; color: var(--aegis-text);
    font-family: "JetBrains Mono", monospace; font-size: 13px;
  }
  /* min-width keeps the fixed-vocabulary columns (Severity, Region...) from
     ever being squeezed below their content width — on a narrow card the
     table scrolls horizontally instead of compressing every column. */
  .table-scroll { max-height: 70vh; overflow: auto; margin-top: 14px; }
  table { width: 100%; min-width: 900px; border-collapse: collapse; font-size: 12.5px; table-layout: fixed; }
  th, td {
    text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--aegis-border);
    vertical-align: top; overflow-wrap: anywhere;
  }
  /* Status/Severity/Check/Region are short, fixed-vocabulary values — read as data. */
  th.col-fixed, td.col-fixed { white-space: nowrap; }
  td.col-fixed { font-family: "JetBrains Mono", monospace; font-size: 11.5px; }
  /* The remediation column is the action the reader takes, not a fact about the
     account — give it the brand accent so it reads as "do this", not more data. */
  td.col-fix { color: var(--aegis-accent-soft); }
  th {
    font-family: "JetBrains Mono", monospace; font-size: 10.5px; font-weight: 600;
    letter-spacing: 0.05em; text-transform: uppercase; color: var(--aegis-text-muted);
    position: sticky; top: 0; background: var(--aegis-surface);
  }
  footer {
    font-family: "JetBrains Mono", monospace; font-size: 11.5px; color: #5c7472;
    text-align: center; display: flex; align-items: center; justify-content: center;
    flex-wrap: wrap; gap: 6px;
  }
  footer a { color: var(--aegis-accent-soft); text-decoration: none; }
  footer a:hover { text-decoration: underline; }
  footer code {
    background: var(--aegis-surface-2); border: 1px solid var(--aegis-border);
    border-radius: 4px; padding: 1px 6px; color: var(--aegis-text);
  }

  /* Exporting to PDF (Cmd/Ctrl+P) must not depend on "print background graphics"
     being enabled, or light text on the default white page becomes unreadable.
     So print gets its own light theme instead of reusing the dark one as-is. */
  @media print {
    @page { size: A4; margin: 14mm; }
    :root {
      --aegis-bg: #ffffff;
      --aegis-surface: #f6f7f7;
      --aegis-surface-2: #ffffff;
      --aegis-border: #d7dcdc;
      --aegis-text: #10161a;
      --aegis-text-muted: #556467;
    }
    * {
      -webkit-print-color-adjust: exact; print-color-adjust: exact; color-adjust: exact;
    }
    body { padding: 0; min-height: auto; }
    .no-print { display: none !important; }
    .card, details.findings { max-width: 100%; }
    /* A printed page can't scroll — let the table shrink to the page width
       instead of forcing the horizontal scrollbar's min-width on paper. */
    table { min-width: 0; font-size: 10.5px; }
    /* ...and a shrunk fixed-vocabulary column (e.g. a 14-char region code)
       must wrap instead of overflowing nowrap into the next column. */
    td.col-fixed { white-space: normal; }
    .card { box-shadow: none; break-inside: avoid; page-break-inside: avoid; }
    .summary-line { color: var(--aegis-text); }
    td.col-fix { color: var(--aegis-accent-strong); }
    footer { color: var(--aegis-text-muted); }
    footer a { color: var(--aegis-accent-strong); }
    footer code { color: var(--aegis-text); }
    .table-scroll { max-height: none; overflow: visible; }
    thead { display: table-header-group; }
    tr { break-inside: avoid; page-break-inside: avoid; }
    .donut-total { fill: #10161a !important; }
    .donut-label { fill: #556467 !important; }
  }
"""

_MARK_SVG = """<svg viewBox="0 0 40 40" width="{size}" height="{size}" xmlns="http://www.w3.org/2000/svg">
  <polygon points="20,3 34.7,11.5 34.7,28.5 20,37 5.3,28.5 5.3,11.5" fill="url(#aegisMark{size})" />
  <defs>
    <linearGradient id="aegisMark{size}" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#9df2e2" />
      <stop offset="1" stop-color="#14b8a6" />
    </linearGradient>
  </defs>
</svg>"""


def _donut_svg(failed: Counter[Severity]) -> str:
    """A findings-by-severity donut, hand-drawn with stroke-dasharray — no chart library."""
    total = sum(failed.values())
    radius, stroke_width, size = 54, 16, 140
    center = size / 2
    circumference = 2 * math.pi * radius
    display_font = "'Unbounded', sans-serif"
    label_font = "'JetBrains Mono', monospace"

    if not total:
        ring = (
            f'<circle cx="{center}" cy="{center}" r="{radius}" fill="none" '
            f'stroke="{GRADE_COLORS["A"]}" stroke-width="{stroke_width}" />'
        )
    else:
        offset = 0.0
        segments = []
        for sev in Severity:
            count = failed[sev]
            if not count:
                continue
            length = circumference * count / total
            segments.append(
                f'<circle cx="{center}" cy="{center}" r="{radius}" fill="none" '
                f'stroke="{SEVERITY_HTML_COLORS[sev]}" stroke-width="{stroke_width}" '
                f'stroke-dasharray="{length:.2f} {circumference - length:.2f}" '
                f'stroke-dashoffset="{-offset:.2f}" />'
            )
            offset += length
        ring = "".join(segments)

    return f"""<svg viewBox="0 0 {size} {size}" width="140" height="140" xmlns="http://www.w3.org/2000/svg">
  <g transform="rotate(-90 {center} {center})">{ring}</g>
  <text class="donut-total" x="{center}" y="{center - 4}" text-anchor="middle" font-size="28"
        font-weight="800" font-family="{display_font}" fill="#e7f2f0">{total}</text>
  <text class="donut-label" x="{center}" y="{center + 17}" text-anchor="middle" font-size="10"
        font-weight="600" font-family="{label_font}" letter-spacing="1" fill="#7a9492">FINDINGS</text>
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
    total_failed = sum(failed.values())
    legend_items = "".join(
        f'<div class="legend-item">'
        f'<span class="legend-dot" style="background:{SEVERITY_HTML_COLORS[sev]}"></span>'
        f"{html.escape(sev.value)} "
        f'<span class="legend-pct">{failed[sev]} ({round(100 * failed[sev] / total_failed)}%)</span></div>'
        for sev in Severity
        if failed[sev]
    )
    chart = (
        f'<div class="card-chart">{_donut_svg(failed)}<div class="legend">{legend_items}</div></div>'
        if total_failed
        else ""
    )
    mark = _MARK_SVG.format(size=28)
    footer_mark = _MARK_SVG.format(size=16)
    findings = report.visible(show_passed)
    rows = "".join(
        "<tr>"
        f'<td class="col-fixed">{html.escape(f.status.value)}</td>'
        f'<td class="col-fixed">{html.escape(f.severity.value)}</td>'
        f'<td class="col-fixed">{html.escape(f.check_id)}</td>'
        f'<td class="col-fixed">{html.escape(f.region)}</td>'
        f"<td>{html.escape(scrub(f.resource))}</td>"
        f"<td>{html.escape(scrub(f.details))}</td>"
        f'<td class="col-fix">{html.escape(f.recommendation)}</td>'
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
            <col style="width:7%"><col style="width:9%"><col style="width:9%">
            <col style="width:11%"><col style="width:16%"><col style="width:21%">
            <col style="width:27%">
          </colgroup>
          <thead><tr>
          <th class="col-fixed">Status</th><th class="col-fixed">Severity</th>
          <th class="col-fixed">Check</th><th class="col-fixed">Region</th>
          <th>Resource</th><th>Details</th><th>How to fix</th></tr></thead>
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
{_FONT_LINK}
<style>{style}</style>
</head>
<body>
  <div class="toolbar no-print">
    <button class="btn-export" type="button" onclick="window.print()">Export PDF</button>
  </div>
  <div class="card">
    <div class="wordmark">{mark}<span>Aegis</span></div>
    <div class="card-grid">
      <div class="card-info">
        <div class="eyebrow">AWS SECURITY SCORE</div>
        <div class="score-row">
          <div class="score-value">{score.value}</div>
          <div class="score-max">/100</div>
          <div class="grade-badge">{html.escape(score.grade)}</div>
        </div>
        <div class="meta">{meta}</div>
        {score_detail}
        <div class="summary-line">{html.escape(report.summary())}</div>
      </div>
      {chart}
    </div>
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
