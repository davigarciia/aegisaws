import io
import json

import pytest
from rich.console import Console

from aegisaws.cli import exit_code, main, parse_regions
from aegisaws.models import Finding, Severity, Status
from aegisaws.reporter import Report, print_table, render_markdown
from tests.helpers import ACCOUNT_ID, deny


def finding(severity=Severity.HIGH, status=Status.FAIL, resource="res"):
    return Finding("X-001", "title", "svc", severity, status, resource, "global", "details", "fix it")


def test_json_output(session, capsys):
    assert main(["--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["account_id"] == ACCOUNT_ID
    assert data["regions"] == ["us-east-1"]
    assert {f["check_id"] for f in data["findings"]} >= {
        "IAM-001",
        "NET-001",
        "NET-002",
        "LOG-001",
        "BAK-001",
    }
    assert sum(data["summary"]["by_status"].values()) == len(data["findings"])


def test_fail_on_controls_exit_code(session, capsys):
    # The empty mock account has no root MFA (CRITICAL).
    assert main(["--fail-on", "critical"]) == 1
    assert main(["--fail-on", "none"]) == 0


def test_all_regions(session, capsys):
    main(["--regions", "all", "--format", "json"])
    regions = json.loads(capsys.readouterr().out)["regions"]
    assert {"us-east-1", "eu-west-1"} <= set(regions)


def test_missing_region_is_an_error(session, monkeypatch, capsys):
    monkeypatch.delenv("AWS_DEFAULT_REGION")
    assert main([]) == 2
    assert "region" in capsys.readouterr().err


def test_missing_credentials_is_an_error(monkeypatch, capsys):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(name)
    assert main([]) == 2
    assert "credentials" in capsys.readouterr().err


def test_unknown_profile_is_an_error(capsys):
    assert main(["--profile", "missing"]) == 2


def test_partial_audit_is_announced(session, monkeypatch, capsys):
    deny(monkeypatch, "ListUsers")
    main(["--format", "json"])
    captured = capsys.readouterr()
    json.loads(captured.out)
    assert "audit is partial" in captured.err


def test_parse_regions():
    assert parse_regions(["us-east-1,sa-east-1", "us-east-1", "eu-west-1"]) == [
        "us-east-1",
        "sa-east-1",
        "eu-west-1",
    ]
    assert parse_regions(None) == []


@pytest.mark.parametrize(
    ("severity", "status", "fail_on", "expected"),
    [
        (Severity.HIGH, Status.FAIL, "high", 1),
        (Severity.CRITICAL, Status.FAIL, "high", 1),
        (Severity.MEDIUM, Status.FAIL, "high", 0),
        (Severity.CRITICAL, Status.WARN, "low", 0),
        (Severity.CRITICAL, Status.PASS, "low", 0),
        (Severity.CRITICAL, Status.FAIL, "none", 0),
    ],
)
def test_exit_code(severity, status, fail_on, expected):
    assert exit_code([finding(severity, status)], fail_on) == expected


def test_reports_handle_special_characters_and_hide_passed():
    report = Report(ACCOUNT_ID, ["us-east-1"], [finding(resource="a|[red]b"), finding(status=Status.PASS)])
    console = Console(file=io.StringIO(), width=200)
    print_table(report, console)

    assert "a|[red]b" in console.file.getvalue()
    markdown = render_markdown(report)
    assert "a\\|[red]b" in markdown
    assert "| PASS |" not in markdown
    assert "| PASS |" in render_markdown(report, show_passed=True)
