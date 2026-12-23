from aegisaws.models import Finding, Severity, Status
from aegisaws.reporter import Report, render_html
from tests.helpers import ACCOUNT_ID


def finding(check_id, severity, status, resource="res"):
    return Finding(check_id, "title", "svc", severity, status, resource, "global", "details", "fix it")


def test_score_is_100_with_no_findings():
    score = Report(ACCOUNT_ID, ["us-east-1"], []).score()
    assert (score.value, score.grade, score.verified, score.total) == (100, "A", 0, 0)


def test_score_is_100_when_everything_passes():
    findings = [
        finding("IAM-001", Severity.CRITICAL, Status.PASS),
        finding("LOG-001", Severity.HIGH, Status.PASS),
    ]
    score = Report(ACCOUNT_ID, ["us-east-1"], findings).score()
    assert (score.value, score.grade) == (100, "A")


def test_score_weighs_checks_not_resources():
    # S3-001 fails for two buckets but is still a single check for scoring purposes.
    findings = [
        finding("S3-001", Severity.CRITICAL, Status.FAIL, "bucket-a"),
        finding("S3-001", Severity.CRITICAL, Status.FAIL, "bucket-b"),
        finding("LOG-001", Severity.HIGH, Status.PASS),
    ]
    score = Report(ACCOUNT_ID, ["us-east-1"], findings).score()
    # possible = 10 (CRITICAL) + 5 (HIGH) = 15; earned = 5 (only LOG-001 passed) -> 33%
    assert score.value == 33
    assert score.grade == "F"
    assert score.verified == 2
    assert score.total == 2


def test_warn_only_checks_are_excluded_but_counted():
    findings = [
        finding("IAM-001", Severity.CRITICAL, Status.FAIL),
        finding("LOG-001", Severity.HIGH, Status.WARN),
    ]
    score = Report(ACCOUNT_ID, ["us-east-1"], findings).score()
    assert score.value == 0  # the only verifiable check (IAM-001) failed
    assert score.verified == 1
    assert score.total == 2


def test_a_check_counts_as_failed_if_any_resource_fails_even_with_a_warn_sibling():
    findings = [
        finding("S3-001", Severity.CRITICAL, Status.FAIL, "bucket-a"),
        finding("S3-001", Severity.CRITICAL, Status.WARN, "bucket-b"),
    ]
    score = Report(ACCOUNT_ID, ["us-east-1"], findings).score()
    assert score.value == 0
    assert score.verified == 1


def test_html_redacts_account_id_by_default():
    report = Report(ACCOUNT_ID, ["us-east-1"], [finding("IAM-001", Severity.CRITICAL, Status.PASS)])
    rendered = render_html(report)
    assert ACCOUNT_ID not in rendered
    assert ACCOUNT_ID[-4:] in rendered


def test_html_redacts_account_id_inside_resource_and_details():
    report = Report(
        ACCOUNT_ID,
        ["us-east-1"],
        [
            finding(
                "LOG-001",
                Severity.HIGH,
                Status.FAIL,
                resource=f"account/{ACCOUNT_ID}",
            )
        ],
    )
    rendered = render_html(report)
    assert ACCOUNT_ID not in rendered
    assert ACCOUNT_ID[-4:] in rendered  # redacted, but still traceable by its tail


def test_html_can_show_full_account_id():
    report = Report(ACCOUNT_ID, ["us-east-1"], [finding("IAM-001", Severity.CRITICAL, Status.PASS)])
    rendered = render_html(report, show_account_id=True)
    assert ACCOUNT_ID in rendered


def test_html_escapes_resource_names():
    report = Report(
        ACCOUNT_ID,
        ["us-east-1"],
        [finding("IAM-001", Severity.CRITICAL, Status.FAIL, resource="<script>alert(1)</script>")],
    )
    rendered = render_html(report)
    assert "<script>alert(1)</script>" not in rendered
    assert "&lt;script&gt;" in rendered


def test_html_shows_score_and_grade():
    report = Report(ACCOUNT_ID, ["us-east-1"], [finding("IAM-001", Severity.CRITICAL, Status.PASS)])
    rendered = render_html(report)
    assert ">100<" in rendered
    assert ">A<" in rendered


def test_html_summarizes_many_regions_instead_of_listing_them():
    regions = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1"]
    report = Report(ACCOUNT_ID, regions, [finding("IAM-001", Severity.CRITICAL, Status.PASS)])
    rendered = render_html(report)
    assert "5 regions scanned" in rendered
    assert "us-east-1" not in rendered


def test_html_lists_a_few_regions_directly():
    report = Report(
        ACCOUNT_ID, ["us-east-1", "eu-west-1"], [finding("IAM-001", Severity.CRITICAL, Status.PASS)]
    )
    rendered = render_html(report)
    assert "regions: us-east-1, eu-west-1" in rendered


def test_html_flags_incomplete_scores():
    findings = [
        finding("IAM-001", Severity.CRITICAL, Status.PASS),
        finding("LOG-001", Severity.HIGH, Status.WARN),
    ]
    report = Report(ACCOUNT_ID, ["us-east-1"], findings)
    rendered = render_html(report)
    assert "1/2 checks verified" in rendered


def test_html_hides_the_verified_caveat_when_the_score_is_complete():
    report = Report(ACCOUNT_ID, ["us-east-1"], [finding("IAM-001", Severity.CRITICAL, Status.PASS)])
    rendered = render_html(report)
    assert "checks verified" not in rendered


def test_html_shows_how_to_fix_each_failed_finding():
    report = Report(ACCOUNT_ID, ["us-east-1"], [finding("IAM-001", Severity.CRITICAL, Status.FAIL)])
    rendered = render_html(report)
    assert "fix it" in rendered


def test_html_fills_how_to_fix_on_every_row_including_passed_ones():
    findings = [
        finding("IAM-001", Severity.CRITICAL, Status.PASS, "bucket-a"),
        finding("IAM-001", Severity.CRITICAL, Status.PASS, "bucket-b"),
    ]
    report = Report(ACCOUNT_ID, ["us-east-1"], findings)
    rendered = render_html(report, show_passed=True)
    assert rendered.count("fix it") == 2
