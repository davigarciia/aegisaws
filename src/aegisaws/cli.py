import argparse

from botocore.exceptions import NoRegionError
from rich.console import Console

from aegisaws import __version__
from aegisaws.checks import run_all_checks
from aegisaws.models import AWS_ERRORS, Finding, Severity, Status
from aegisaws.reporter import Report, print_table, render_html, render_json, render_markdown
from aegisaws.session import create_aws_session, get_account_id, get_enabled_regions

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Read-only audit of essential AWS security controls.",
        epilog="Exit codes: 0 = ok, 1 = failures at or above --fail-on, 2 = the audit could not run.",
    )
    parser.add_argument("--profile", help="AWS profile (default: standard AWS credential chain)")
    parser.add_argument(
        "--regions",
        nargs="+",
        metavar="REGION",
        help="regions separated by space or comma, or 'all' (default: the region of the profile)",
    )
    parser.add_argument(
        "--format", choices=["table", "json", "md", "html"], default="table", help="output format"
    )
    parser.add_argument(
        "--fail-on",
        type=str.lower,
        choices=[severity.value.lower() for severity in Severity] + ["none"],
        default="none",
        help="exit with code 1 if a check of this severity or higher fails (default: none)",
    )
    parser.add_argument(
        "--show-passed", action="store_true", help="also list passed checks in table/md (json always does)"
    )
    parser.add_argument(
        "--show-account-id",
        action="store_true",
        help="show the full account ID in --format html (default: redacted, safe to share)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def parse_regions(values: list[str] | None) -> list[str]:
    names = (name.strip() for value in values or [] for name in value.split(","))
    return list(dict.fromkeys(name for name in names if name))


def exit_code(findings: list[Finding], fail_on: str) -> int:
    if fail_on == "none":
        return EXIT_OK
    threshold = Severity(fail_on.upper()).rank
    failed = any(f.status == Status.FAIL and f.severity.rank <= threshold for f in findings)
    return EXIT_FINDINGS if failed else EXIT_OK


def audit(profile: str | None, regions: list[str]) -> Report:
    scan_all = "all" in regions
    session = create_aws_session(profile, regions[0] if regions and not scan_all else None)
    if scan_all and not session.region_name:
        # Any region can list the others.
        session = create_aws_session(profile, "us-east-1")
    if not session.region_name:
        raise NoRegionError()

    account_id = get_account_id(session)
    if scan_all:
        regions = get_enabled_regions(session)
    elif not regions:
        regions = [session.region_name]
    return Report(account_id, regions, run_all_checks(session, account_id, regions))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    stderr = Console(stderr=True)

    try:
        with stderr.status("Auditing AWS account..."):
            report = audit(args.profile, parse_regions(args.regions))
    except AWS_ERRORS as exc:
        stderr.print(f"Error: {exc}", style="red", markup=False)
        return EXIT_ERROR

    if args.format == "json":
        print(render_json(report))
    elif args.format == "md":
        print(render_markdown(report, args.show_passed))
    elif args.format == "html":
        print(render_html(report, args.show_passed, args.show_account_id))
    else:
        print_table(report, Console(), args.show_passed)

    if inconclusive := report.count(Status.WARN):
        stderr.print(
            f"Warning: {inconclusive} check(s) could not be completed; the audit is partial.", style="yellow"
        )
    return exit_code(report.findings, args.fail_on)
