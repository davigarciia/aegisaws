# Aegis

🇺🇸 English · 🇧🇷 [Português](README.pt-BR.md)

Open source command-line tool that audits the essential security controls of an AWS account. It is **read-only**: it never changes anything in the account.

```text
$ aegis --fail-on high
AWS account 123456789012 | regions: us-east-1
┌────────┬──────────┬─────────┬───────────┬────────────────────────────────┬────────────────────────────────┐
│ Status │ Severity │ Check   │ Region    │ Resource                       │ Details                        │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ CRITICAL │ IAM-001 │ global    │ arn:aws:iam::123456789012:root │ Root account does not have MFA │
│        │          │         │           │                                │ enabled.                       │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ CRITICAL │ NET-001 │ us-east-1 │ sg-1039a4c46413b730e (bastion) │ Open to the internet on: 22    │
│        │          │         │           │                                │ (SSH).                         │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ CRITICAL │ S3-001  │ global    │ arn:aws:s3:::acme-site         │ Settings not enabled:          │
│        │          │         │           │                                │ BlockPublicAcls,               │
│        │          │         │           │                                │ BlockPublicPolicy,             │
│        │          │         │           │                                │ IgnorePublicAcls,              │
│        │          │         │           │                                │ RestrictPublicBuckets.         │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ HIGH     │ IAM-004 │ global    │ arn:aws:iam::123456789012:poli │ Policy allows Action '*' on    │
│        │          │         │           │ cy/legacy-admin                │ Resource '*'.                  │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ HIGH     │ LOG-001 │ us-east-1 │ account/123456789012           │ No active trail covers this    │
│        │          │         │           │                                │ region.                        │
├────────┼──────────┼─────────┼───────────┼────────────────────────────────┼────────────────────────────────┤
│ FAIL   │ MEDIUM   │ S3-002  │ global    │ arn:aws:s3:::acme-site         │ Bucket has no default          │
│        │          │         │           │                                │ encryption configured.         │
└────────┴──────────┴─────────┴───────────┴────────────────────────────────┴────────────────────────────────┘
Recommendations:
  IAM-001: Enable hardware or virtual MFA on the AWS root account immediately.
  NET-001: Restrict SSH/RDP to trusted CIDRs, or use SSM Session Manager and remove the rule.
  S3-001: Enable all four S3 Block Public Access settings unless public hosting is strictly intentional.
  IAM-004: Replace the wildcard statement with only the actions and resources the workload needs.
  LOG-001: Enable a multi-region CloudTrail trail with log file validation.
  S3-002: Configure default encryption (SSE-S3 or SSE-KMS) on the bucket.
Summary: 6 FAIL, 0 WARN, 7 PASS
Score: 38/100 (grade F)
```

## Sample output

The block above is illustrative. Here's an actual scan — account number and access key swapped for safe placeholders, everything else (score, grade, findings) exactly as returned by this version:

<img src="examples/terminal.svg" width="760" alt="aegis --fail-on high, real terminal output">

`aegis --format html` turns the same result into a shareable card:

<img src="examples/score-card.png" width="620" alt="Aegis HTML score card with a security score, grade, and a findings-by-severity donut chart">

Clicking **Export PDF** on that page produces an [A4-ready PDF](examples/report.pdf) in one click — no extra setup. Download [`score-card.html`](examples/score-card.html) and open it yourself to try it live.

## Installation

Requires Python 3.11 or later.

```bash
pip install aegisaws
```

Or from source:

```bash
git clone https://github.com/davigarciia/aegisaws.git
cd aegisaws
pip install .
```

With Docker:

```bash
docker build -t aegis .
docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN aegis --regions us-east-1
```

## Usage

```bash
aegis                                        # default profile and region
aegis --profile production --regions us-east-1 sa-east-1
aegis --regions all                          # every region enabled on the account
aegis --format json > report.json
aegis --fail-on high                         # fail the pipeline on HIGH or CRITICAL findings
aegis --format html > score.html             # shareable security score card
```

| Option | Description |
| :--- | :--- |
| `--profile` | AWS profile. Without it, the standard AWS credential chain applies (environment variables, SSO, IAM Role). |
| `--regions` | Regions separated by space or comma, or `all`. Default: the region configured in the profile. |
| `--format` | `table` (default), `json`, `md`, or `html`. |
| `--fail-on` | `critical`, `high`, `medium`, `low`, or `none` (default). |
| `--show-passed` | Also list passed checks in `table` and `md`. JSON always includes them. |
| `--show-account-id` | Show the full account ID in `--format html`. Default: redacted (e.g. `••••-••••-9012`), safe to share publicly. |

### AWS credentials

Aegis doesn't invent its own way of logging in — it uses the exact same credentials the AWS CLI does. If you've never set those up on this machine:

- **Access key:** run `aws configure` and paste your Access Key ID and Secret Access Key (find these in the AWS Console under *IAM → Users → Security credentials*).
- **SSO / Identity Center:** run `aws configure sso` and follow the prompts.
- **Already working with multiple accounts?** Each one is a named *profile* in `~/.aws/credentials` / `~/.aws/config`. Pick one with `aegis --profile <name>`, the same way you'd run `aws --profile <name> ...`.

No `~/.aws` setup at all yet? Start here: [Configuring the AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/cli-chap-configure.html).

Whatever identity you end up using only needs **read** access — see [Minimum permissions](#minimum-permissions) below for the exact list.

### Security score

Every run computes a 0-100 score and a letter grade (A-F). The score weighs *checks*, not *resources*: a check counts once whether it found one non-compliant bucket or fifty, so the score reflects how many distinct controls are missing, not the size of the account. Checks that could only return `WARN` (e.g. missing permission) are excluded from the score but reported separately.

`--format html` renders the score as a single self-contained HTML file — a dark, shareable card plus the full findings table — meant to be screenshotted and posted, the same way a credit score gets shared. The account ID is redacted by default so the file is safe to share without exposing it.

Open the file in a browser and click **Export PDF** (or press Cmd/Ctrl+P) to save a print-ready, A4-formatted PDF with a light, high-contrast layout built for paper — the export button itself never appears in the PDF.

If Windows blocks `aegis.exe` (Smart App Control), use `python -m aegisaws` with the same options.

### Results and exit codes

- `PASS`: the control is satisfied.
- `FAIL`: the control is not satisfied.
- `WARN`: could not be verified, for example due to missing permissions. The audit is partial.

| Code | Meaning |
| :--- | :--- |
| `0` | Audit completed, no failures at or above `--fail-on` |
| `1` | There are failures at or above `--fail-on` |
| `2` | The audit could not run (credentials, region, or invalid arguments) |

A `WARN` does not change the exit code. In CI, check the warning printed to *stderr*.

## Checks

| ID | Checks | Severity |
| :--- | :--- | :--- |
| `IAM-001` | Root account without MFA | CRITICAL |
| `IAM-002` | Active access key created more than 90 days ago | HIGH |
| `IAM-003` | Active access key unused for more than 90 days | MEDIUM |
| `IAM-004` | Customer-managed policy with `*` in both Action and Resource | HIGH |
| `S3-001` | Bucket without full Block Public Access, combining account- and bucket-level settings | CRITICAL |
| `S3-002` | Bucket without default encryption | MEDIUM |
| `NET-001` | Security Group open to the internet on SSH (22) or RDP (3389), IPv4 or IPv6 | CRITICAL |
| `NET-002` | Security Group open to the internet on a database port (1433, 3306, 5432, 27017), IPv4 or IPv6 | CRITICAL |
| `LOG-001` | Region without an active CloudTrail trail with log file validation | HIGH |
| `BAK-001` | Public EBS or RDS snapshot, or region with EBS volumes / RDS instances with no AWS Backup plan | HIGH |

Known limits:

- `IAM-004` does not analyze inline policies.
- `BAK-001` confirms that a backup plan exists, not that it covers every resource.
- `S3-002` rarely fails, because AWS has encrypted all buckets by default since January 2023.

## Minimum permissions

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AegisReadOnly",
      "Effect": "Allow",
      "Action": [
        "backup:ListBackupPlans",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSnapshots",
        "ec2:DescribeVolumes",
        "iam:GetAccessKeyLastUsed",
        "iam:GetAccountSummary",
        "iam:GetPolicyVersion",
        "iam:ListAccessKeys",
        "iam:ListPolicies",
        "iam:ListUsers",
        "rds:DescribeDBClusterSnapshotAttributes",
        "rds:DescribeDBClusterSnapshots",
        "rds:DescribeDBInstances",
        "rds:DescribeDBSnapshotAttributes",
        "rds:DescribeDBSnapshots",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration",
        "s3:ListAllMyBuckets"
      ],
      "Resource": "*"
    }
  ]
}
```

## GitHub Actions

The example uses OIDC, with no long-lived keys. Replace the role ARN and repository URL.

```yaml
name: AWS audit

on:
  schedule:
    - cron: "0 9 * * 1"
  workflow_dispatch:

permissions:
  id-token: write
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/aegis-audit
          aws-region: us-east-1
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - run: pip install aegisaws
      - run: aegis --regions all --fail-on high
```

In public repositories, workflow logs are also public and expose the findings. Run the audit in a private repository.

## Development

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest
```

Tests simulate AWS with `moto` and never touch a real account.

## License

[Apache 2.0](LICENSE)
