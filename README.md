# PostureLens

A small AWS security posture dashboard built as a portfolio project: FastAPI, PostgreSQL,
server-rendered UI, a synthetic demo scanner, and a read-only AWS role for real scans.

> **Status:** Demo mode + live read-only scan; the critical SSH and high CloudTrail findings
> were remediated and verified. See [`docs/validation.md`](docs/validation.md). Do not point
> this at production AWS accounts.

## What it does

- Shows findings by severity, status, and resource.
- Runs a demo scan with seven realistic AWS findings.
- Simulates remediation: run the “after fixes” scan and the public S3 bucket plus the
  SSH-open security group are marked **resolved**.
- Tracks finding status: open, acknowledged, resolved, false positive.
- Writes logins, scans, and status changes to an audit log.
- Stores only a read-only role ARN and External ID for a connected account — no AWS keys.

## Screens

- **Dashboard** — total, open, critical/high, resolved, severity bars, recent findings.
- **Findings** — search and filter by severity/status.
- **Finding detail** — resource, evidence, remediation, status update.
- **Scans** — demo scan, “after fixes” scan, history.
- **Accounts** — read-only role connection and External ID.
- **Audit** — recent security-relevant actions.

## Demo

[Watch the 29-second silent walkthrough](docs/demo.mp4): demo scan, finding detail, “after
fixes” rescan, resolved findings, and the audit trail. The narration script is in
[`docs/demo-script.md`](docs/demo-script.md).

## Quick start (SQLite, no Docker)

```bash
cp .env.example .env
# Set SECRET_KEY and ADMIN_PASSWORD in .env
uv sync
uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8080
```

Open <http://127.0.0.1:8080> and sign in with the `ADMIN_EMAIL` / `ADMIN_PASSWORD`
from `.env`.

The first startup creates the admin user, the demo account, and one demo scan.

## Docker Compose (PostgreSQL)

```bash
docker compose up --build
```

Open <http://127.0.0.1:8080>. The app uses Postgres on port `5434` on the host and `5432`
inside the Compose network.

## Demo flow

1. Sign in.
2. Dashboard shows seven findings, including a critical public S3 bucket and a high
   SSH-open security group.
3. Open the S3 finding and read the remediation.
4. Go to **Scans** → **Run scan after fixes**.
5. Return to the dashboard: the two fixed findings are now **resolved**.
6. Open **Audit** to show the login, scan, and status-change trail.

A 2-minute recording script is in [`docs/demo-script.md`](docs/demo-script.md).

## Architecture

```mermaid
flowchart LR
    reviewer["Reviewer"] -->|HTTPS| web["FastAPI + Jinja UI"]
    web --> db[("PostgreSQL / SQLite")]
    web --> service["Scan service"]
    service --> demo["DemoScanner<br/>synthetic findings"]
    service -.-> aws["AwsScanner<br/>milestone 3"]
    aws -.->|"AssumeRole + ExternalId"| role["Read-only IAM role"]
    role -.-> apis["AWS read APIs<br/>S3, EC2, IAM, RDS, CloudTrail"]
```

More detail: [`docs/architecture.md`](docs/architecture.md).

## Security controls in the MVP

- Argon2 password hashing.
- Signed, HttpOnly session cookie; `SameSite=Lax`; `Secure` and HSTS in production.
- CSRF token on every state-changing form.
- Jinja autoescaping and a restrictive Content Security Policy.
- Parameterised SQLAlchemy queries.
- Role checks for admin-only actions.
- Audit log for login, scan, and finding status changes.
- No AWS credentials stored; only a role ARN and External ID.
- `.env` is git-ignored.

See [`docs/threat-model.md`](docs/threat-model.md) for the threat model and residual risks.

## Real AWS scans

The scanner implements read-only checks for:

- S3 public bucket policy and Block Public Access.
- Security groups open to the internet on 22, 3389, 3306, or 5432.
- IAM console users without MFA.
- Active IAM access keys older than 90 days.
- EBS and RDS encryption.
- CloudTrail multi-region and log-file validation.
- Root MFA and root access keys.
- GuardDuty and Security Hub status; subscription gaps become **info** findings, not crashes.

The app assumes the configured role with `sts:AssumeRole`, verifies the assumed account ID
matches the account you saved, and never stores AWS keys. A failed assume-role or permission
error is recorded on the scan instead of crashing the request.

### Local credentials

The web server must not block on an interactive MFA prompt. Use a dedicated, non-interactive
AWS profile that can assume the read-only role:

```bash
export AWS_PROFILE=posturelens-scanner
export AWS_REGION=us-east-1
uv run uvicorn app.main:app --reload --port 8080
```

You can also set `AWS_PROFILE` and `AWS_REGION` in `.env`.

A profile with `mfa_serial` is rejected with a clear error. Use temporary credentials
(`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`) or a dedicated scanner
principal instead. Do not use root credentials.

### Terraform role

The Terraform in [`terraform/read_only_role`](terraform/read_only_role) creates:

- an IAM role trusted by your scanner principal,
- an `sts:ExternalId` condition,
- the AWS-managed `SecurityAudit` policy,
- explicit read-only actions for S3, EC2, IAM, RDS, CloudTrail, GuardDuty, and Security Hub.

Apply it only in a dedicated sandbox account:

```bash
cd terraform/read_only_role
terraform init
terraform apply \
  -var="trusted_principal_arn=arn:aws:iam::<scanner-account>:role/<scanner-role>" \
  -var="external_id=<same value you paste into PostureLens>"
```

Then add the account in PostureLens and click **Run scan** on the Scans page.

## Project structure

```text
app/
  main.py            app wiring, middleware, health check
  config.py          settings
  db.py              async SQLAlchemy engine/session
  models.py          users, accounts, scans, findings, audit log
  security.py        Argon2, CSRF, auth dependencies
  scanner/           Scanner interface + DemoScanner
  services/scans.py  scan upsert + resolve-missing logic
  routers/           auth, dashboard, findings, scans, accounts, audit
  templates/         Jinja pages
  static/app.css     dashboard styling
tests/               scanner, scan service, auth/CSRF, password tests
terraform/           read-only role
docs/                architecture, demo script, threat model
```

## Roadmap

- [x] MVP: auth, demo scan, findings, scans, accounts, audit, tests.
- [x] Real AWS scanner implementation: STS assume role, S3, security groups, IAM, EBS/RDS,
  CloudTrail, root, GuardDuty/Security Hub.
- [x] Validate the scanner against a real sandbox account. See
  [`docs/validation.md`](docs/validation.md).
- [x] Remediate the live critical/high findings and confirm they resolve: SSH revoked,
  CloudTrail baseline enabled, rescan shows 2 info-only findings.
- [x] CodeQL and Dependabot.
- [ ] Trivy image scan.
- [ ] Deployment: Fly.io/Render + Neon, or ECS Fargate with teardown.
- [ ] Demo video + blog post.

## Disclaimer

PostureLens is a learning project, not a production CSPM. Use synthetic data or a dedicated
sandbox AWS account. Never connect it to a production account or store real credentials.
