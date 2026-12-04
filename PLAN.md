# PostureLens — execution plan

## Goal

Ship a portfolio-grade, read-only AWS posture dashboard that demonstrates:

- cloud security domain knowledge,
- least-privilege IAM and cross-account access,
- a real frontend,
- backend and database design,
- CI/CD and infrastructure as code,
- a clear before/after remediation demo.

## Non-goals

- A production CSPM or multi-tenant SaaS.
- Automatic remediation or write access to AWS.
- Covering every AWS service.
- A heavy React/Next build for the MVP.

## Personas

- **Reviewer / hiring manager:** wants to click through a demo and see the security thinking.
- **Admin:** connects a sandbox account, runs scans, triages findings, reads the audit log.

## MVP scope

### Done in the scaffold

- FastAPI app with Jinja UI.
- SQLite local mode and Postgres via Docker Compose.
- Login/logout, Argon2 password hashing, CSRF, session cookie.
- Dashboard, findings list/detail, scans, accounts, audit.
- Demo scanner with seven findings; “after fixes” scan resolves two.
- Tests for the scanner, scan service, auth, CSRF, and password hashing.
- Terraform read-only role with ExternalId.
- CI workflow with ruff, pytest, and pip-audit.

### Milestone 2 — real AWS scanner

- Add `boto3`.
- `AwsScanner` assumes the account role with `sts:AssumeRole` and `ExternalId`.
- Validate the connection with `sts:GetCallerIdentity` before saving an account.
- Implement three checks first:
  - S3 bucket policy status / public access block.
  - Security groups open to `0.0.0.0/0` or `::/0` on 22, 3389, 3306, 5432.
  - IAM users without MFA.
- Store scan status and errors; never log credentials.
- Tests with botocore Stubber or a fake scanner; no real AWS calls in CI.

### Milestone 3 — remaining checks

- IAM access key age.
- EBS and RDS encryption.
- CloudTrail multi-region and log-file validation.
- Root MFA and root access keys.
- GuardDuty and Security Hub status; treat `SubscriptionRequiredException` as an
  explicit “unavailable on this plan” info finding.
- Deduplicate findings by `(account, check_id, resource)`.
- Add severity/context and remediation links.

### Milestone 4 — portfolio polish

- CodeQL and Trivy in CI.
- Deploy the app to Fly.io/Render + Neon, or ECS Fargate with a teardown runbook.
- Add a demo-mode seed and a “reset demo” command.
- Record a 2-minute demo.
- Write a pattern-level blog post: “What a read-only AWS posture scanner taught me about
  least privilege.”
- Add screenshots and an architecture diagram to the README.

## Data model

- `users`: admin/viewer, password hash.
- `accounts`: name, AWS account ID, role ARN, External ID, mode.
- `scans`: account, mode, status, started/finished, finding count.
- `findings`: check, title, severity, resource, remediation, status, first/last seen, metadata.
- `audit_log`: user, action, entity, detail, timestamp.

## Security requirements

- No AWS access keys stored.
- Read-only role only; `SecurityAudit` plus explicit read actions.
- ExternalId in the trust policy.
- No user-supplied URL fetching in the MVP; the AWS scanner only calls AWS APIs.
- Session cookie: HttpOnly, SameSite=Lax, Secure in production.
- CSRF tokens on all POST forms.
- CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`.
- Rate limiting on login and scans (next).
- Audit log append-only in the app; future hash chain.
- Secrets in `.env` locally; Secrets Manager/SSM in production.
- Dependency audit and CodeQL.

## Demo script

1. Login.
2. Dashboard: seven findings, two high-impact.
3. Open the S3 finding; explain public access and remediation.
4. Scans → “Run scan after fixes.”
5. Dashboard: the S3 and SSH findings are resolved.
6. Audit: login, scan, status change.
7. Accounts: role ARN + External ID; explain no stored credentials.

## Acceptance criteria

- [x] `uv run pytest` passes.
- [x] `uv run ruff check .` passes.
- [x] Local SQLite mode starts with one command.
- [x] Docker Compose starts Postgres + app.
- [x] Demo scan populates seven findings.
- [x] “After fixes” scan resolves exactly two findings.
- [x] Audit log records login, scan, and status changes.
- [x] Real AWS scanner implementation with mocked tests.
- [x] Real AWS scanner passes against a sandbox account. See `docs/validation.md`.
- [x] Live critical/high findings remediated and rescanned: 4 → 3 → 2 findings.
- [x] CloudTrail baseline Terraform and SSH rule remediation.
- [x] CI runs CodeQL and Dependabot.
- [ ] CI runs Trivy.
- [ ] Demo video and blog post are published.

## Risks and mitigations

| Risk | Mitigation |
|---|---|
| Scope creep across AWS checks | Ship three real checks first; add the rest behind milestones |
| AWS permissions too broad | Read-only managed policy + explicit actions; review with IAM Access Analyzer |
| Real credentials leak | Never store keys; assume role per scan; redact logs |
| Free-plan service gaps | Record `SubscriptionRequiredException` as an info finding, not a crash |
| Demo depends on AWS | DemoScanner + seeded data; reviewers need no AWS account |
| Frontend build bloat | Server-rendered Jinja/HTMX; React is an optional later upgrade |
| Cost | Local + demo mode; sandbox only; budget alert; tear down |

## Time budget

- Milestone 2: 1 focused week.
- Milestone 3: 1 focused week.
- Milestone 4: 3–4 days.
- Total: ~2.5 weeks at 8–10 hours/week, or 3 weekends.
