# Architecture

## Components

```mermaid
flowchart LR
    user["Admin / reviewer"] -->|"HTTPS + session cookie"| web["FastAPI app<br/>Jinja UI + JSON routes"]
    web --> db[("PostgreSQL<br/>or SQLite")]
    web --> service["Scan service"]
    service --> demo["DemoScanner"]
    service -.-> aws["AwsScanner<br/>milestone 3"]
    aws -.->|"sts:AssumeRole<br/>ExternalId"| role["Read-only IAM role"]
    role -.-> api["AWS read APIs"]
```

## Request flow

1. The browser sends a session cookie.
2. `SessionMiddleware` verifies the signed cookie.
3. `require_user` loads the user from the database.
4. State-changing forms include a CSRF token from the session.
5. The router writes the change and an audit entry.
6. Jinja renders the page; autoescaping and CSP reduce XSS risk.

## Scan flow

1. `POST /scans/demo` requires an admin session and a valid CSRF token.
2. The scan service creates a `Scan` row with status `running`.
3. The scanner returns `FindingResult` objects.
4. The service upserts by `(account_id, check_id, resource)`:
   - new finding → insert;
   - existing finding → update last seen and evidence;
   - missing finding → mark resolved (unless false positive).
5. The scan is marked `completed` with a finding count.
6. An audit entry records who ran the scan.

## Trust boundaries

| Boundary | Concern | Control |
|---|---|---|
| Browser → app | Session theft, CSRF, XSS | Signed HttpOnly cookie, SameSite=Lax, CSRF token, autoescape, CSP |
| App → database | SQL injection, data exposure | SQLAlchemy parameterised queries, least-privilege DB user in production |
| App → AWS | Over-privilege, confused deputy | Read-only role, ExternalId condition, no stored keys |
| Reviewer → demo | Accidental real-account use | Demo mode, synthetic data, explicit UI banner |
| CI → images | Supply-chain risk | pip-audit, CodeQL, Trivy (next), pinned lockfile |

## Data model

```mermaid
erDiagram
    USERS ||--o{ AUDIT_LOG : writes
    ACCOUNTS ||--o{ SCANS : has
    SCANS ||--o{ FINDINGS : produces
    ACCOUNTS ||--o{ FINDINGS : owns
```

- `users`: id, email, password_hash, role, created_at.
- `accounts`: id, name, aws_account_id, role_arn, external_id, mode.
- `scans`: id, account_id, mode, status, started_at, finished_at, finding_count.
- `findings`: id, scan_id, account_id, check_id, title, severity, resource, status,
  first_seen, last_seen, resolved_at, metadata_json.
- `audit_log`: id, user_id, action, entity, entity_id, detail, created_at.

## Deployment modes

### Local demo

- SQLite file in the repo root.
- No AWS calls.
- One process: `uv run uvicorn app.main:app`.

### Docker Compose

- Postgres 15 on host port 5434.
- App on port 8080.
- Demo data seeded on first start.

### Production-style (later)

- App on Fly.io/Render or ECS Fargate.
- Postgres on Neon/RDS.
- Secrets in the platform secret store or AWS Secrets Manager.
- `SECURE_COOKIES=true` behind HTTPS.
- Read-only AWS role in a sandbox account.
- No long-lived AWS keys.

## Why server-rendered Jinja instead of React

- Zero Node build, small disk footprint, fast start.
- Same-origin forms simplify CSRF and cookies.
- The security value is in the scanner and IAM design, not the frontend framework.
- A React/Vite frontend can be added later against the same routes.
