# Threat model

## Assets

- The AWS read-only role trust policy and External ID.
- Admin session cookie and password hash.
- Findings and resource metadata.
- Audit log integrity.
- The demo’s credibility: synthetic data must not be mistaken for a real account.

## Actors

- **Reviewer:** clicks the demo, no AWS account.
- **Admin:** connects a sandbox role, runs scans, triages findings.
- **Attacker:** tries to take over the app, escalate the AWS role, or tamper with findings.

## Threats and mitigations

| Threat | Impact | Mitigation |
|---|---|---|
| Credential stuffing / password guessing | Account takeover | Argon2 hashing, generic login errors, rate limiting (next), strong admin password |
| Session theft | Admin actions as victim | HttpOnly cookie, SameSite=Lax, Secure + HSTS in production, short session lifetime (next) |
| CSRF | Unwanted scan/status/account changes | Per-session CSRF token on every POST, SameSite=Lax |
| XSS | Session theft, UI manipulation | Jinja autoescape, no user HTML, CSP, `X-Content-Type-Options` |
| SQL injection | Data disclosure/tampering | SQLAlchemy parameterised queries |
| IDOR | Access to another tenant’s findings | Single-tenant MVP; add `tenant_id`/ownership checks before multi-tenant |
| SSRF | Internal network access | No user-supplied URL fetching in the MVP; AWS scanner calls fixed AWS APIs |
| Confused deputy | Another account assumes the scanner role | `sts:ExternalId` condition + trusted principal ARN |
| Over-privileged role | Read/write beyond posture checks | Read-only role, `SecurityAudit`, explicit read actions, no write actions |
| Secret leakage | AWS or app compromise | No AWS keys stored; `.env` gitignored; Secrets Manager/SSM in production |
| Audit tampering | Lost accountability | Append-only app behavior; future hash chain / WORM storage |
| Dependency compromise | RCE/data theft | Lockfile, pip-audit, CodeQL, Trivy, Dependabot |
| Demo mistaken for real data | Reputational/ethical issue | Prominent demo banner, synthetic ARNs, README disclaimer |

## Residual risks

- No MFA on the PostureLens login yet.
- No rate limiting yet.
- Single admin role; no viewer role in the UI yet.
- SQLite is used for local demos; production should use Postgres with a restricted DB user.
- The AWS scanner is implemented but has not been validated against a live sandbox in CI.
- No automated remediation; findings are read-only by design.

## Out of scope

- Multi-tenant SaaS isolation.
- Real-time scanning or agents.
- Write access to AWS.
- Compliance certification or full CIS/NIST coverage.
