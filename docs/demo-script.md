# Demo script — 2 minutes

Recorded walkthrough: [`demo.mp4`](demo.mp4) (silent, 29 seconds). Use this script for the
voiceover.

## Before recording

- Use a fresh database or reset the demo.
- Make sure only synthetic data is visible.
- Hide bookmarks, email, account IDs, and terminal history.
- Record at 1280×720 or 1440×900.
- Close unrelated tabs.

## Script

### 0:00–0:15 — Context

“This is PostureLens, a small AWS security posture dashboard I built to practice read-only
cloud security automation. It stores no AWS credentials; it assumes a read-only role with an
External ID.”

### 0:15–0:35 — Dashboard

- Sign in.
- Show the four metrics: total, open, critical/high, resolved.
- Point out the severity bars and the demo banner.

### 0:35–1:00 — Finding detail

- Open the **S3 bucket allows public read** finding.
- Show the resource ARN, evidence, and remediation.
- Say: “The scanner returns the evidence, not just a red badge. The fix is to enable Block
  Public Access and remove the public statement.”

### 1:00–1:25 — Fix and rescan

- Go to **Scans**.
- Click **Run scan after fixes**.
- Return to the dashboard.
- Show that the public S3 and SSH-open findings are now **resolved**.
- Say: “The scan service upserts by check and resource, and marks findings that disappear as
  resolved. That is the before/after loop.”

### 1:25–1:45 — Audit and account trust

- Open **Audit**: login, scan, status change.
- Open **Accounts**: role ARN and External ID.
- Say: “Only a role ARN and External ID are stored. The Terraform role is read-only and
  requires the External ID, so another account cannot silently assume it.”

### 1:45–2:00 — Close

“The real scanner is implemented with a read-only role and External ID. Next I’m validating it
against a sandbox account, then recording the full demo. The repo has the threat model,
Terraform, tests, and CI.”

## Interview talking points

- **Least privilege:** read-only role, `SecurityAudit` plus explicit read actions, no keys.
- **Confused deputy:** ExternalId condition in the trust policy.
- **False positives:** severity + evidence + remediation, and a status workflow.
- **Cost:** demo mode and a sandbox account; no persistent AWS resources.
- **Reliability:** upsert by check/resource; missing findings resolve.
- **Security engineering:** Argon2, CSRF, CSP, audit log, no secrets in the frontend.
