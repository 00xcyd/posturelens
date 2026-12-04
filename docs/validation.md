# Live validation and remediation

**Date:** 2026-12-04

**Scope:** read-only scan of a non-production AWS account using the `ftc-labs` lab identity and
the `PostureLensReadOnly` role (same-account role assumption), followed by remediation.

**Trust path:** the app assumed the role with `sts:AssumeRole` and an `ExternalId`. No AWS
access keys were stored in the app.

## Before remediation

The scan completed with **4 findings**:

| Severity | Check | Finding |
|---|---|---|
| Critical | `sg_open_22` | An orphaned test security group allowed SSH from `0.0.0.0/0` |
| High | `cloudtrail_missing_or_incomplete` | No multi-region trail with log-file validation |
| Info | `guardduty_unavailable` | Free-plan subscription limitation |
| Info | `securityhub_unavailable` | Free-plan subscription limitation |

The SSH group had no EC2 instances attached.

## Remediation

- Revoked the `0.0.0.0/0:22` ingress rule. Zero public SSH rules remain.
- Created a multi-region CloudTrail trail with log-file validation.
- Delivered logs to a private S3 bucket with Block Public Access, versioning, and SSE.
- Confirmed `IsLogging: true`.

## After remediation

The rescan completed with **2 findings** — both informational free-plan limits. The scan
history is:

| Scan | Findings | Meaning |
|---:|---:|---|
| 3 | 4 | Before remediation |
| 4 | 3 | SSH fixed; CloudTrail still misdetected |
| 5 | 2 | SSH and CloudTrail resolved |

## Bug found by live validation

`cloudtrail.describe_trails()` returns the key **`trailList`** (lowercase), not `TrailList`.
The scanner and its mock both used the wrong key, so a real trail was never recognized. The
unit test passed because it encoded the same mistake.

Fixed in `app/scanner/aws.py`; added `test_multiregion_validated_cloudtrail_is_clean` so a
healthy trail cannot regress. This is the value of running the scanner against a real account
instead of only mocked clients.

## What this proves

- STS assume-role with an ExternalId works.
- The assumed account ID is verified before checks run.
- The role is read-only; the scan completed without write permissions.
- `SubscriptionRequiredException` becomes an **info** finding, not a crash.
- A failed scan is recorded instead of taking down the request.
- The web UI **Run scan** path works end to end.
- Findings transition to **resolved** when the underlying issue is fixed.

## Cleanup

The read-only role and CloudTrail trail are kept for the demo. To remove them:

```bash
cd ~/Projects/posturelens/terraform/cloudtrail
terraform destroy -var="bucket_suffix=<value from .aws-validation.env>"

cd ~/Projects/posturelens/terraform/read_only_role
terraform destroy \
  -var="trusted_principal_arn=arn:aws:iam::<account>:user/ftc-labs" \
  -var="external_id=<value from .aws-validation.env>" \
  -var="scanner_user_name=ftc-labs"
```

Empty the CloudTrail bucket before destroying it. Do not commit `.aws-validation.env`.
