# Live sandbox validation

**Date:** 2026-12-04

**Scope:** read-only scan of a non-production AWS account using the `ftc-labs` lab identity and
the `PostureLensReadOnly` role (same-account role assumption).

**Trust path:** the app assumed the role with `sts:AssumeRole` and an `ExternalId`. No AWS
access keys were stored in the app.

**Result:** scan `completed` with **4 findings**. A second scan triggered through the web UI
also completed with the same four findings, so the path is repeatable.

## Findings

| Severity | Check | What it means | Status |
|---|---|---|---|
| Critical | `sg_open_22` | A test security group allows SSH from `0.0.0.0/0` | Open — confirm whether the lab still needs it |
| High | `cloudtrail_missing_or_incomplete` | No multi-region trail with log-file validation | Open — teardown consequence |
| Info | `guardduty_unavailable` | Free-plan subscription limitation | Compensating controls |
| Info | `securityhub_unavailable` | Free-plan subscription limitation | Compensating controls |

The SSH finding is a real observation, not a scanner error. The CloudTrail finding is also
expected after the capstone environment was torn down.

## What this proves

- STS assume-role with an ExternalId works.
- The assumed account ID is verified before checks run.
- The role is genuinely read-only; the scan completed without write permissions.
- `SubscriptionRequiredException` becomes an **info** finding, not a crash.
- A permission or assume-role failure is recorded on the scan instead of taking down the
  request (covered by the failure test).
- The web UI **Run scan** path works end to end.

## Cleanup

The role is intentionally kept for the demo. To remove it and the `ftc-labs` assume-role
policy:

```bash
cd ~/Projects/posturelens/terraform/read_only_role
# Use admin credentials with MFA for Terraform, then:
terraform destroy \
  -var="trusted_principal_arn=arn:aws:iam::<account>:user/ftc-labs" \
  -var="external_id=<value from .aws-validation.env>" \
  -var="scanner_user_name=ftc-labs"
```

Afterward, delete the connected account record from PostureLens or leave it as a historical
record with a failed scan. Do not commit `.aws-validation.env`.

## Next validation

- Re-scan after closing the SSH rule to show the finding resolve.
- Re-scan after enabling CloudTrail to show the high finding resolve.
- Record the before/after in the demo video.
