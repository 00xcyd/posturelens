# PostureLens read-only role

Terraform for the cross-account role PostureLens assumes when scanning an AWS sandbox.

## What it creates

- An IAM role trusted by one principal ARN.
- An `sts:ExternalId` condition on the trust policy.
- The AWS-managed `SecurityAudit` policy.
- An inline policy with explicit read-only checks for S3, EC2, IAM, RDS, CloudTrail,
  GuardDuty, and Security Hub.

No write actions. No access keys. The scanner calls `sts:AssumeRole` and uses temporary
credentials for the duration of the scan.

## Usage

Run this in the **sandbox account** you want to scan:

```bash
terraform init
terraform apply \
  -var="trusted_principal_arn=arn:aws:iam::<scanner-account>:role/<scanner-role>" \
  -var="external_id=<same value you paste into PostureLens>"
```

Then paste the `role_arn` output and the External ID into **Accounts** in PostureLens.

If the scanner runs as an IAM user in the same account, pass
`-var="scanner_user_name=<iam-user>"` so Terraform also attaches a policy that lets that
user assume only this role.

## Safety

- Use a dedicated sandbox account, never production.
- Keep the External ID in a secret manager or local `.env`; do not commit it.
- Review the policy with IAM Access Analyzer before applying.
- Destroy the role when the sandbox is no longer needed:

```bash
terraform destroy \
  -var="trusted_principal_arn=..." \
  -var="external_id=..."
```

## Next

The scanner will validate the role with `sts:GetCallerIdentity` and fail closed if the
External ID or trust policy is wrong.
