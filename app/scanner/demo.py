from app.scanner.base import FindingResult

DEMO_ACCOUNT_ID = "123456789012"


class DemoScanner:
    """Synthetic findings for the portfolio demo.

    The `fixed=True` variant simulates the two remediations shown in the demo:
    the public S3 bucket and the SSH-open security group are omitted, so the
    scan service can mark those findings resolved.
    """

    def __init__(self, fixed: bool = False) -> None:
        self.fixed = fixed

    def scan(self) -> list[FindingResult]:
        findings = [
            FindingResult(
                check_id="s3_public_bucket",
                title="S3 bucket allows public read",
                description=(
                    "The bucket policy grants s3:GetObject to everyone. Object contents can be "
                    "read without AWS credentials."
                ),
                severity="critical",
                resource="arn:aws:s3:::demo-public-reports",
                resource_type="AWS::S3::Bucket",
                remediation=(
                    "Enable S3 Block Public Access at the account and bucket level, remove the "
                    "public statement from the bucket policy, and serve public assets through "
                    "CloudFront with an origin access control."
                ),
                metadata={
                    "account_id": DEMO_ACCOUNT_ID,
                    "region": "us-east-1",
                    "evidence": "BucketPolicyStatus.IsPublic = true",
                },
            ),
            FindingResult(
                check_id="sg_open_ssh",
                title="Security group allows SSH from the internet",
                description=(
                    "Ingress rule 0.0.0.0/0:22 exposes SSH to every address. The instance should "
                    "be administered through SSM Session Manager instead."
                ),
                severity="high",
                resource=f"arn:aws:ec2:us-east-1:{DEMO_ACCOUNT_ID}:security-group/sg-0demo22",
                resource_type="AWS::EC2::SecurityGroup",
                remediation=(
                    "Remove the 0.0.0.0/0:22 rule, disable sshd, attach an SSM instance profile, "
                    "and use Session Manager for administration."
                ),
                metadata={
                    "account_id": DEMO_ACCOUNT_ID,
                    "region": "us-east-1",
                    "port": 22,
                    "cidr": "0.0.0.0/0",
                },
            ),
            FindingResult(
                check_id="iam_user_no_mfa",
                title="IAM user does not have MFA enabled",
                description=(
                    "A human IAM user can sign in with a password but has no MFA device. A stolen "
                    "password would be enough to access the account."
                ),
                severity="high",
                resource=f"arn:aws:iam::{DEMO_ACCOUNT_ID}:user/contractor",
                resource_type="AWS::IAM::User",
                remediation=(
                    "Enforce MFA with an IAM policy condition (aws:MultiFactorAuthPresent), "
                    "enrol a virtual or hardware MFA device, and move human access to IAM "
                    "Identity Center where possible."
                ),
                metadata={
                    "account_id": DEMO_ACCOUNT_ID,
                    "user": "contractor",
                    "mfa_devices": 0,
                },
            ),
            FindingResult(
                check_id="iam_access_key_old",
                title="IAM access key is older than 90 days",
                description=(
                    "A long-lived access key has not been rotated. If leaked, it remains valid "
                    "until someone manually disables it."
                ),
                severity="medium",
                resource=f"arn:aws:iam::{DEMO_ACCOUNT_ID}:user/deploy-bot",
                resource_type="AWS::IAM::AccessKey",
                remediation=(
                    "Rotate the key, move workloads to IAM roles or GitHub OIDC, and add a key-age "
                    "check to CI or Security Hub."
                ),
                metadata={
                    "account_id": DEMO_ACCOUNT_ID,
                    "user": "deploy-bot",
                    "age_days": 214,
                },
            ),
            FindingResult(
                check_id="ebs_volume_unencrypted",
                title="EBS volume is not encrypted",
                description=(
                    "An attached EBS volume is unencrypted. A snapshot or volume copy could expose "
                    "data at rest."
                ),
                severity="medium",
                resource=f"arn:aws:ec2:us-east-1:{DEMO_ACCOUNT_ID}:volume/vol-0demo",
                resource_type="AWS::EC2::Volume",
                remediation=(
                    "Enable EBS encryption by default in the region, create an encrypted snapshot, "
                    "and replace the volume. Update the launch template to require encryption."
                ),
                metadata={
                    "account_id": DEMO_ACCOUNT_ID,
                    "region": "us-east-1",
                    "encrypted": False,
                },
            ),
            FindingResult(
                check_id="cloudtrail_disabled",
                title="CloudTrail is not enabled",
                description=(
                    "No multi-region trail with log-file validation was found. Management events "
                    "and API activity would not be retained for investigation."
                ),
                severity="high",
                resource=f"arn:aws:cloudtrail:us-east-1:{DEMO_ACCOUNT_ID}:trail/demo",
                resource_type="AWS::CloudTrail::Trail",
                remediation=(
                    "Create a multi-region trail with log-file validation, deliver to a "
                    "dedicated S3 bucket with restricted access, and alarm on root and "
                    "security-group changes."
                ),
                metadata={
                    "account_id": DEMO_ACCOUNT_ID,
                    "multi_region": False,
                    "log_file_validation": False,
                },
            ),
            FindingResult(
                check_id="guardduty_unavailable",
                title="GuardDuty is unavailable on this account plan",
                description=(
                    "GuardDuty returned SubscriptionRequiredException. This is a visibility gap, "
                    "not an IAM misconfiguration. The account currently relies on CloudTrail, "
                    "CloudWatch alarms, and VPC flow logs."
                ),
                severity="info",
                resource=f"arn:aws:guardduty:us-east-1:{DEMO_ACCOUNT_ID}:detector",
                resource_type="AWS::GuardDuty::Detector",
                remediation=(
                    "Document the compensating controls, or upgrade the account plan if GuardDuty "
                    "is required. Re-check the control after any plan change."
                ),
                metadata={
                    "account_id": DEMO_ACCOUNT_ID,
                    "error": "SubscriptionRequiredException",
                },
            ),
        ]

        if self.fixed:
            fixed_checks = {"s3_public_bucket", "sg_open_ssh"}
            findings = [finding for finding in findings if finding.check_id not in fixed_checks]

        return findings
