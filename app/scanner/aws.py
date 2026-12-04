import os
from datetime import UTC, datetime

import boto3
from botocore.exceptions import ClientError

from app.config import get_settings
from app.scanner.base import FindingResult

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL"}
MAX_KEY_AGE_DAYS = 90


def _error_code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _public_cidrs(permission: dict) -> list[str]:
    cidrs: list[str] = []
    for entry in permission.get("IpRanges", []):
        if entry.get("CidrIp") == "0.0.0.0/0":
            cidrs.append("0.0.0.0/0")
    for entry in permission.get("Ipv6Ranges", []):
        if entry.get("CidrIpv6") == "::/0":
            cidrs.append("::/0")
    return cidrs


def check_s3_public(s3, account_id: str) -> list[FindingResult]:
    findings: list[FindingResult] = []
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        try:
            status = s3.get_bucket_policy_status(Bucket=name)
            is_public = bool(status.get("PolicyStatus", {}).get("IsPublic"))
        except ClientError as exc:
            if _error_code(exc) in {"NoSuchBucketPolicy", "NoSuchBucketPolicyStatus"}:
                is_public = False
            else:
                raise

        if is_public:
            findings.append(
                FindingResult(
                    check_id="s3_public_bucket",
                    title="S3 bucket policy allows public access",
                    description=(
                        "The bucket policy grants public access. Objects may be readable "
                        "without AWS credentials."
                    ),
                    severity="critical",
                    resource=f"arn:aws:s3:::{name}",
                    resource_type="AWS::S3::Bucket",
                    remediation=(
                        "Enable S3 Block Public Access at the account and bucket levels, "
                        "remove the public statement from the bucket policy, and serve public "
                        "assets through CloudFront with an origin access control."
                    ),
                    metadata={
                        "account_id": account_id,
                        "bucket": name,
                        "evidence": "PolicyStatus.IsPublic = true",
                    },
                )
            )
            continue

        try:
            pab = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
        except ClientError as exc:
            if _error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
                pab = {}
            else:
                raise

        required = (
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        )
        if not all(pab.get(key, False) for key in required):
            findings.append(
                FindingResult(
                    check_id="s3_public_access_block_missing",
                    title="S3 bucket does not block public access",
                    description=(
                        "At least one Block Public Access setting is disabled on this bucket."
                    ),
                    severity="high",
                    resource=f"arn:aws:s3:::{name}",
                    resource_type="AWS::S3::Bucket",
                    remediation=(
                        "Enable all four Block Public Access settings on the bucket and at the "
                        "account level. Review any bucket policy that still grants public access."
                    ),
                    metadata={
                        "account_id": account_id,
                        "bucket": name,
                        "public_access_block": pab,
                    },
                )
            )
    return findings


def check_open_security_groups(ec2, account_id: str) -> list[FindingResult]:
    findings: list[FindingResult] = []
    region = ec2.meta.region_name
    paginator = ec2.get_paginator("describe_security_groups")
    for page in paginator.paginate():
        for group in page.get("SecurityGroups", []):
            group_id = group["GroupId"]
            group_name = group.get("GroupName", "")
            for permission in group.get("IpPermissions", []):
                from_port = permission.get("FromPort")
                to_port = permission.get("ToPort")
                protocol = permission.get("IpProtocol", "")

                if from_port is None or to_port is None:
                    if protocol != "-1":
                        continue
                    ports = ["all"]
                else:
                    ports = [port for port in SENSITIVE_PORTS if from_port <= port <= to_port]
                    if not ports:
                        continue

                for cidr in _public_cidrs(permission):
                    for port in ports:
                        label = SENSITIVE_PORTS.get(port, "all traffic")
                        findings.append(
                            FindingResult(
                                check_id=(f"sg_open_{port}" if port != "all" else "sg_open_all"),
                                title=f"Security group allows {label} from the internet",
                                description=(
                                    f"Security group {group_id} allows inbound traffic from "
                                    f"{cidr}. Internet-exposed management or database ports "
                                    "should be closed."
                                ),
                                severity="critical" if port in (22, 3389) else "high",
                                resource=(
                                    f"arn:aws:ec2:{region}:{account_id}:security-group/{group_id}"
                                ),
                                resource_type="AWS::EC2::SecurityGroup",
                                remediation=(
                                    "Remove the public ingress rule. Use SSM Session Manager "
                                    "instead of SSH, and keep databases in private subnets."
                                ),
                                metadata={
                                    "account_id": account_id,
                                    "region": region,
                                    "group_id": group_id,
                                    "group_name": group_name,
                                    "port": port,
                                    "cidr": cidr,
                                },
                            )
                        )
    return findings


def check_iam_mfa(iam, account_id: str) -> list[FindingResult]:
    findings: list[FindingResult] = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page.get("Users", []):
            name = user["UserName"]
            try:
                iam.get_login_profile(UserName=name)
            except ClientError as exc:
                if _error_code(exc) == "NoSuchEntity":
                    continue
                raise
            devices = iam.list_mfa_devices(UserName=name).get("MFADevices", [])
            if not devices:
                findings.append(
                    FindingResult(
                        check_id="iam_user_no_mfa",
                        title="IAM user with console access has no MFA",
                        description=(
                            f"IAM user {name} has a console login profile but no MFA device."
                        ),
                        severity="high",
                        resource=f"arn:aws:iam::{account_id}:user/{name}",
                        resource_type="AWS::IAM::User",
                        remediation=(
                            "Require MFA with an IAM policy condition, enrol a virtual or "
                            "hardware MFA device, and prefer IAM Identity Center for human access."
                        ),
                        metadata={
                            "account_id": account_id,
                            "user": name,
                            "mfa_devices": 0,
                        },
                    )
                )
    return findings


def check_access_key_age(iam, account_id: str, now: datetime | None = None) -> list[FindingResult]:
    findings: list[FindingResult] = []
    now = now or datetime.now(UTC)
    for page in iam.get_paginator("list_users").paginate():
        for user in page.get("Users", []):
            name = user["UserName"]
            keys = iam.list_access_keys(UserName=name).get("AccessKeyMetadata", [])
            for key in keys:
                if key.get("Status") != "Active":
                    continue
                create_date = key.get("CreateDate")
                if not create_date:
                    continue
                if create_date.tzinfo is None:
                    create_date = create_date.replace(tzinfo=UTC)
                age_days = (now - create_date).days
                if age_days <= MAX_KEY_AGE_DAYS:
                    continue
                findings.append(
                    FindingResult(
                        check_id="iam_access_key_old",
                        title="Active IAM access key is older than 90 days",
                        description=(
                            f"IAM user {name} has an active access key that is {age_days} days old."
                        ),
                        severity="medium",
                        resource=f"arn:aws:iam::{account_id}:user/{name}",
                        resource_type="AWS::IAM::AccessKey",
                        remediation=(
                            "Rotate the key, move workloads to IAM roles or GitHub OIDC, and "
                            "add a key-age check to CI or Security Hub."
                        ),
                        metadata={
                            "account_id": account_id,
                            "user": name,
                            "access_key_last4": key["AccessKeyId"][-4:],
                            "age_days": age_days,
                        },
                    )
                )
    return findings


def check_ebs_encryption(ec2, account_id: str) -> list[FindingResult]:
    findings: list[FindingResult] = []
    region = ec2.meta.region_name
    for page in ec2.get_paginator("describe_volumes").paginate():
        for volume in page.get("Volumes", []):
            if volume.get("Encrypted", False):
                continue
            volume_id = volume["VolumeId"]
            findings.append(
                FindingResult(
                    check_id="ebs_volume_unencrypted",
                    title="EBS volume is not encrypted",
                    description=f"EBS volume {volume_id} is not encrypted at rest.",
                    severity="medium",
                    resource=(f"arn:aws:ec2:{region}:{account_id}:volume/{volume_id}"),
                    resource_type="AWS::EC2::Volume",
                    remediation=(
                        "Enable EBS encryption by default, create an encrypted snapshot, and "
                        "replace the volume. Require encryption in the launch template."
                    ),
                    metadata={
                        "account_id": account_id,
                        "region": region,
                        "volume_id": volume_id,
                        "encrypted": False,
                    },
                )
            )
    return findings


def check_rds_encryption(rds, account_id: str) -> list[FindingResult]:
    findings: list[FindingResult] = []
    region = rds.meta.region_name
    for page in rds.get_paginator("describe_db_instances").paginate():
        for db in page.get("DBInstances", []):
            if db.get("StorageEncrypted", False):
                continue
            identifier = db["DBInstanceIdentifier"]
            findings.append(
                FindingResult(
                    check_id="rds_instance_unencrypted",
                    title="RDS instance storage is not encrypted",
                    description=f"RDS instance {identifier} does not have encrypted storage.",
                    severity="medium",
                    resource=(f"arn:aws:rds:{region}:{account_id}:db:{identifier}"),
                    resource_type="AWS::RDS::DBInstance",
                    remediation=(
                        "Create an encrypted copy/snapshot and replace the instance. Enable "
                        "encryption by default for new RDS instances."
                    ),
                    metadata={
                        "account_id": account_id,
                        "region": region,
                        "db_instance": identifier,
                        "storage_encrypted": False,
                    },
                )
            )
    return findings


def check_cloudtrail(cloudtrail, account_id: str) -> list[FindingResult]:
    region = cloudtrail.meta.region_name
    trails = cloudtrail.describe_trails(includeShadowTrails=True).get("trailList", [])
    healthy = [
        trail
        for trail in trails
        if trail.get("IsMultiRegionTrail") and trail.get("LogFileValidationEnabled")
    ]
    if healthy:
        return []

    if trails:
        trail = trails[0]
        resource = trail.get("TrailARN") or (
            f"arn:aws:cloudtrail:{region}:{account_id}:trail/{trail.get('Name', 'unknown')}"
        )
        title = "CloudTrail is not multi-region with log-file validation"
        description = (
            "A trail exists but is not both multi-region and protected with log-file validation."
        )
        metadata = {
            "account_id": account_id,
            "region": region,
            "trails": [trail.get("Name", "unknown") for trail in trails],
            "multi_region": any(trail.get("IsMultiRegionTrail") for trail in trails),
            "log_file_validation": any(trail.get("LogFileValidationEnabled") for trail in trails),
        }
    else:
        resource = f"arn:aws:cloudtrail:{region}:{account_id}:trail"
        title = "CloudTrail is not enabled"
        description = "No CloudTrail trail was found in the account."
        metadata = {
            "account_id": account_id,
            "region": region,
            "trails": [],
        }

    return [
        FindingResult(
            check_id="cloudtrail_missing_or_incomplete",
            title=title,
            description=description,
            severity="high",
            resource=resource,
            resource_type="AWS::CloudTrail::Trail",
            remediation=(
                "Create a multi-region trail with log-file validation, deliver to a "
                "dedicated S3 bucket with restricted access, and alarm on root and "
                "security-group changes."
            ),
            metadata=metadata,
        )
    ]


def check_root_account(iam, account_id: str) -> list[FindingResult]:
    summary = iam.get_account_summary().get("SummaryMap", {})
    findings: list[FindingResult] = []
    if summary.get("AccountMFAEnabled") != 1:
        findings.append(
            FindingResult(
                check_id="root_mfa_disabled",
                title="Root account does not have MFA enabled",
                description=(
                    "The root user can sign in without a second factor. Root is the most "
                    "privileged identity in the account."
                ),
                severity="critical",
                resource=f"arn:aws:iam::{account_id}:root",
                resource_type="AWS::IAM::Root",
                remediation=(
                    "Enable a hardware or virtual MFA device for the root user and store the "
                    "recovery material offline."
                ),
                metadata={"account_id": account_id, "account_mfa_enabled": False},
            )
        )
    if summary.get("AccountAccessKeysPresent") != 0:
        findings.append(
            FindingResult(
                check_id="root_access_keys_present",
                title="Root account has active access keys",
                description=(
                    "Root access keys exist. Long-lived root keys are a high-impact credential "
                    "leak risk."
                ),
                severity="critical",
                resource=f"arn:aws:iam::{account_id}:root",
                resource_type="AWS::IAM::Root",
                remediation=(
                    "Delete root access keys, use IAM roles or temporary credentials, and "
                    "keep root for break-glass tasks only."
                ),
                metadata={"account_id": account_id, "account_access_keys_present": True},
            )
        )
    return findings


def check_guardduty(guardduty, account_id: str) -> list[FindingResult]:
    region = guardduty.meta.region_name
    try:
        detectors = guardduty.list_detectors().get("DetectorIds", [])
    except ClientError as exc:
        if _error_code(exc) in {"SubscriptionRequiredException", "AccessDeniedException"}:
            return [
                FindingResult(
                    check_id="guardduty_unavailable",
                    title="GuardDuty is unavailable on this account plan",
                    description=(
                        "GuardDuty returned a subscription or permission error. This is a "
                        "visibility gap, not an IAM misconfiguration."
                    ),
                    severity="info",
                    resource=(f"arn:aws:guardduty:{region}:{account_id}:detector"),
                    resource_type="AWS::GuardDuty::Detector",
                    remediation=(
                        "Document the compensating controls (CloudTrail, alarms, VPC flow "
                        "logs) or upgrade the account plan if GuardDuty is required."
                    ),
                    metadata={"account_id": account_id, "error": _error_code(exc)},
                )
            ]
        raise

    if detectors:
        return []
    return [
        FindingResult(
            check_id="guardduty_disabled",
            title="GuardDuty is not enabled",
            description="No GuardDuty detector was found in this region.",
            severity="medium",
            resource=f"arn:aws:guardduty:{region}:{account_id}:detector",
            resource_type="AWS::GuardDuty::Detector",
            remediation=(
                "Enable GuardDuty in every region you use and route findings to a responder."
            ),
            metadata={"account_id": account_id, "detectors": 0},
        )
    ]


def check_securityhub(securityhub, account_id: str) -> list[FindingResult]:
    region = securityhub.meta.region_name
    try:
        securityhub.describe_hub()
    except ClientError as exc:
        if _error_code(exc) in {
            "SubscriptionRequiredException",
            "InvalidAccessException",
            "ResourceNotFoundException",
        }:
            return [
                FindingResult(
                    check_id="securityhub_unavailable",
                    title="Security Hub is unavailable or not enabled",
                    description=(
                        "Security Hub could not be reached. This may be a subscription or "
                        "enablement gap."
                    ),
                    severity="info",
                    resource=(f"arn:aws:securityhub:{region}:{account_id}:hub/default"),
                    resource_type="AWS::SecurityHub::Hub",
                    remediation=(
                        "Enable Security Hub and a standards subscription if required, or "
                        "document the compensating controls."
                    ),
                    metadata={"account_id": account_id, "error": _error_code(exc)},
                )
            ]
        raise
    return []


class AwsScanner:
    def __init__(
        self,
        role_arn: str,
        external_id: str,
        expected_account_id: str | None = None,
        region: str | None = None,
        profile: str | None = None,
        session: boto3.Session | None = None,
    ) -> None:
        settings = get_settings()
        self.role_arn = role_arn
        self.external_id = external_id
        self.expected_account_id = expected_account_id
        self.region = region or settings.aws_region
        self.profile = profile if profile is not None else (settings.aws_profile or None)
        self._session = session or boto3.Session(profile_name=self.profile, region_name=self.region)

    def _guard_interactive_mfa(self) -> None:
        # A web request must not block on getpass(). If the profile requires MFA,
        # require the operator to provide temporary credentials or a dedicated
        # non-interactive scanner profile instead.
        try:
            scoped = self._session._session.get_scoped_config()
        except Exception:
            return
        if scoped.get("mfa_serial") and not (
            os.environ.get("AWS_ACCESS_KEY_ID") and os.environ.get("AWS_SECRET_ACCESS_KEY")
        ):
            raise RuntimeError(
                "The configured AWS profile requires interactive MFA. Use temporary "
                "credentials or a non-interactive scanner profile."
            )

    def _assume_role(self) -> boto3.Session:
        sts = self._session.client("sts")
        response = sts.assume_role(
            RoleArn=self.role_arn,
            RoleSessionName="PostureLensScan",
            ExternalId=self.external_id,
            DurationSeconds=3600,
        )
        credentials = response["Credentials"]
        return boto3.Session(
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
            region_name=self.region,
        )

    def scan(self) -> list[FindingResult]:
        self._guard_interactive_mfa()
        session = self._assume_role()
        identity = session.client("sts").get_caller_identity()
        account_id = identity["Account"]
        if self.expected_account_id and account_id != self.expected_account_id:
            raise RuntimeError(
                "Assumed role belongs to a different AWS account than the one configured"
            )

        iam = session.client("iam")
        ec2 = session.client("ec2")
        findings: list[FindingResult] = []
        findings += check_s3_public(session.client("s3"), account_id)
        findings += check_open_security_groups(ec2, account_id)
        findings += check_iam_mfa(iam, account_id)
        findings += check_access_key_age(iam, account_id)
        findings += check_ebs_encryption(ec2, account_id)
        findings += check_rds_encryption(session.client("rds"), account_id)
        findings += check_cloudtrail(session.client("cloudtrail"), account_id)
        findings += check_root_account(iam, account_id)
        findings += check_guardduty(session.client("guardduty"), account_id)
        findings += check_securityhub(session.client("securityhub"), account_id)
        return findings
