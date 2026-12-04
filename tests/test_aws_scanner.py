from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

from botocore.exceptions import ClientError

from app.scanner.aws import (
    check_access_key_age,
    check_cloudtrail,
    check_guardduty,
    check_iam_mfa,
    check_open_security_groups,
    check_root_account,
    check_s3_public,
)


def _paginator(pages):
    paginator = MagicMock()
    paginator.paginate.return_value = pages
    return paginator


def test_s3_public_policy_is_critical():
    s3 = MagicMock()
    s3.list_buckets.return_value = {"Buckets": [{"Name": "demo"}]}
    s3.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": True}}

    findings = check_s3_public(s3, "123456789012")

    assert len(findings) == 1
    assert findings[0].check_id == "s3_public_bucket"
    assert findings[0].severity == "critical"
    assert findings[0].resource == "arn:aws:s3:::demo"


def test_s3_missing_public_access_block_is_high():
    s3 = MagicMock()
    s3.list_buckets.return_value = {"Buckets": [{"Name": "demo"}]}
    s3.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": False}}
    s3.get_public_access_block.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchPublicAccessBlockConfiguration",
                "Message": "not configured",
            }
        },
        "GetPublicAccessBlock",
    )

    findings = check_s3_public(s3, "123456789012")

    assert len(findings) == 1
    assert findings[0].check_id == "s3_public_access_block_missing"
    assert findings[0].severity == "high"


def test_open_ssh_security_group_is_critical():
    ec2 = MagicMock()
    ec2.meta.region_name = "us-east-1"
    ec2.get_paginator.return_value = _paginator(
        [
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-1",
                        "GroupName": "web",
                        "IpPermissions": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ],
                    }
                ]
            }
        ]
    )

    findings = check_open_security_groups(ec2, "123456789012")

    assert len(findings) == 1
    assert findings[0].check_id == "sg_open_22"
    assert findings[0].severity == "critical"
    assert findings[0].metadata["cidr"] == "0.0.0.0/0"


def test_iam_user_without_mfa_is_high():
    iam = MagicMock()
    iam.get_paginator.return_value = _paginator([{"Users": [{"UserName": "alice"}]}])
    iam.get_login_profile.return_value = {"LoginProfile": {"UserName": "alice"}}
    iam.list_mfa_devices.return_value = {"MFADevices": []}

    findings = check_iam_mfa(iam, "123456789012")

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].metadata["user"] == "alice"


def test_old_access_key_is_medium():
    now = datetime.now(UTC)
    iam = MagicMock()
    iam.get_paginator.return_value = _paginator([{"Users": [{"UserName": "deploy"}]}])
    iam.list_access_keys.return_value = {
        "AccessKeyMetadata": [
            {
                "AccessKeyId": "AKIA1234567890",
                "Status": "Active",
                "CreateDate": now - timedelta(days=120),
            }
        ]
    }

    findings = check_access_key_age(iam, "123456789012", now=now)

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert findings[0].metadata["age_days"] == 120


def test_missing_cloudtrail_is_high():
    cloudtrail = MagicMock()
    cloudtrail.meta.region_name = "us-east-1"
    cloudtrail.describe_trails.return_value = {"trailList": []}

    findings = check_cloudtrail(cloudtrail, "123456789012")

    assert len(findings) == 1
    assert findings[0].check_id == "cloudtrail_missing_or_incomplete"
    assert findings[0].severity == "high"


def test_multiregion_validated_cloudtrail_is_clean():
    cloudtrail = MagicMock()
    cloudtrail.meta.region_name = "us-east-1"
    cloudtrail.describe_trails.return_value = {
        "trailList": [
            {
                "Name": "management-trail",
                "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/management-trail",
                "IsMultiRegionTrail": True,
                "LogFileValidationEnabled": True,
            }
        ]
    }

    assert check_cloudtrail(cloudtrail, "123456789012") == []


def test_root_without_mfa_is_critical():
    iam = MagicMock()
    iam.get_account_summary.return_value = {
        "SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0}
    }

    findings = check_root_account(iam, "123456789012")

    assert len(findings) == 1
    assert findings[0].check_id == "root_mfa_disabled"
    assert findings[0].severity == "critical"


def test_root_access_keys_are_critical():
    iam = MagicMock()
    iam.get_account_summary.return_value = {
        "SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 1}
    }

    findings = check_root_account(iam, "123456789012")

    assert len(findings) == 1
    assert findings[0].check_id == "root_access_keys_present"


def test_guardduty_subscription_is_informational():
    guardduty = MagicMock()
    guardduty.meta.region_name = "us-east-1"
    guardduty.list_detectors.side_effect = ClientError(
        {
            "Error": {
                "Code": "SubscriptionRequiredException",
                "Message": "The AWS Access Key Id needs a subscription for the service",
            }
        },
        "ListDetectors",
    )

    findings = check_guardduty(guardduty, "123456789012")

    assert len(findings) == 1
    assert findings[0].check_id == "guardduty_unavailable"
    assert findings[0].severity == "info"
