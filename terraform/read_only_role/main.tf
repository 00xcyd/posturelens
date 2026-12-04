data "aws_iam_policy_document" "trust" {
  statement {
    sid     = "AllowPostureLensAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.trusted_principal_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
  }
}

resource "aws_iam_role" "read_only" {
  name                 = var.role_name
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "security_audit" {
  role       = aws_iam_role.read_only.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

data "aws_iam_policy_document" "checks" {
  statement {
    sid    = "PostureLensReadOnlyChecks"
    effect = "Allow"

    actions = [
      "s3:GetBucketPolicyStatus",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketAcl",
      "s3:ListAllMyBuckets",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeVolumes",
      "ec2:DescribeRegions",
      "iam:ListUsers",
      "iam:GetLoginProfile",
      "iam:ListMFADevices",
      "iam:ListAccessKeys",
      "iam:GetAccessKeyLastUsed",
      "iam:GetAccountSummary",
      "rds:DescribeDBInstances",
      "cloudtrail:DescribeTrails",
      "guardduty:ListDetectors",
      "securityhub:DescribeHub",
    ]

    resources = ["*"]
  }
}

resource "aws_iam_policy" "checks" {
  name   = "${var.role_name}Checks"
  policy = data.aws_iam_policy_document.checks.json
}

resource "aws_iam_role_policy_attachment" "checks" {
  role       = aws_iam_role.read_only.name
  policy_arn = aws_iam_policy.checks.arn
}

resource "aws_iam_user_policy" "assume_role" {
  count = var.scanner_user_name == "" ? 0 : 1
  name  = "${var.role_name}AssumeRole"
  user  = var.scanner_user_name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "sts:AssumeRole"
        Resource = aws_iam_role.read_only.arn
      }
    ]
  })
}
