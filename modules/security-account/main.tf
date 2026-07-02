variable "project_name"    { type = string }
variable "environment"     { type = string }
variable "org_id"          { type = string }
variable "member_account_ids" { type = list(string) }
variable "log_retention_days" { type = number  default = 365 }

locals {
  name_prefix = "${var.project_name}-security"
}

# S3 bucket for centralised CloudTrail logs
# All org accounts write here — workload accounts cannot delete
resource "aws_s3_bucket" "cloudtrail" {
  bucket = "${local.name_prefix}-cloudtrail-logs"
  tags   = { Name = "${local.name_prefix}-cloudtrail", DataClassification = "audit-logs" }
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket                  = aws_s3_bucket.cloudtrail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_lifecycle_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    id     = "archive-audit-logs"
    status = "Enabled"

    transition {
      days          = 90
      storage_class = "GLACIER"
    }

    expiration {
      days = var.log_retention_days
    }
  }
}

# Bucket policy — allow CloudTrail from all org accounts to write
resource "aws_s3_bucket_policy" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.cloudtrail.arn
      },
      {
        Sid    = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.cloudtrail.arn}/AWSLogs/${var.org_id}/*"
        Condition = {
          StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" }
        }
      },
      {
        Sid    = "DenyDeleteByWorkloadAccounts"
        Effect = "Deny"
        Principal = "*"
        Action = [
          "s3:DeleteObject",
          "s3:DeleteObjectVersion",
          "s3:DeleteBucket"
        ]
        Resource = [
          aws_s3_bucket.cloudtrail.arn,
          "${aws_s3_bucket.cloudtrail.arn}/*"
        ]
        Condition = {
          StringNotEquals = {
            "aws:PrincipalAccount" = data.aws_caller_identity.current.account_id
          }
        }
      }
    ]
  })
}

# Org-wide CloudTrail — captures all API calls across all accounts
resource "aws_cloudtrail" "org_trail" {
  name                          = "${local.name_prefix}-org-trail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail.id
  is_multi_region_trail         = true
  is_organization_trail         = true
  enable_log_file_validation    = true
  include_global_service_events = true

  event_selector {
    read_write_type           = "All"
    include_management_events = true

    data_resource {
      type   = "AWS::S3::Object"
      values = ["arn:aws:s3:::"]
    }
  }

  tags = { Name = "${local.name_prefix}-org-trail" }
}

# GuardDuty — org-wide threat detection
resource "aws_guardduty_detector" "main" {
  enable = true

  datasources {
    s3_logs { enable = true }
    kubernetes { audit_logs { enable = true } }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes { enable = true }
      }
    }
  }

  tags = { Name = "${local.name_prefix}-guardduty" }
}

resource "aws_guardduty_organization_admin_account" "main" {
  admin_account_id = data.aws_caller_identity.current.account_id
}

# Security Hub — aggregates findings from GuardDuty, Config, Inspector
resource "aws_securityhub_account" "main" {}

resource "aws_securityhub_organization_admin_account" "main" {
  admin_account_id = data.aws_caller_identity.current.account_id
  depends_on       = [aws_securityhub_account.main]
}

# Enable HIPAA and SOC 2 relevant standards
resource "aws_securityhub_standards_subscription" "aws_foundational" {
  standards_arn = "arn:aws:securityhub:eu-west-1::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.main]
}

resource "aws_securityhub_standards_subscription" "nist" {
  standards_arn = "arn:aws:securityhub:eu-west-1::standards/nist-800-53/v/5.0.0"
  depends_on    = [aws_securityhub_account.main]
}

# CloudWatch log group for Security Hub findings
resource "aws_cloudwatch_log_group" "security_findings" {
  name              = "/security/${local.name_prefix}/findings"
  retention_in_days = var.log_retention_days
  tags              = { Name = "${local.name_prefix}-findings-logs" }
}

# SNS topic for critical security findings
resource "aws_sns_topic" "security_alerts" {
  name = "${local.name_prefix}-security-alerts"
  tags = { Name = "${local.name_prefix}-security-alerts" }
}

# EventBridge rule — route critical Security Hub findings to SNS
resource "aws_cloudwatch_event_rule" "critical_findings" {
  name        = "${local.name_prefix}-critical-findings"
  description = "Routes CRITICAL Security Hub findings to SNS"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity = { Label = ["CRITICAL", "HIGH"] }
        Workflow  = { Status = ["NEW"] }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "findings_to_sns" {
  rule      = aws_cloudwatch_event_rule.critical_findings.name
  target_id = "SendToSNS"
  arn       = aws_sns_topic.security_alerts.arn
}

data "aws_caller_identity" "current" {}

output "cloudtrail_bucket_name"  { value = aws_s3_bucket.cloudtrail.bucket }
output "guardduty_detector_id"   { value = aws_guardduty_detector.main.id }
output "security_sns_topic_arn"  { value = aws_sns_topic.security_alerts.arn }
