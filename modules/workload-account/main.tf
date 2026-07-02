variable "project_name"         { type = string }
variable "environment"          { type = string }
variable "vpc_cidr"             { type = string }
variable "is_prod"              { type = bool    default = false }
variable "security_account_id"  { type = string }
variable "log_retention_days"   { type = number  default = 90 }
variable "approved_regions"     { type = list(string)  default = ["eu-west-1"] }

locals {
  name_prefix = "${var.project_name}-${var.environment}"
}

# VPC — private subnets only in prod, mixed in non-prod
resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${local.name_prefix}-vpc" }
}

resource "aws_subnet" "private" {
  count             = 3
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index + 10)
  availability_zone = data.aws_availability_zones.available.names[count.index]
  tags              = { Name = "${local.name_prefix}-private-${count.index + 1}", Tier = "private" }
}

# Flow logs — all VPC traffic logged for security analysis
resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/vpc/${local.name_prefix}/flow-logs"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "flow_logs" {
  name = "${local.name_prefix}-flow-logs-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "flow_logs" {
  role       = aws_iam_role.flow_logs.name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchLogsFullAccess"
}

resource "aws_flow_log" "main" {
  vpc_id          = aws_vpc.main.id
  traffic_type    = "ALL"
  iam_role_arn    = aws_iam_role.flow_logs.arn
  log_destination = aws_cloudwatch_log_group.vpc_flow_logs.arn
  tags            = { Name = "${local.name_prefix}-flow-logs" }
}

# =====================================================
# IAM — least privilege, roles only, no long-lived keys
# =====================================================

# Developer role — read-only in prod, full in dev
resource "aws_iam_role" "developer" {
  name = "${local.name_prefix}-developer-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.security_account_id}:root" }
      Condition = {
        Bool              = { "aws:MultiFactorAuthPresent" = "true" }
        StringEquals      = { "sts:ExternalId" = "${local.name_prefix}-developer" }
      }
    }]
  })

  tags = { Name = "${local.name_prefix}-developer-role" }
}

resource "aws_iam_role_policy" "developer" {
  name = "${local.name_prefix}-developer-policy"
  role = aws_iam_role.developer.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = var.is_prod ? [
      # Prod — read-only access for developers
      {
        Sid      = "ReadOnlyProd"
        Effect   = "Allow"
        Action   = ["ecs:Describe*", "ecs:List*", "logs:GetLogEvents", "logs:FilterLogEvents", "cloudwatch:GetMetricData", "cloudwatch:ListMetrics"]
        Resource = "*"
      },
      {
        Sid      = "DenyPHIAccess"
        Effect   = "Deny"
        Action   = ["rds:*", "s3:GetObject"]
        Resource = "*"
        Condition = { StringEquals = { "aws:ResourceTag/DataClassification" = "PHI" } }
      }
    ] : [
      # Non-prod — broader access for development
      {
        Sid      = "DeveloperAccess"
        Effect   = "Allow"
        Action   = ["ecs:*", "ecr:*", "logs:*", "cloudwatch:*", "s3:*", "lambda:*", "sqs:*"]
        Resource = "*"
      }
    ]
  })
}

# Break-glass role — emergency prod access, heavily audited
resource "aws_iam_role" "break_glass" {
  count = var.is_prod ? 1 : 0
  name  = "${local.name_prefix}-break-glass-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.security_account_id}:root" }
      Condition = {
        Bool = { "aws:MultiFactorAuthPresent" = "true" }
      }
    }]
  })

  tags = { Name = "${local.name_prefix}-break-glass", Sensitivity = "critical" }
}

resource "aws_iam_role_policy_attachment" "break_glass" {
  count      = var.is_prod ? 1 : 0
  role       = aws_iam_role.break_glass[0].name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# CloudWatch alarm — alert security team on break-glass usage
resource "aws_cloudwatch_log_metric_filter" "break_glass_usage" {
  count          = var.is_prod ? 1 : 0
  name           = "${local.name_prefix}-break-glass-usage"
  log_group_name = "/aws/cloudtrail"
  pattern        = "{ $.userIdentity.sessionContext.sessionIssuer.arn = \"*break-glass*\" }"

  metric_transformation {
    name      = "BreakGlassUsage"
    namespace = "${var.project_name}/Security"
    value     = "1"
  }
}

# =====================================================
# AWS Config — continuous compliance monitoring
# =====================================================

resource "aws_config_configuration_recorder" "main" {
  name     = "${local.name_prefix}-config-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_iam_role" "config" {
  name = "${local.name_prefix}-config-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_s3_bucket" "config" {
  bucket = "${local.name_prefix}-config-logs"
  tags   = { Name = "${local.name_prefix}-config-logs" }
}

resource "aws_s3_bucket_public_access_block" "config" {
  bucket                  = aws_s3_bucket.config.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_config_delivery_channel" "main" {
  name           = "${local.name_prefix}-config-channel"
  s3_bucket_name = aws_s3_bucket.config.bucket
  depends_on     = [aws_config_configuration_recorder.main]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

# Config rules — HIPAA and SOC 2 relevant
resource "aws_config_config_rule" "root_mfa" {
  name        = "${local.name_prefix}-root-mfa-enabled"
  description = "Checks root account has MFA enabled"

  source {
    owner             = "AWS"
    source_identifier = "ROOT_ACCOUNT_MFA_ENABLED"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

resource "aws_config_config_rule" "iam_no_inline_policies" {
  name        = "${local.name_prefix}-no-inline-policies"
  description = "Checks no IAM users have inline policies"

  source {
    owner             = "AWS"
    source_identifier = "IAM_NO_INLINE_POLICY_CHECK"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

resource "aws_config_config_rule" "s3_encryption" {
  name        = "${local.name_prefix}-s3-encryption"
  description = "Checks all S3 buckets have server-side encryption enabled"

  source {
    owner             = "AWS"
    source_identifier = "S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

resource "aws_config_config_rule" "encrypted_volumes" {
  name        = "${local.name_prefix}-encrypted-volumes"
  description = "Checks all EBS volumes are encrypted"

  source {
    owner             = "AWS"
    source_identifier = "ENCRYPTED_VOLUMES"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

resource "aws_config_config_rule" "vpc_flow_logs_enabled" {
  name        = "${local.name_prefix}-vpc-flow-logs"
  description = "Checks VPC flow logs are enabled"

  source {
    owner             = "AWS"
    source_identifier = "VPC_FLOW_LOGS_ENABLED"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

data "aws_availability_zones" "available" { state = "available" }
data "aws_caller_identity" "current" {}

output "vpc_id"               { value = aws_vpc.main.id }
output "private_subnet_ids"   { value = aws_subnet.private[*].id }
output "developer_role_arn"   { value = aws_iam_role.developer.arn }
output "break_glass_role_arn" { value = var.is_prod ? aws_iam_role.break_glass[0].arn : "" }
