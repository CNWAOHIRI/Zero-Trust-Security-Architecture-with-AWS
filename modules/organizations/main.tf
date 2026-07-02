variable "project_name"        { type = string }
variable "environment"         { type = string }
variable "security_email"      { type = string }
variable "shared_svc_email"    { type = string }
variable "dev_email"           { type = string }
variable "staging_email"       { type = string }
variable "prod_email"          { type = string }
variable "approved_regions"    { type = list(string)  default = ["eu-west-1", "eu-central-1"] }

# Enable AWS Organizations with all features
resource "aws_organizations_organization" "main" {
  aws_service_access_principals = [
    "cloudtrail.amazonaws.com",
    "config.amazonaws.com",
    "guardduty.amazonaws.com",
    "securityhub.amazonaws.com",
    "sso.amazonaws.com"
  ]
  feature_set = "ALL"
}

# Organisational Units
resource "aws_organizations_organizational_unit" "security" {
  name      = "Security"
  parent_id = aws_organizations_organization.main.roots[0].id
}

resource "aws_organizations_organizational_unit" "infrastructure" {
  name      = "Infrastructure"
  parent_id = aws_organizations_organization.main.roots[0].id
}

resource "aws_organizations_organizational_unit" "workloads" {
  name      = "Workloads"
  parent_id = aws_organizations_organization.main.roots[0].id
}

resource "aws_organizations_organizational_unit" "dev" {
  name      = "Dev"
  parent_id = aws_organizations_organizational_unit.workloads.id
}

resource "aws_organizations_organizational_unit" "staging" {
  name      = "Staging"
  parent_id = aws_organizations_organizational_unit.workloads.id
}

resource "aws_organizations_organizational_unit" "prod" {
  name      = "Prod"
  parent_id = aws_organizations_organizational_unit.workloads.id
}

# Member accounts
resource "aws_organizations_account" "security" {
  name      = "${var.project_name}-security"
  email     = var.security_email
  parent_id = aws_organizations_organizational_unit.security.id
  tags      = { Purpose = "centralised-security-logging" }
}

resource "aws_organizations_account" "shared_services" {
  name      = "${var.project_name}-shared-services"
  email     = var.shared_svc_email
  parent_id = aws_organizations_organizational_unit.infrastructure.id
  tags      = { Purpose = "shared-networking-dns" }
}

resource "aws_organizations_account" "dev" {
  name      = "${var.project_name}-dev"
  email     = var.dev_email
  parent_id = aws_organizations_organizational_unit.dev.id
  tags      = { Purpose = "developer-sandbox", PHI = "prohibited" }
}

resource "aws_organizations_account" "staging" {
  name      = "${var.project_name}-staging"
  email     = var.staging_email
  parent_id = aws_organizations_organizational_unit.staging.id
  tags      = { Purpose = "pre-production-testing", PHI = "masked-only" }
}

resource "aws_organizations_account" "prod" {
  name      = "${var.project_name}-prod"
  email     = var.prod_email
  parent_id = aws_organizations_organizational_unit.prod.id
  tags      = { Purpose = "production", PHI = "permitted", HIPAA = "in-scope" }
}

# =====================================================
# SCPs — org-level guardrails
# These sit above IAM — no IAM policy can override them
# =====================================================

# SCP 1 — Deny disabling audit and security services
resource "aws_organizations_policy" "deny_disable_security" {
  name        = "DenyDisableSecurityServices"
  description = "Prevents disabling CloudTrail, GuardDuty, Security Hub, or AWS Config in any account"
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyDisableCloudTrail"
        Effect = "Deny"
        Action = [
          "cloudtrail:DeleteTrail",
          "cloudtrail:StopLogging",
          "cloudtrail:UpdateTrail"
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyDisableGuardDuty"
        Effect = "Deny"
        Action = [
          "guardduty:DeleteDetector",
          "guardduty:DisassociateFromMasterAccount",
          "guardduty:StopMonitoringMembers"
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyDisableSecurityHub"
        Effect = "Deny"
        Action = [
          "securityhub:DisableSecurityHub",
          "securityhub:DisassociateFromMasterAccount"
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyDisableConfig"
        Effect = "Deny"
        Action = [
          "config:DeleteConfigRule",
          "config:DeleteConfigurationRecorder",
          "config:DeleteDeliveryChannel",
          "config:StopConfigurationRecorder"
        ]
        Resource = "*"
      }
    ]
  })
}

# SCP 2 — Deny resources outside approved regions
resource "aws_organizations_policy" "deny_non_approved_regions" {
  name        = "DenyNonApprovedRegions"
  description = "Restricts resource creation to approved regions only — enforces data residency"
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyNonApprovedRegions"
        Effect = "Deny"
        NotAction = [
          # Global services exempt from region restriction
          "iam:*",
          "organizations:*",
          "route53:*",
          "budgets:*",
          "support:*",
          "cloudfront:*"
        ]
        Resource = "*"
        Condition = {
          StringNotEquals = {
            "aws:RequestedRegion" = var.approved_regions
          }
        }
      }
    ]
  })
}

# SCP 3 — Deny leaving the organisation
resource "aws_organizations_policy" "deny_leave_org" {
  name        = "DenyLeaveOrganisation"
  description = "Prevents any account from leaving the AWS Organisation"
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "DenyLeaveOrg"
        Effect   = "Deny"
        Action   = "organizations:LeaveOrganization"
        Resource = "*"
      }
    ]
  })
}

# SCP 4 — Deny PHI in non-prod accounts
resource "aws_organizations_policy" "deny_phi_nonprod" {
  name        = "DenyPHIInNonProdAccounts"
  description = "Prevents storage of data tagged as PHI in dev and staging accounts"
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyPHITaggedResources"
        Effect = "Deny"
        Action = [
          "s3:PutObject",
          "rds:CreateDBInstance",
          "rds:RestoreDBInstanceFromDBSnapshot",
          "dynamodb:CreateTable"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:RequestTag/DataClassification" = "PHI"
          }
        }
      }
    ]
  })
}

# SCP 5 — Deny root account usage
resource "aws_organizations_policy" "deny_root_account" {
  name        = "DenyRootAccountUsage"
  description = "Prevents use of root account credentials in member accounts"
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyRootAccount"
        Effect = "Deny"
        Action = "*"
        Resource = "*"
        Condition = {
          StringLike = {
            "aws:PrincipalArn" = "arn:aws:iam::*:root"
          }
        }
      }
    ]
  })
}

# Attach SCPs — security services protection applies everywhere
resource "aws_organizations_policy_attachment" "deny_disable_security_root" {
  policy_id = aws_organizations_policy.deny_disable_security.id
  target_id = aws_organizations_organization.main.roots[0].id
}

resource "aws_organizations_policy_attachment" "deny_leave_org_root" {
  policy_id = aws_organizations_policy.deny_leave_org.id
  target_id = aws_organizations_organization.main.roots[0].id
}

resource "aws_organizations_policy_attachment" "deny_root_root" {
  policy_id = aws_organizations_policy.deny_root_account.id
  target_id = aws_organizations_organization.main.roots[0].id
}

# Region restriction on workloads OU
resource "aws_organizations_policy_attachment" "deny_regions_workloads" {
  policy_id = aws_organizations_policy.deny_non_approved_regions.id
  target_id = aws_organizations_organizational_unit.workloads.id
}

# PHI denial on dev and staging OUs only
resource "aws_organizations_policy_attachment" "deny_phi_dev" {
  policy_id = aws_organizations_policy.deny_phi_nonprod.id
  target_id = aws_organizations_organizational_unit.dev.id
}

resource "aws_organizations_policy_attachment" "deny_phi_staging" {
  policy_id = aws_organizations_policy.deny_phi_nonprod.id
  target_id = aws_organizations_organizational_unit.staging.id
}

output "org_id"              { value = aws_organizations_organization.main.id }
output "root_id"             { value = aws_organizations_organization.main.roots[0].id }
output "security_account_id"  { value = aws_organizations_account.security.id }
output "shared_svc_account_id" { value = aws_organizations_account.shared_services.id }
output "dev_account_id"      { value = aws_organizations_account.dev.id }
output "staging_account_id"  { value = aws_organizations_account.staging.id }
output "prod_account_id"     { value = aws_organizations_account.prod.id }
