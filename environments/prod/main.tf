terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"

  default_tags {
    tags = {
      Project          = var.project_name
      Environment      = "prod"
      ManagedBy        = "terraform"
      DataClassification = "PHI"
      HIPAAScope       = "true"
    }
  }
}

variable "project_name"        { type = string  default = "healthcare-saas" }
variable "security_account_id" { type = string }
variable "dev_account_id"      { type = string }
variable "staging_account_id"  { type = string }

module "workload" {
  source              = "../../modules/workload-account"
  project_name        = var.project_name
  environment         = "prod"
  vpc_cidr            = "10.0.0.0/16"
  is_prod             = true
  security_account_id = var.security_account_id
  log_retention_days  = 365
}

module "data_masking" {
  source             = "../../modules/data-masking"
  project_name       = var.project_name
  environment        = "prod"
  source_account_id  = data.aws_caller_identity.current.account_id
  target_account_ids = [var.dev_account_id, var.staging_account_id]
  log_retention_days = 365
}

data "aws_caller_identity" "current" {}

output "vpc_id"               { value = module.workload.vpc_id }
output "developer_role_arn"   { value = module.workload.developer_role_arn }
output "break_glass_role_arn" { value = module.workload.break_glass_role_arn }
output "masking_lambda_arn"   { value = module.data_masking.masking_lambda_arn }
