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
      Project   = var.project_name
      Environment = "dev"
      ManagedBy = "terraform"
      PHI       = "prohibited"
    }
  }
}

variable "project_name"        { type = string  default = "healthcare-saas" }
variable "security_account_id" { type = string }

module "workload" {
  source              = "../../modules/workload-account"
  project_name        = var.project_name
  environment         = "dev"
  vpc_cidr            = "10.2.0.0/16"
  is_prod             = false
  security_account_id = var.security_account_id
  log_retention_days  = 30
}

output "vpc_id"             { value = module.workload.vpc_id }
output "developer_role_arn" { value = module.workload.developer_role_arn }
