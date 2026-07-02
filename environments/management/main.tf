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
      ManagedBy = "terraform"
      Account   = "management"
    }
  }
}

variable "project_name"     { type = string  default = "healthcare-saas" }
variable "security_email"   { type = string }
variable "shared_svc_email" { type = string }
variable "dev_email"        { type = string }
variable "staging_email"    { type = string }
variable "prod_email"       { type = string }

module "organizations" {
  source           = "../../modules/organizations"
  project_name     = var.project_name
  environment      = "management"
  security_email   = var.security_email
  shared_svc_email = var.shared_svc_email
  dev_email        = var.dev_email
  staging_email    = var.staging_email
  prod_email       = var.prod_email
  approved_regions = ["eu-west-1", "eu-central-1"]
}

output "org_id"               { value = module.organizations.org_id }
output "security_account_id"  { value = module.organizations.security_account_id }
output "shared_svc_account_id" { value = module.organizations.shared_svc_account_id }
output "dev_account_id"       { value = module.organizations.dev_account_id }
output "staging_account_id"   { value = module.organizations.staging_account_id }
output "prod_account_id"      { value = module.organizations.prod_account_id }
