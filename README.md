# Zero-trust security architecture

**AWS reference architecture** · Terraform IaC · SOC 2 + HIPAA readiness

---

## What this is

A zero-trust security architecture for a Series C healthcare SaaS company handling patient scheduling and records for hospital networks. The client was running dev, staging, and production in a single AWS account — a configuration where a single compromised credential or misconfiguration affects everything. Enterprise deals were being lost because the company could not pass security reviews, and HIPAA compliance was becoming a hard procurement requirement.

The architecture enforces trust boundaries at the account level, not the policy level.

---

## Architecture overview

![Architecture diagram](./docs/architecture.png)

Six AWS accounts, each with a distinct trust boundary:

| Account | Purpose | PHI |
|---------|---------|-----|
| Management | Billing and org governance only — no workloads | Prohibited |
| Security | Centralised CloudTrail, GuardDuty, Security Hub | Audit logs only |
| Shared Services | Transit Gateway, DNS, VPN endpoint | Prohibited |
| Dev | Developer sandbox — full access, synthetic data only | Prohibited by SCP |
| Staging | Pre-production testing — masked data only | Masked only by SCP |
| Prod | Production — strictest controls, PHI permitted | Permitted |

---

## Architectural decisions

### 1. Multi-account over IAM policies for environment isolation

**Finding:** The security audit found developers had direct IAM access to production in a single-account setup. IAM policies can restrict what people do, but they cannot enforce hard boundaries when environments share an account — shared networking, shared service limits, and shared blast radius.

**Decision:** AWS Organizations with separate accounts per environment. Account boundaries are enforced by AWS itself, not by policy. A developer with full admin rights in the dev account has zero access to prod by design — not by trust.

**The HIPAA implication:** PHI can only exist in the prod account. This is enforced structurally, not by hoping developers follow policy.

---

### 2. SCPs as org-level guardrails above IAM

**Finding:** The audit found no SCPs in place. Any IAM administrator in any account could disable CloudTrail, create resources in unapproved regions, or modify security controls.

**Decision:** Five SCPs applied at the org and OU level, sitting above every IAM policy in every account:

| SCP | What it prevents |
|-----|-----------------|
| DenyDisableSecurityServices | Disabling CloudTrail, GuardDuty, Security Hub, or Config in any account |
| DenyNonApprovedRegions | Creating resources outside eu-west-1 and eu-central-1 |
| DenyLeaveOrganisation | Any account leaving the AWS org |
| DenyPHIInNonProdAccounts | Storing PHI-tagged resources in dev or staging |
| DenyRootAccountUsage | Using root credentials in any member account |

SCPs cannot be overridden by any IAM policy, including administrator roles. The wrong thing is made technically impossible.

---

### 3. Security account as immutable audit hub

**Finding:** In a single-account setup, an engineer with admin access could delete CloudTrail logs covering their own actions. This is a SOC 2 audit failure and a HIPAA violation.

**Decision:** A dedicated security account owns all audit infrastructure. CloudTrail is configured as an organisation trail — it captures API calls across all accounts and writes them to an S3 bucket in the security account. A bucket policy explicitly denies delete actions from any account other than the security account itself. Workload account IAM roles cannot touch these logs regardless of their permissions.

**Why this matters for SOC 2:** Auditors require evidence of tamper-proof audit logging. This architecture makes log tampering impossible by account separation.

---

### 4. No developer direct access to production

**Finding:** Developers were logging directly into the production AWS account. Any credential compromise, accidental resource deletion, or misconfiguration had immediate production impact.

**Decision:** Developers assume a role via the security account using MFA. In production, that role is read-only — CloudWatch logs, ECS describe actions, metric data. No database access, no S3 object access on PHI-tagged resources. A break-glass role exists for genuine emergencies — it has admin access but every usage triggers a CloudWatch alarm that pages the security team immediately.

**The operational discipline this requires:** Engineers who need to debug production issues use CloudWatch Logs Insights and X-Ray traces — not direct database queries. This is a process change, not just an infrastructure change.

---

### 5. PHI masking pipeline — not just policy

**Finding:** During discovery, the client confirmed developers regularly needed production-like data for testing. Without a masking pipeline, the temptation to copy real patient records to dev is high and the risk is real.

**Decision:** A nightly Lambda function reads patient records from prod, applies masking transformations, and writes synthetic records to dev and staging:

- Patient IDs: SHA-256 hashed with a secret salt — consistent across runs, cannot be reversed
- Names: replaced with synthetic names from a predefined list
- Dates of birth: shifted by a consistent random offset per patient
- Contact information: replaced with synthetic data

The SCP on dev and staging accounts denies creation of PHI-tagged resources — even if someone tried to copy raw data, the SCP would block it. The masking pipeline and SCP are defence in depth.

---

### 6. SOC 2 and HIPAA share the same infrastructure foundation

**Finding:** The client planned to pursue SOC 2 and HIPAA as sequential workstreams. This would mean building security controls twice.

**Decision:** The controls required by both frameworks overlap significantly. This architecture addresses them once:

| Control | SOC 2 | HIPAA | Implementation |
|---------|-------|-------|---------------|
| Access control | CC6.1 | §164.312(a) | IAM roles, MFA, SCPs |
| Audit logging | CC7.2 | §164.312(b) | CloudTrail org trail |
| Encryption at rest | CC6.7 | §164.312(a)(2)(iv) | KMS on all storage |
| Network controls | CC6.6 | §164.312(e) | VPC, flow logs, PrivateLink |
| Incident response | CC7.3 | §164.308(a)(6) | Security Hub, GuardDuty, SNS |
| PHI access controls | — | §164.312(a)(1) | Account isolation, SCP, break-glass |

SOC 2 certification is pursued first because it is the funding and sales requirement. HIPAA readiness follows from the same architecture with a BAA signed with AWS.

---

### 7. VPC flow logs on all accounts

**Finding:** The audit found no network traffic visibility. In a healthcare context, unexpected data flows — a service suddenly communicating with an external IP — could indicate data exfiltration.

**Decision:** VPC flow logs enabled on every account, every VPC, capturing all traffic. Logs ship to CloudWatch Logs and are retained for 90 days in non-prod, 365 days in prod. GuardDuty analyses these flows automatically for anomaly detection.

---

## Repository structure

```
terraform/
├── modules/
│   ├── organizations/        # AWS Org, OUs, member accounts, SCPs
│   ├── security-account/     # CloudTrail, GuardDuty, Security Hub, SNS
│   ├── shared-services/      # Transit Gateway, Route 53, VPN
│   ├── workload-account/     # VPC, IAM roles, AWS Config — used by dev/staging/prod
│   └── data-masking/         # Lambda PHI masking pipeline
└── environments/
    ├── management/           # Creates org structure — deploy first
    ├── security/             # Centralised audit account
    ├── shared-services/      # Networking hub
    ├── dev/                  # Developer sandbox — PHI prohibited by SCP
    ├── staging/              # Pre-production — masked data only
    └── prod/                 # Production — PHI in scope, strictest controls
```

---

## Deployment order

Order is mandatory. The org structure must exist before member accounts can be configured.

```bash
# 1. Management account — creates org, OUs, SCPs, member accounts
cd environments/management
terraform init && terraform apply

# 2. Capture account IDs
export SECURITY_ACCOUNT_ID=$(terraform output -raw security_account_id)
export DEV_ACCOUNT_ID=$(terraform output -raw dev_account_id)
export STAGING_ACCOUNT_ID=$(terraform output -raw staging_account_id)
export PROD_ACCOUNT_ID=$(terraform output -raw prod_account_id)

# 3. Security account — assume OrganizationAccountAccessRole
cd ../security
terraform apply -var="org_id=$(cd ../management && terraform output -raw org_id)"

# 4. Prod account — strictest controls, data masking pipeline
cd ../prod
terraform apply \
  -var="security_account_id=$SECURITY_ACCOUNT_ID" \
  -var="dev_account_id=$DEV_ACCOUNT_ID" \
  -var="staging_account_id=$STAGING_ACCOUNT_ID"

# 5. Dev and staging accounts
cd ../dev && terraform apply -var="security_account_id=$SECURITY_ACCOUNT_ID"
cd ../staging && terraform apply -var="security_account_id=$SECURITY_ACCOUNT_ID"
```

---

## What this does not cover

- **AWS IAM Identity Center (SSO) configuration** — user-facing SSO for the developer role assumption requires Identity Center setup beyond this Terraform scope
- **HIPAA BAA with AWS** — must be signed through the AWS console before PHI can legally be stored; this architecture creates the technical prerequisite
- **PCI DSS scoping** — if the platform processes card payments, a separate QSA engagement is required
- **WAF and DDoS protection** — Shield Advanced and WAF rule groups are a separate security layer
- **Penetration testing** — architecture readiness is not a substitute for a third-party pen test before SOC 2 audit

---

## Skills demonstrated

- AWS Organizations multi-account architecture
- Service Control Policy design and enforcement
- Zero-trust IAM — roles only, MFA required, no long-lived keys
- HIPAA and SOC 2 control mapping
- PHI data masking pipeline design
- Centralised immutable audit logging
- AWS Config continuous compliance monitoring
- GuardDuty and Security Hub threat detection
- Break-glass access pattern with automated alerting

---

*Built as part of an independent solutions architect portfolio. Scenario based on a healthcare SaaS security engagement simulation.*
