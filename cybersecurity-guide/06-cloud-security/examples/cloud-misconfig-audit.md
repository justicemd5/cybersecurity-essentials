# Example: Cloud Misconfiguration Audit Checklist

## Purpose

Provide a structured checklist for auditing AWS, Azure, and GCP environments for common security misconfigurations that lead to breaches.

## Explanation

Cloud misconfigurations are the #1 cause of cloud breaches. This checklist covers the most critical settings across identity, network, storage, logging, and encryption. Use tools like Prowler (AWS), ScoutSuite (multi-cloud), or Checkov (IaC) to automate these checks.

---

## Identity & Access Management

| # | Check | AWS | Azure | GCP | Severity |
|:-:|-------|-----|-------|-----|:--------:|
| 1 | Root/Owner account has MFA enabled | `aws iam get-account-summary` | Azure AD PIM | GCP Organization Admin | Critical |
| 2 | No access keys exist for root account | `aws iam list-access-keys --user-name root` | N/A | N/A | Critical |
| 3 | All human users have MFA enabled | IAM Credential Report | Azure AD Conditional Access | GCP 2-Step Verification | High |
| 4 | No IAM policies with `*:*` permissions | IAM Access Analyzer | Azure Role Assignments | IAM Recommender | Critical |
| 5 | Service accounts use roles, not long-lived keys | Check for access keys > 90 days | Managed Identity usage | Workload Identity Federation | High |
| 6 | Unused IAM users/roles removed | Credential Report: last used | Azure AD Access Reviews | IAM Recommender | Medium |
| 7 | Password policy meets minimum standards | `aws iam get-account-password-policy` | Azure AD Password Policy | Cloud Identity settings | High |

## Network Security

| # | Check | AWS | Azure | GCP | Severity |
|:-:|-------|-----|-------|-----|:--------:|
| 8 | No security groups allow 0.0.0.0/0 on SSH (22) | `aws ec2 describe-security-groups` | NSG rules | VPC Firewall rules | Critical |
| 9 | No security groups allow 0.0.0.0/0 on RDP (3389) | Security Group audit | NSG rules | VPC Firewall rules | Critical |
| 10 | Default VPC not in use for production | `aws ec2 describe-vpcs` | Default VNet | Default network | High |
| 11 | VPC Flow Logs enabled | `aws ec2 describe-flow-logs` | NSG Flow Logs | VPC Flow Logs | High |
| 12 | Network segmentation between environments | Separate VPCs/accounts | Separate VNets | Separate VPCs/projects | High |

## Storage & Data

| # | Check | AWS | Azure | GCP | Severity |
|:-:|-------|-----|-------|-----|:--------:|
| 13 | No public S3 buckets / storage containers | S3 Block Public Access | Storage account public access | Bucket IAM policies | Critical |
| 14 | Default encryption enabled on all storage | S3 default encryption | Storage account encryption | Default encryption (always on) | High |
| 15 | Database instances not publicly accessible | RDS public accessibility flag | SQL Server firewall rules | Cloud SQL authorized networks | Critical |
| 16 | Backups encrypted | RDS/EBS encryption | Managed disk encryption | Automatic (always encrypted) | High |
| 17 | S3 bucket versioning enabled for critical data | Bucket versioning | Blob versioning | Object versioning | Medium |

## Logging & Monitoring

| # | Check | AWS | Azure | GCP | Severity |
|:-:|-------|-----|-------|-----|:--------:|
| 18 | CloudTrail/Activity Log enabled in all regions | Multi-region trail | Activity Log (auto-enabled) | Admin Activity logs (auto) | Critical |
| 19 | Log file validation enabled | CloudTrail validation | N/A | N/A | High |
| 20 | Logs shipped to centralized, immutable storage | S3 with Object Lock | Log Analytics workspace | Cloud Logging export | High |
| 21 | GuardDuty / Defender / SCC enabled | GuardDuty in all regions | Microsoft Defender for Cloud | Security Command Center | High |
| 22 | Alerts configured for critical events | CloudWatch Alarms | Azure Monitor Alerts | Cloud Monitoring | High |

## Encryption

| # | Check | AWS | Azure | GCP | Severity |
|:-:|-------|-----|-------|-----|:--------:|
| 23 | EBS/disk encryption enabled by default | Account-level EBS encryption | Azure Disk Encryption | Automatic | High |
| 24 | KMS keys have rotation enabled | `aws kms describe-key` | Key Vault key rotation | Cloud KMS rotation | Medium |
| 25 | TLS 1.2+ enforced on all endpoints | ALB/CloudFront TLS policy | App Gateway TLS policy | Load balancer SSL policy | High |
| 26 | Secrets in Secrets Manager, not env vars | Check Lambda env vars, ECS task defs | Key Vault usage | Secret Manager usage | High |

---

## Automation Tools

```bash
# AWS — Prowler (open source security assessment)
pip install prowler
prowler aws --compliance cis_2.0_aws

# Multi-cloud — ScoutSuite
pip install scoutsuite
scout aws --report-dir ./scout-report

# Infrastructure as Code — Checkov
pip install checkov
checkov -d ./terraform/

# AWS — AWS Config Conformance Packs
# Deploy CIS Benchmark conformance pack via AWS Config
aws configservice put-conformance-pack \
    --conformance-pack-name CIS-Benchmark \
    --template-s3-uri s3://config-templates/cis-benchmark.yaml
```

---

## Expected Outcome

After completing this audit:

1. Critical misconfigurations identified and prioritized
2. Automated scanning integrated into CI/CD pipeline
3. Baseline established for ongoing cloud security posture management
4. Remediation plan with owners and deadlines for each finding
