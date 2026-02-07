# Example: Cloud-Native Logging and Monitoring Architecture

## Purpose

Design a comprehensive cloud logging architecture that provides security visibility across all AWS services, with centralized storage, correlation, and alerting.

## Explanation

Cloud environments generate massive volumes of logs from dozens of services. Without a deliberate architecture, security-relevant events are scattered across accounts, regions, and services — making incident detection and response nearly impossible.

---

## Architecture

```mermaid
flowchart TB
    subgraph "Production Account"
        CT1[CloudTrail]
        VFL1[VPC Flow Logs]
        CW1[CloudWatch Logs<br/>Application + ALB]
        GD1[GuardDuty]
        SH1[Security Hub]
        WAF1[WAF Logs]
    end

    subgraph "Staging Account"
        CT2[CloudTrail]
        VFL2[VPC Flow Logs]
        CW2[CloudWatch Logs]
    end

    subgraph "Security Account (Central)"
        S3_LOG[(S3 Log Archive<br/>Immutable, encrypted<br/>Object Lock enabled)]
        KIN[Kinesis Firehose<br/>Log streaming]
        SIEM[SIEM / OpenSearch<br/>Correlation + search]
        ALERT[SNS + PagerDuty<br/>Alerting]
        DASH[Dashboards<br/>CloudWatch / Grafana]
    end

    CT1 --> S3_LOG
    CT2 --> S3_LOG
    VFL1 --> KIN
    VFL2 --> KIN
    CW1 --> KIN
    CW2 --> KIN
    GD1 --> SIEM
    SH1 --> SIEM
    WAF1 --> KIN
    KIN --> SIEM

    SIEM --> ALERT
    SIEM --> DASH

    style S3_LOG fill:#8B0000,color:#fff
```

---

## Log Sources and Configuration

### CloudTrail (API Activity)

```json
{
    "_comment": "CloudTrail configuration — enable in ALL regions",
    "IsMultiRegionTrail": true,
    "EnableLogFileValidation": true,
    "IncludeGlobalServiceEvents": true,
    "IsOrganizationTrail": true,
    "S3BucketName": "security-central-cloudtrail-logs",
    "KMSKeyId": "arn:aws:kms:us-east-1:SECURITY_ACCOUNT:key/trail-key-id",
    "EventSelectors": [
        {
            "ReadWriteType": "All",
            "IncludeManagementEvents": true,
            "DataResources": [
                {
                    "Type": "AWS::S3::Object",
                    "Values": ["arn:aws:s3:::sensitive-data-bucket/"]
                },
                {
                    "Type": "AWS::Lambda::Function",
                    "Values": ["arn:aws:lambda"]
                }
            ]
        }
    ]
}
```

**Critical settings:**
- `IsMultiRegionTrail: true` — Attackers deploy resources in unused regions to avoid detection
- `EnableLogFileValidation: true` — Detect log tampering via digest files
- `IsOrganizationTrail: true` — Centralize across all org accounts

### S3 Log Bucket Security

```json
{
    "_comment": "S3 bucket policy for centralized log storage",
    "bucket_configuration": {
        "versioning": "enabled",
        "encryption": "aws:kms with dedicated CMK",
        "object_lock": {
            "enabled": true,
            "mode": "GOVERNANCE",
            "retention_days": 365,
            "_rationale": "Prevent log deletion for 1 year. GOVERNANCE mode allows break-glass override by designated admins."
        },
        "lifecycle_rules": [
            {
                "transition_to_glacier": "90 days",
                "transition_to_deep_archive": "365 days",
                "expiration": "2555 days (7 years)"
            }
        ],
        "access": {
            "public_access_block": "all enabled",
            "bucket_policy": "allow CloudTrail, VPC Flow Logs, and Config from org accounts only",
            "no_delete_permissions": "no IAM policy in any account grants s3:DeleteObject on this bucket"
        }
    }
}
```

---

## Critical Security Alerts

| Alert | Trigger | Severity | Response |
|-------|---------|:--------:|----------|
| Root account login | CloudTrail: ConsoleLogin with userIdentity.type = Root | Critical | Investigate immediately — root should never be used |
| IAM user created | CloudTrail: CreateUser, CreateAccessKey | High | Verify authorized; check for backdoor accounts |
| Security group opened to 0.0.0.0/0 | Config: non-compliant security group | High | Auto-remediate or alert for review |
| CloudTrail disabled | CloudTrail: StopLogging | Critical | Auto-re-enable; investigate who disabled it |
| S3 bucket made public | Config/Access Analyzer: public access | Critical | Auto-remediate; block public access |
| GuardDuty high severity | GuardDuty: severity >= 7 | High | Triage within 15 minutes |
| Unusual API call volume | CloudTrail: > 10x baseline API calls from single identity | Medium | Investigate for compromised credentials |
| Console login without MFA | CloudTrail: ConsoleLogin with MFAUsed = No | High | Enforce MFA; review account |

### Example CloudWatch Metric Filter (Root Login)

```
# CloudWatch metric filter to detect root account usage
{
    "filterName": "RootAccountUsage",
    "logGroupName": "CloudTrail/DefaultLogGroup",
    "filterPattern": "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }",
    "metricTransformations": [{
        "metricName": "RootAccountUsageCount",
        "metricNamespace": "SecurityMetrics",
        "metricValue": "1"
    }]
}

# CloudWatch alarm on the metric
{
    "alarmName": "RootAccountUsage-CRITICAL",
    "metricName": "RootAccountUsageCount",
    "namespace": "SecurityMetrics",
    "threshold": 1,
    "comparisonOperator": "GreaterThanOrEqualToThreshold",
    "period": 300,
    "evaluationPeriods": 1,
    "alarmActions": ["arn:aws:sns:us-east-1:SECURITY_ACCOUNT:security-critical-alerts"]
}
```

---

## Log Retention Policy

| Log Type | Hot Storage | Warm Storage | Cold Storage | Total Retention |
|----------|:----------:|:------------:|:------------:|:--------------:|
| CloudTrail | 90 days (S3 Standard) | 1 year (S3 IA) | 6 years (Glacier) | 7 years |
| VPC Flow Logs | 30 days (CloudWatch) | 90 days (S3 Standard) | 6 years (Glacier) | 7 years |
| Application Logs | 30 days (CloudWatch) | 90 days (S3 Standard) | — | 120 days |
| WAF Logs | 30 days (S3 Standard) | 90 days (S3 IA) | — | 120 days |
| GuardDuty Findings | 90 days (GuardDuty) | Exported to S3 | — | 7 years |

---

## Expected Outcome

After implementing this architecture:

1. All API activity across all accounts and regions is captured in CloudTrail
2. Network traffic is visible via VPC Flow Logs
3. Logs are centralized in a security account with immutable storage
4. Critical security events trigger alerts within minutes
5. Log retention meets compliance requirements (7 years for financial/regulatory)
6. Incident responders can search and correlate across all log sources
