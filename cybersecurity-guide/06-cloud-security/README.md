# 06 — Cloud Security

> The cloud doesn't eliminate security responsibilities — it redistributes them. Misunderstanding the shared responsibility model is the root cause of most cloud breaches.

---

## Learning Objectives

- Understand the shared responsibility model across AWS, Azure, and GCP
- Implement least-privilege cloud IAM policies
- Secure cloud network architectures
- Configure encryption and key management
- Detect and prevent common cloud misconfigurations
- Design cloud-native logging and monitoring

---

## 6.1 — Shared Responsibility Model

```mermaid
graph TB
    subgraph "Customer Responsibility (Security IN the Cloud)"
        A[Data Classification & Encryption]
        B[Identity & Access Management]
        C[Application Security]
        D[OS Patching & Configuration]
        E[Network & Firewall Configuration]
        F[Client-Side Encryption]
    end

    subgraph "Varies by Service Model"
        G["IaaS: Customer manages OS, network, apps"]
        H["PaaS: Provider manages OS, customer manages app & data"]
        I["SaaS: Provider manages almost everything"]
    end

    subgraph "Cloud Provider Responsibility (Security OF the Cloud)"
        J[Physical Security]
        K[Network Infrastructure]
        L[Hypervisor / Virtualization]
        M[Global Infrastructure]
        N[Managed Service Infrastructure]
    end
```

### What Changes Per Service Model

| Responsibility | IaaS (EC2, VMs) | PaaS (Lambda, App Engine) | SaaS (S3, DynamoDB) |
|---------------|:---:|:---:|:---:|
| Physical security | Provider | Provider | Provider |
| Network infrastructure | Provider | Provider | Provider |
| Hypervisor | Provider | Provider | Provider |
| Operating system | **Customer** | Provider | Provider |
| Network controls | **Customer** | **Shared** | Provider |
| Application | **Customer** | **Customer** | Provider |
| Identity & access | **Customer** | **Customer** | **Customer** |
| Data encryption | **Customer** | **Customer** | **Customer** |
| Data classification | **Customer** | **Customer** | **Customer** |

---

## 6.2 — Cloud IAM

### Least Privilege Design

```mermaid
flowchart TD
    A[Start: No permissions] --> B{What does this<br/>identity need to do?}
    B --> C[List specific actions]
    C --> D{What resources<br/>does it need?}
    D --> E[Scope to specific ARNs/resources]
    E --> F{Are there conditions<br/>to restrict further?}
    F --> G[Add conditions:<br/>time, IP, MFA, tags]
    G --> H[Create policy with<br/>explicit deny for sensitive actions]
    H --> I[Test with IAM Policy Simulator]
    I --> J[Monitor with CloudTrail/Access Analyzer]
    J --> K{Unused permissions<br/>detected?}
    K -->|Yes| L[Remove unused permissions]
    K -->|No| M[Review quarterly]
    L --> M
```

### IAM Anti-Patterns

| Anti-Pattern | Risk | Fix |
|-------------|------|-----|
| `Action: "*"` on any policy | Full account compromise | Explicit action list |
| `Resource: "*"` when not needed | Access to all resources | Scope to specific ARNs |
| Long-lived access keys | Key compromise = persistent access | Use IAM roles + STS temp credentials |
| Root account for daily use | Cannot be scoped or audited properly | Lock root, use federated IAM users |
| Same permissions for dev and prod | Dev compromise affects prod | Separate accounts with different policies |
| No MFA on human users | Password alone is insufficient | Enforce MFA on all IAM users |

---

## 6.3 — Common Cloud Misconfigurations

| Misconfiguration | Impact | Detection |
|-----------------|--------|----------|
| Public S3 bucket / storage blob | Data exposure | AWS Config, ScoutSuite, Prowler |
| Security group allows 0.0.0.0/0 on SSH/RDP | Brute force attacks | Cloud-native config audit |
| CloudTrail / Activity Log disabled | No audit trail | Compliance scanning |
| Default encryption not enabled | Data at rest unencrypted | Cloud Security Posture Management |
| Overprivileged IAM roles | Blast radius expansion | IAM Access Analyzer |
| No VPC flow logs | Network visibility gap | Infrastructure as Code review |
| Public RDS/database instance | Direct database access from internet | Network configuration audit |
| IMDSv1 enabled on EC2 | SSRF → credential theft | Instance metadata configuration |

---

## 6.4 — Cloud Logging Architecture

```mermaid
flowchart LR
    subgraph "AWS Log Sources"
        CT[CloudTrail<br/>API calls]
        VFL[VPC Flow Logs<br/>Network traffic]
        CW[CloudWatch Logs<br/>Application logs]
        GD[GuardDuty<br/>Threat detection]
        CFG[AWS Config<br/>Configuration changes]
    end

    subgraph "Centralization"
        S3[S3 Log Bucket<br/>Immutable, encrypted]
        CW2[CloudWatch<br/>Log Groups]
    end

    subgraph "Analysis"
        ATH[Athena<br/>SQL queries on logs]
        SIEM[SIEM<br/>Correlation + alerting]
        DASH[Dashboards<br/>Operational visibility]
    end

    CT --> S3
    VFL --> S3
    CW --> CW2
    GD --> CW2
    CFG --> S3

    S3 --> ATH
    S3 --> SIEM
    CW2 --> SIEM
    SIEM --> DASH
```

---

## Examples

| File | Description |
|------|-------------|
| [aws-iam-policy.json](examples/aws-iam-policy.json) | Least-privilege IAM policies for common services |
| [cloud-logging-architecture.md](examples/cloud-logging-architecture.md) | Cloud-native logging and monitoring design |
| [cloud-misconfig-audit.md](examples/cloud-misconfig-audit.md) | Cloud misconfiguration audit checklist |

---

**Next → [07 - Container and Kubernetes Security](../07-container-and-kubernetes-security/README.md)**
