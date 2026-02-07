# 11 — Governance, Risk, and Compliance (GRC)

## Overview

Governance, Risk, and Compliance (GRC) forms the organizational backbone of cybersecurity. While technical controls stop attacks, GRC ensures security is aligned with business objectives, risks are systematically managed, and regulatory obligations are met. This section covers security governance structures, risk assessment methodologies, major compliance frameworks, policy development, and audit preparation.

---

## Table of Contents

1. [Security Governance](#security-governance)
2. [Risk Management](#risk-management)
3. [Compliance Frameworks](#compliance-frameworks)
4. [Security Policy Development](#security-policy-development)
5. [Audit Preparation and Management](#audit-preparation-and-management)
6. [Data Privacy Regulations](#data-privacy-regulations)
7. [Third-Party Risk Management](#third-party-risk-management)
8. [Examples](#examples)

---

## Security Governance

### Governance Structure

```mermaid
graph TB
    Board[Board of Directors<br/>Fiduciary oversight]
    CEO[CEO / Executive Team<br/>Risk appetite, strategic direction]
    CISO[CISO<br/>Security strategy, program ownership]
    
    Board --> CEO
    CEO --> CISO
    
    CISO --> GRC[GRC Team<br/>Policy, risk, compliance]
    CISO --> SecOps[Security Operations<br/>SOC, IR, detection]
    CISO --> SecEng[Security Engineering<br/>Architecture, tools]
    CISO --> AppSec[Application Security<br/>SDLC, code review]
    
    GRC --> Policy[Policy & Standards]
    GRC --> Risk[Risk Assessment]
    GRC --> Compliance[Compliance Monitoring]
    GRC --> Audit[Audit Coordination]
    
    style Board fill:#2c3e50,color:#fff
    style CISO fill:#e74c3c,color:#fff
    style GRC fill:#3498db,color:#fff
```

### Key Governance Documents

| Document | Purpose | Audience | Review Cycle |
|----------|---------|----------|:------------:|
| **Security Policy** | High-level security principles and requirements | All employees | Annual |
| **Standards** | Specific technical requirements | IT and engineering | Annual |
| **Procedures** | Step-by-step instructions | Operational teams | As needed |
| **Guidelines** | Recommended best practices (non-mandatory) | All technical staff | As needed |
| **Risk Register** | Documented risks with owners and treatments | Leadership, GRC | Quarterly |
| **Compliance Matrix** | Control mapping to regulatory requirements | GRC, auditors | Continuous |

---

## Risk Management

### Risk Assessment Process

```mermaid
flowchart TB
    subgraph "Risk Management Lifecycle"
        Identify[1. Identify Risks<br/>Threat modeling, assessments,<br/>incident history, threat intel]
        Analyze[2. Analyze Risks<br/>Likelihood × Impact = Risk Score]
        Evaluate[3. Evaluate Risks<br/>Compare against risk appetite]
        Treat[4. Treat Risks<br/>Avoid, Mitigate, Transfer, Accept]
        Monitor[5. Monitor & Review<br/>Track risk indicators,<br/>reassess periodically]
    end
    
    Identify --> Analyze --> Evaluate --> Treat --> Monitor
    Monitor --> Identify
    
    style Identify fill:#3498db,color:#fff
    style Analyze fill:#e67e22,color:#fff
    style Evaluate fill:#e74c3c,color:#fff
    style Treat fill:#27ae60,color:#fff
    style Monitor fill:#9b59b6,color:#fff
```

### Risk Scoring Matrix

```
                        IMPACT
              Low(1)   Medium(2)   High(3)   Critical(4)
            ┌─────────┬──────────┬─────────┬───────────┐
  Almost    │    4    │     8    │   12    │    16     │
  Certain(4)│  Med    │   High   │  High   │  Critical │
L ├─────────┼──────────┼─────────┼───────────┤
I Likely(3) │    3    │     6    │    9    │    12     │
K           │  Low    │   Med    │  High   │   High    │
E ├─────────┼──────────┼─────────┼───────────┤
L Possible  │    2    │     4    │    6    │     8     │
I (2)       │  Low    │   Med    │  Med    │   High    │
H ├─────────┼──────────┼─────────┼───────────┤
O Unlikely  │    1    │     2    │    3    │     4     │
O (1)       │  Low    │   Low    │  Low    │   Med     │
D └─────────┴──────────┴─────────┴───────────┘
```

### Risk Treatment Options

| Treatment | When to Use | Example |
|-----------|-------------|---------|
| **Avoid** | Risk is unacceptable and activity isn't essential | Stop collecting unnecessary PII |
| **Mitigate** | Reduce likelihood or impact with controls | Deploy MFA, encrypt data, patch systems |
| **Transfer** | Share risk with third party | Cyber insurance, outsource to MSSP |
| **Accept** | Risk is within appetite after analysis | Low-severity vuln on isolated test system |

### Risk Register Example

| ID | Risk Description | Category | Likelihood | Impact | Inherent Risk | Controls | Residual Risk | Owner | Treatment | Review Date |
|:--:|-----------------|----------|:----------:|:------:|:-------------:|----------|:-------------:|-------|:---------:|:-----------:|
| R-001 | Ransomware encrypts critical business systems | Cyber Threat | 3 (Likely) | 4 (Critical) | 12 (High) | EDR, backups, network segmentation, user training | 6 (Medium) | CISO | Mitigate | 2025-02-15 |
| R-002 | Cloud misconfiguration exposes customer data | Cloud | 3 (Likely) | 4 (Critical) | 12 (High) | CSPM tool, automated scanning, IaC reviews | 4 (Medium) | Cloud Architect | Mitigate | 2025-02-15 |
| R-003 | Key employee departure causes knowledge loss | Operational | 2 (Possible) | 3 (High) | 6 (Medium) | Documentation, cross-training, runbooks | 4 (Medium) | SOC Manager | Mitigate | 2025-02-15 |
| R-004 | Third-party breach compromises shared data | Supply Chain | 2 (Possible) | 3 (High) | 6 (Medium) | Vendor assessments, data minimization, contracts | 4 (Medium) | GRC Lead | Transfer + Mitigate | 2025-02-15 |
| R-005 | DDoS attack disrupts customer-facing services | Cyber Threat | 3 (Likely) | 2 (Medium) | 6 (Medium) | CDN, DDoS protection, auto-scaling | 3 (Low) | Platform Eng | Mitigate | 2025-02-15 |

---

## Compliance Frameworks

### Framework Comparison

| Framework | Scope | Mandatory? | Certifiable? | Primary Focus |
|-----------|-------|:----------:|:------------:|--------------|
| **ISO 27001** | Global | Voluntary | ✅ Yes | Information security management system (ISMS) |
| **SOC 2** | US (global adoption) | Voluntary | ✅ Yes (attestation) | Trust Service Criteria (security, availability, etc.) |
| **NIST CSF** | US (global adoption) | Voluntary | ❌ No | Cybersecurity risk management |
| **NIST 800-53** | US Federal | Mandatory (federal) | ❌ No | Security and privacy controls |
| **PCI DSS** | Global (card data) | Mandatory | ✅ Yes (assessment) | Payment card data security |
| **HIPAA** | US (healthcare) | Mandatory | ❌ No | Protected health information |
| **GDPR** | EU + global | Mandatory | ❌ No (but certifications exist) | Personal data protection |
| **CIS Controls** | Global | Voluntary | ❌ No | Prioritized cybersecurity actions |

### NIST Cybersecurity Framework (CSF) 2.0

```mermaid
graph TB
    subgraph "NIST CSF 2.0 Core Functions"
        GOV[GOVERN<br/>Organizational context,<br/>risk strategy, supply chain]
        ID[IDENTIFY<br/>Asset management,<br/>risk assessment]
        PR[PROTECT<br/>Access control, training,<br/>data security]
        DE[DETECT<br/>Monitoring, analysis,<br/>detection processes]
        RS[RESPOND<br/>Incident management,<br/>communication]
        RC[RECOVER<br/>Recovery planning,<br/>improvements]
    end
    
    GOV --> ID
    GOV --> PR
    GOV --> DE
    GOV --> RS
    GOV --> RC
    
    ID --> PR --> DE --> RS --> RC
    
    style GOV fill:#9b59b6,color:#fff
    style ID fill:#3498db,color:#fff
    style PR fill:#27ae60,color:#fff
    style DE fill:#e67e22,color:#fff
    style RS fill:#e74c3c,color:#fff
    style RC fill:#2c3e50,color:#fff
```

### ISO 27001 — Key Components

| Component | Description |
|-----------|-------------|
| **Context of the Organization** | Understand internal/external issues and interested parties |
| **Leadership** | Management commitment, security policy, roles and responsibilities |
| **Planning** | Risk assessment, risk treatment, security objectives |
| **Support** | Resources, competence, awareness, communication, documentation |
| **Operation** | Risk assessment execution, risk treatment implementation |
| **Performance Evaluation** | Monitoring, internal audit, management review |
| **Improvement** | Nonconformity handling, continual improvement |
| **Annex A Controls** | 93 controls across 4 themes (organizational, people, physical, technological) |

### SOC 2 Trust Service Criteria

| Criteria | Description | Common Controls |
|----------|-------------|----------------|
| **Security** (Common Criteria) | Protection against unauthorized access | Firewalls, encryption, access controls, monitoring |
| **Availability** | System is available for operation and use | Redundancy, DR, capacity planning, incident management |
| **Processing Integrity** | System processing is complete, accurate, timely | Input validation, QA testing, reconciliation |
| **Confidentiality** | Information designated as confidential is protected | Encryption, access controls, data classification |
| **Privacy** | Personal information is collected, used, retained, and disclosed appropriately | Consent management, data minimization, retention policies |

### CIS Controls v8 — Implementation Groups

| IG | Target | Number of Safeguards | Examples |
|:--:|--------|:--------------------:|---------|
| **IG1** | Small organizations, limited resources | 56 | Asset inventory, access control, secure config, data protection |
| **IG2** | Medium organizations, IT staff | 74 (IG1 + 18) | Log management, email security, penetration testing |
| **IG3** | Large/regulated organizations | 153 (IG2 + 79) | Network monitoring, incident response, application security |

---

## Security Policy Development

### Policy Hierarchy

```mermaid
graph TB
    P[Security Policy<br/>What and why<br/>Approved by: Board/CISO]
    S[Standards<br/>Specific requirements<br/>Approved by: CISO]
    PR[Procedures<br/>How to do it<br/>Approved by: Team leads]
    G[Guidelines<br/>Recommendations<br/>Approved by: Team leads]
    
    P --> S
    S --> PR
    S --> G
    
    style P fill:#e74c3c,color:#fff
    style S fill:#e67e22,color:#fff
    style PR fill:#f1c40f,color:#000
    style G fill:#3498db,color:#fff
```

### Essential Security Policies

| Policy | Scope | Key Requirements |
|--------|-------|-----------------|
| **Information Security Policy** | All employees | Security principles, roles, compliance obligations |
| **Acceptable Use Policy** | All employees | Permitted use of company systems and data |
| **Access Control Policy** | IT/Engineering | Least privilege, authentication, authorization standards |
| **Data Classification Policy** | All employees | Classification levels, handling requirements per level |
| **Incident Response Policy** | Security/IT | Incident definitions, response procedures, notification requirements |
| **Business Continuity / DR** | IT/Leadership | Recovery objectives (RTO/RPO), DR testing requirements |
| **Vendor/Third-Party Security** | Procurement/GRC | Vendor assessment requirements, contractual obligations |
| **Encryption Policy** | IT/Engineering | Encryption standards for data at rest, in transit, and in use |
| **Change Management Policy** | IT/Engineering | Change approval process, testing requirements, rollback |
| **Password/Authentication Policy** | All employees | Complexity, MFA, rotation, prohibited practices |

---

## Audit Preparation and Management

### Audit Types

| Type | Conducted By | Purpose | Frequency |
|------|-------------|---------|:---------:|
| **Internal audit** | Internal audit team / GRC | Assess control effectiveness | Annual + ad hoc |
| **External audit** | Independent audit firm | Certification / attestation | Annual |
| **Regulatory audit** | Government / regulatory body | Compliance verification | Varies |
| **Customer audit** | Customer security team | Vendor due diligence | As requested |
| **Penetration test** | Internal or external team | Technical control validation | Annual + after changes |

### Audit Preparation Checklist

```mermaid
flowchart TB
    subgraph "Audit Preparation (8-12 Weeks Before)"
        A1[Define audit scope<br/>Systems, locations, timeframe]
        A2[Identify control owners<br/>Who provides evidence for each control]
        A3[Gather evidence<br/>Screenshots, configs, reports, policies]
        A4[Pre-audit self-assessment<br/>Test controls, identify gaps]
        A5[Remediate gaps<br/>Fix issues before auditor arrives]
        A6[Prepare personnel<br/>Brief teams on auditor interactions]
    end
    
    A1 --> A2 --> A3 --> A4 --> A5 --> A6
    
    style A4 fill:#e74c3c,color:#fff
    style A5 fill:#e67e22,color:#fff
```

### Evidence Types

| Evidence Type | Description | Example |
|--------------|-------------|---------|
| **Policy documents** | Approved, signed, dated policies | Information Security Policy v3.2 |
| **Configuration exports** | Technical configuration of controls | Firewall rule exports, IAM policy JSON |
| **Screenshots** | Point-in-time proof of control operation | MFA enrollment screen, SIEM dashboard |
| **Reports** | Generated reports from tools | Vulnerability scan report, access review results |
| **Logs** | System and audit log exports | CloudTrail logs, authentication logs |
| **Ticket records** | Change tickets, incident tickets | JIRA/ServiceNow tickets for changes |
| **Training records** | Completion records for security training | LMS completion certificates |
| **Meeting minutes** | Records of governance meetings | Security review board minutes |

---

## Data Privacy Regulations

### GDPR Key Requirements

| Principle | Requirement |
|-----------|-------------|
| **Lawfulness** | Process personal data only with a legal basis (consent, contract, legitimate interest, etc.) |
| **Purpose Limitation** | Collect data only for specified, explicit, and legitimate purposes |
| **Data Minimization** | Process only the minimum data necessary |
| **Accuracy** | Keep personal data accurate and up to date |
| **Storage Limitation** | Retain data only as long as necessary |
| **Integrity & Confidentiality** | Ensure appropriate security of personal data |
| **Accountability** | Demonstrate compliance with all principles |

### Data Subject Rights (GDPR)

| Right | Description | Response Deadline |
|-------|-------------|:-----------------:|
| Right to access | Provide copy of all personal data held | 30 days |
| Right to rectification | Correct inaccurate personal data | 30 days |
| Right to erasure ("right to be forgotten") | Delete personal data when no longer needed | 30 days |
| Right to restrict processing | Limit how data is processed | 30 days |
| Right to data portability | Provide data in machine-readable format | 30 days |
| Right to object | Object to processing (including marketing) | Without delay |

### Privacy by Design

```mermaid
graph LR
    subgraph "Privacy by Design Principles"
        A[1. Proactive<br/>not reactive]
        B[2. Privacy as<br/>the default]
        C[3. Privacy embedded<br/>in design]
        D[4. Full functionality<br/>not trade-offs]
        E[5. End-to-end<br/>lifecycle protection]
        F[6. Visibility and<br/>transparency]
        G[7. Respect for<br/>user privacy]
    end
    
    A --> B --> C --> D --> E --> F --> G
```

---

## Third-Party Risk Management

### Vendor Assessment Process

```mermaid
flowchart TB
    Request[Vendor engagement<br/>requested] --> Classify[Classify vendor risk tier<br/>based on data access & criticality]
    Classify --> Assess{Tier?}
    
    Assess -->|Tier 1 — Critical| Full[Full assessment<br/>Questionnaire + audit + pentest]
    Assess -->|Tier 2 — High| Standard[Standard assessment<br/>Questionnaire + certifications]
    Assess -->|Tier 3 — Medium| Basic[Basic assessment<br/>Certifications + self-attestation]
    Assess -->|Tier 4 — Low| Minimal[Minimal assessment<br/>Terms review only]
    
    Full --> Review[Security team review]
    Standard --> Review
    Basic --> Review
    Minimal --> Approve
    
    Review -->|Pass| Approve[Approve with conditions]
    Review -->|Fail| Remediate[Vendor must remediate<br/>before engagement]
    Remediate --> Review
    
    Approve --> Contract[Contract with security<br/>requirements + SLAs]
    Contract --> Monitor[Ongoing monitoring<br/>Annual reassessment]
    
    style Full fill:#e74c3c,color:#fff
    style Contract fill:#27ae60,color:#fff
```

### Vendor Tier Classification

| Tier | Criteria | Assessment Level | Reassessment |
|:----:|----------|:----------------:|:------------:|
| 1 | Processes PII/PHI, critical infrastructure access, cloud hosting | Full | Annual |
| 2 | Access to internal network, non-sensitive data processing | Standard | Annual |
| 3 | SaaS with limited data, no network access | Basic | Biennial |
| 4 | No data access, commodity services | Minimal | Contract renewal |

---

## Key Takeaways

1. **GRC is the bridge between security and business** — without it, security efforts lack direction
2. **Risk management is continuous** — the risk register is a living document, not a checkbox
3. **Compliance is not security** — compliance sets a minimum bar; security goes beyond
4. **Policies must be enforced** — a policy no one follows is worse than no policy (false sense of security)
5. **Audit preparation starts months before** — surprises during audits indicate program weakness
6. **Privacy regulations have teeth** — GDPR fines can reach 4% of global annual revenue

---

## Examples

| File | Description |
|------|-------------|
| [security-policy-template.md](examples/security-policy-template.md) | Information security policy template with key sections |
| [risk-register.md](examples/risk-register.md) | Detailed risk register with scoring and treatment plans |
