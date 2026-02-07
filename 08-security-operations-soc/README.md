# 08 — Security Operations Center (SOC)

## Overview

A Security Operations Center (SOC) is the centralized function responsible for continuously monitoring, detecting, analyzing, and responding to cybersecurity incidents. This section covers SOC organizational models, log collection and management, SIEM concepts, alert triage workflows, threat intelligence integration, and operational metrics.

---

## Table of Contents

1. [SOC Organizational Models](#soc-organizational-models)
2. [SOC Roles and Responsibilities](#soc-roles-and-responsibilities)
3. [Log Collection Architecture](#log-collection-architecture)
4. [SIEM — Security Information and Event Management](#siem--security-information-and-event-management)
5. [Alert Triage Workflow](#alert-triage-workflow)
6. [Threat Intelligence](#threat-intelligence)
7. [SOC Metrics and KPIs](#soc-metrics-and-kpis)
8. [SOC Maturity Model](#soc-maturity-model)
9. [Examples](#examples)

---

## SOC Organizational Models

| Model | Description | Best For |
|-------|-------------|----------|
| **In-house SOC** | Fully staffed internal team | Large enterprises with budget and talent |
| **Virtual SOC** | Part-time analysts, activated on demand | Smaller organizations |
| **Hybrid SOC** | Internal Tier 2/3 + outsourced Tier 1 | Mid-size orgs balancing cost and control |
| **MSSP/MDR** | Fully outsourced to managed service provider | Organizations without security staff |
| **Fusion Center** | SOC + threat intel + IR + vulnerability mgmt | Mature organizations |

---

## SOC Roles and Responsibilities

### Tiered Model

```mermaid
graph TB
    subgraph "SOC Tier Structure"
        T1[Tier 1 — SOC Analyst<br/>Alert triage, initial investigation<br/>24/7 coverage]
        T2[Tier 2 — Incident Responder<br/>Deep investigation, containment<br/>Malware analysis, forensics]
        T3[Tier 3 — Threat Hunter / Engineer<br/>Proactive hunting, detection engineering<br/>SIEM tuning, tool development]
        TL[SOC Manager<br/>Operations, staffing, metrics<br/>Stakeholder communication]
        TI[Threat Intel Analyst<br/>IOC management, threat feeds<br/>Adversary tracking]
    end
    
    Alert[Security Alert] --> T1
    T1 -->|Escalation| T2
    T2 -->|Escalation| T3
    T3 -->|Hunt findings| T2
    TI -->|Context| T1
    TI -->|Context| T2
    TL --> T1
    TL --> T2
    TL --> T3
    
    style T1 fill:#3498db,color:#fff
    style T2 fill:#e67e22,color:#fff
    style T3 fill:#e74c3c,color:#fff
    style TL fill:#9b59b6,color:#fff
    style TI fill:#27ae60,color:#fff
```

### Responsibility Matrix

| Function | Tier 1 | Tier 2 | Tier 3 | Manager |
|----------|:------:|:------:|:------:|:-------:|
| Alert triage | ✅ Primary | Escalated | — | — |
| Initial investigation | ✅ Primary | Review | — | — |
| Deep-dive investigation | — | ✅ Primary | Support | — |
| Malware analysis | — | Basic | ✅ Primary | — |
| Incident containment | — | ✅ Primary | Advise | Approve |
| Detection rule authoring | — | — | ✅ Primary | Review |
| Threat hunting | — | — | ✅ Primary | Prioritize |
| SIEM tuning | — | Suggest | ✅ Primary | — |
| Metrics/reporting | — | — | — | ✅ Primary |
| Playbook development | — | Contribute | ✅ Primary | Approve |

---

## Log Collection Architecture

### What to Collect

| Source Category | Examples | Priority | Retention |
|----------------|----------|:--------:|:---------:|
| Authentication | AD/LDAP, SSO, VPN, MFA | Critical | 1 year |
| Network | Firewall, DNS, proxy, flow logs | Critical | 90 days |
| Endpoint | EDR, antivirus, sysmon, osquery | Critical | 90 days |
| Cloud | CloudTrail, Azure Activity, GCP Audit | Critical | 1 year |
| Application | Web server, API logs, WAF | High | 90 days |
| Email | Mail gateway, phishing reports | High | 1 year |
| Database | Query logs, admin actions | Medium | 90 days |
| Container/K8s | Audit logs, Falco alerts | High | 90 days |

### Collection Architecture

```mermaid
flowchart TB
    subgraph "Log Sources"
        FW[Firewalls<br/>Syslog/CEF]
        EP[Endpoints<br/>EDR agents]
        SRV[Servers<br/>Syslog/Beats]
        CLD[Cloud<br/>API/S3/EventHub]
        APP[Applications<br/>Structured JSON]
        K8S[Kubernetes<br/>Audit logs]
    end
    
    subgraph "Collection Layer"
        SL[Syslog Collector<br/>rsyslog / syslog-ng]
        FB[Log Shippers<br/>Filebeat / Fluentd / Vector]
        API[API Collectors<br/>Cloud connectors]
    end
    
    subgraph "Processing Layer"
        LS[Log Processing<br/>Logstash / Cribl / Vector]
        NORM[Normalization<br/>Parse → Enrich → Transform]
        FILT[Filtering<br/>Drop noise, route by type]
    end
    
    subgraph "Storage & Analysis"
        SIEM[SIEM Platform<br/>Splunk / Elastic / Sentinel]
        DL[Data Lake<br/>S3 / Azure Blob<br/>Long-term retention]
        SOAR[SOAR Platform<br/>Automated response]
    end
    
    FW --> SL
    EP --> FB
    SRV --> FB
    CLD --> API
    APP --> FB
    K8S --> FB
    
    SL --> LS
    FB --> LS
    API --> LS
    
    LS --> NORM
    NORM --> FILT
    FILT --> SIEM
    FILT --> DL
    SIEM --> SOAR
    
    style SIEM fill:#e74c3c,color:#fff
    style DL fill:#3498db,color:#fff
    style SOAR fill:#27ae60,color:#fff
```

### Log Normalization — Common Schema

Normalizing logs to a common schema (like ECS — Elastic Common Schema, or OCSF) enables cross-source correlation.

```json
{
    "timestamp": "2024-11-15T08:30:45.123Z",
    "event": {
        "kind": "alert",
        "category": ["authentication"],
        "type": ["start"],
        "outcome": "failure",
        "action": "logon-failed",
        "severity": 3
    },
    "source": {
        "ip": "198.51.100.45",
        "geo": {
            "country_name": "Romania",
            "city_name": "Bucharest"
        }
    },
    "destination": {
        "ip": "10.0.1.50",
        "port": 3389
    },
    "user": {
        "name": "admin",
        "domain": "CORP"
    },
    "host": {
        "name": "dc01.corp.example.com",
        "os": {
            "name": "Windows Server 2022"
        }
    },
    "observer": {
        "name": "fw-edge-01",
        "type": "firewall",
        "vendor": "Palo Alto"
    }
}
```

---

## SIEM — Security Information and Event Management

### SIEM Core Functions

```mermaid
graph LR
    subgraph "SIEM Platform"
        INGEST[Log Ingestion<br/>Parse & index]
        CORR[Correlation Engine<br/>Rules & ML]
        SEARCH[Search & Query<br/>Ad-hoc investigation]
        DASH[Dashboards<br/>Operational visibility]
        CASE[Case Management<br/>Incident tracking]
        REPORT[Reporting<br/>Compliance & metrics]
    end
    
    Logs[Log Sources] --> INGEST
    INGEST --> CORR
    INGEST --> SEARCH
    CORR --> DASH
    CORR --> CASE
    SEARCH --> CASE
    CASE --> REPORT
    
    TI[Threat Intel Feeds] --> CORR
    
    style CORR fill:#e74c3c,color:#fff
    style CASE fill:#e67e22,color:#fff
```

### SIEM Platforms Comparison

| Platform | Type | Query Language | Strengths | Weaknesses |
|----------|------|---------------|-----------|------------|
| **Splunk** | Commercial | SPL | Powerful search, mature ecosystem | Expensive at scale |
| **Microsoft Sentinel** | Cloud-native | KQL | Azure integration, pay-per-use | Azure-centric |
| **Elastic SIEM** | Open/Commercial | EQL/KQL | Flexible, open core | Requires tuning expertise |
| **Google Chronicle** | Cloud-native | YARA-L | Massive scale, fixed pricing | Newer, smaller ecosystem |
| **CrowdStrike LogScale** | Cloud-native | LogScale QL | Fast ingestion, compression | Newer SIEM features |
| **Wazuh** | Open source | Custom | Free, agent-based | Limited correlation |

### Correlation Rule Example (Splunk SPL)

```spl
# Detect brute force: 10+ failed logins from same source in 5 minutes
index=auth sourcetype=windows:security EventCode=4625
| bucket _time span=5m
| stats count as failed_attempts 
        dc(TargetUserName) as targeted_users 
        values(TargetUserName) as usernames
        by _time, IpAddress
| where failed_attempts >= 10
| eval severity=case(
    failed_attempts >= 50 AND targeted_users >= 5, "critical",
    failed_attempts >= 20, "high",
    failed_attempts >= 10, "medium"
)
| table _time, IpAddress, failed_attempts, targeted_users, usernames, severity
```

### Correlation Rule Example (Elastic EQL)

```eql
/* Detect credential dumping: LSASS memory access */
sequence by host.name with maxspan=5m
  [process where event.type == "start" and 
   process.name in ("procdump.exe", "rundll32.exe", "mimikatz.exe", "taskmgr.exe")]
  [process where event.type == "access" and 
   process.name == "lsass.exe" and 
   not user.name in ("SYSTEM", "LOCAL SERVICE")]
```

### Correlation Rule Example (Microsoft Sentinel KQL)

```kql
// Detect impossible travel: logins from distant locations within 1 hour
let threshold_km = 500;
let threshold_time = 1h;
SigninLogs
| where ResultType == 0 // successful logins only
| extend City = tostring(LocationDetails.city),
         Lat = toreal(LocationDetails.geoCoordinates.latitude),
         Long = toreal(LocationDetails.geoCoordinates.longitude)
| sort by UserPrincipalName asc, TimeGenerated asc
| extend prev_time = prev(TimeGenerated),
         prev_lat = prev(Lat),
         prev_long = prev(Long),
         prev_city = prev(City),
         prev_user = prev(UserPrincipalName)
| where UserPrincipalName == prev_user
| extend time_diff = datetime_diff('minute', TimeGenerated, prev_time)
| extend distance_km = geo_distance_2points(Long, Lat, prev_long, prev_lat) / 1000
| where distance_km > threshold_km and time_diff < 60
| project TimeGenerated, UserPrincipalName, City, prev_city, 
          distance_km=round(distance_km), time_diff_min=time_diff,
          IPAddress, AppDisplayName
```

---

## Alert Triage Workflow

### Triage Decision Flow

```mermaid
flowchart TB
    Alert[New Alert] --> Validate{Is alert<br/>valid?}
    Validate -->|No — Known false positive| FP[Close as False Positive<br/>Tune detection rule]
    Validate -->|Yes| Context[Gather Context<br/>User? Asset? History?]
    Context --> Severity{Assess<br/>severity}
    
    Severity -->|Critical/High| Escalate[Escalate to Tier 2<br/>Create incident]
    Severity -->|Medium| Investigate[Investigate<br/>Timeline analysis]
    Severity -->|Low/Info| Document[Document & Close<br/>Update baseline]
    
    Investigate --> Malicious{Is activity<br/>malicious?}
    Malicious -->|Yes| Escalate
    Malicious -->|No — Benign| Benign[Close as True Positive<br/>Benign activity]
    Malicious -->|Uncertain| Enrich[Enrich with threat intel<br/>Check additional logs]
    Enrich --> Malicious
    
    Escalate --> Contain[Containment<br/>Block IP, disable account,<br/>isolate host]
    Contain --> IR[Incident Response<br/>Full investigation]
    
    style Alert fill:#f39c12,color:#000
    style Escalate fill:#e74c3c,color:#fff
    style FP fill:#95a5a6,color:#fff
    style Document fill:#95a5a6,color:#fff
    style Contain fill:#e74c3c,color:#fff
```

### Triage Checklist

For every alert, a Tier 1 analyst should answer:

1. **What happened?** — Read the alert description and raw log events
2. **Who is involved?** — Source user, destination user, service accounts
3. **Where did it happen?** — Source IP/host, destination IP/host, cloud region
4. **When did it happen?** — Event time, duration, recurrence pattern
5. **Is this expected?** — Check with asset owner, verify maintenance windows
6. **Is there corroborating evidence?** — Check other log sources for the same entity
7. **Has this been seen before?** — Check previous incidents, threat intel
8. **What is the business impact?** — Which systems/data are affected

### Alert Severity Classification

| Severity | Definition | Response Time | Example |
|:--------:|-----------|:-------------:|---------|
| P1 — Critical | Active compromise, data exfiltration | 15 minutes | Ransomware execution, C2 communication |
| P2 — High | Likely compromise, needs investigation | 1 hour | Successful brute force, lateral movement |
| P3 — Medium | Suspicious activity, potential threat | 4 hours | Failed login spike, suspicious DNS query |
| P4 — Low | Informational, policy violation | 24 hours | Software installation, USB device usage |

---

## Threat Intelligence

### Intelligence Types

| Type | Description | Example | Consumer |
|------|-------------|---------|----------|
| **Strategic** | High-level trends and adversary motivations | APT group targeting healthcare sector | Executive, CISO |
| **Tactical** | TTPs (Tactics, Techniques, Procedures) | Adversary uses DLL side-loading for persistence | Detection engineers |
| **Operational** | Details about specific attacks | Campaign targeting Exchange servers this week | SOC analysts, IR |
| **Technical** | Machine-readable IOCs | IP addresses, file hashes, domains | SIEM, EDR, firewall |

### Intelligence Lifecycle

```mermaid
graph LR
    A[1. Requirements<br/>What do we need to know?] --> B[2. Collection<br/>OSINT, feeds, ISACs]
    B --> C[3. Processing<br/>Parse, normalize, deduplicate]
    C --> D[4. Analysis<br/>Contextualize, correlate]
    D --> E[5. Dissemination<br/>Alerts, reports, briefings]
    E --> F[6. Feedback<br/>Was it useful? What's missing?]
    F --> A
    
    style A fill:#3498db,color:#fff
    style D fill:#e74c3c,color:#fff
    style E fill:#27ae60,color:#fff
```

### Common Threat Intel Feeds

| Feed | Type | Cost | Format |
|------|------|------|--------|
| MITRE ATT&CK | TTP framework | Free | STIX/TAXII |
| AlienVault OTX | IOCs + pulses | Free | STIX/JSON |
| Abuse.ch (URLhaus, MalBazaar) | Malware IOCs | Free | CSV/JSON |
| VirusTotal | File/URL analysis | Free tier + paid | API |
| Shodan | Internet exposure | Free tier + paid | API |
| CrowdStrike Intel | Full spectrum | Commercial | API/STIX |
| Recorded Future | Full spectrum | Commercial | API/STIX |
| ISAC feeds | Industry-specific | Membership | STIX/TAXII |

---

## SOC Metrics and KPIs

### Operational Metrics

| Metric | Definition | Target | Why It Matters |
|--------|-----------|:------:|----------------|
| **MTTD** (Mean Time to Detect) | Time from intrusion to detection | < 24 hours | Shorter = less damage |
| **MTTR** (Mean Time to Respond) | Time from detection to containment | < 4 hours | Limits blast radius |
| **MTTA** (Mean Time to Acknowledge) | Time from alert to analyst review | < 15 min (P1) | SLA compliance |
| **Alert Volume** | Total alerts per day/week | Track trend | Capacity planning |
| **True Positive Rate** | % of alerts that are real incidents | > 40% | Detection quality |
| **False Positive Rate** | % of alerts that are noise | < 60% | Analyst fatigue |
| **Escalation Rate** | % of T1 alerts escalated to T2 | 10-20% | Triage effectiveness |
| **Dwell Time** | Duration adversary is in environment | < 7 days | Industry benchmark |

### SOC Dashboard Layout

```
┌─────────────────────────────────────────────────────────────┐
│                    SOC OPERATIONS DASHBOARD                  │
├──────────────┬──────────────┬──────────────┬────────────────┤
│  Open Alerts │   Active     │    MTTD      │    MTTR        │
│     247      │  Incidents: 3│   4.2 hours  │   2.1 hours    │
├──────────────┴──────────────┴──────────────┴────────────────┤
│  Alert Trend (Last 7 Days)                                   │
│  Mon: ████████░░ 180    Thu: ██████████ 250                  │
│  Tue: █████████░ 220    Fri: ████████░░ 190                  │
│  Wed: ███████░░░ 160    Sat: ████░░░░░░ 90                   │
├──────────────────────────────────────────────────────────────┤
│  Top Alert Categories          │  Alerts by Severity          │
│  1. Brute Force (32%)          │  Critical: ██ 12             │
│  2. Malware (18%)              │  High:     █████ 45          │
│  3. Phishing (15%)             │  Medium:   ████████ 110      │
│  4. Policy Violation (12%)     │  Low:      ████████░ 80      │
│  5. Anomalous Auth (10%)       │                              │
├──────────────────────────────────────────────────────────────┤
│  Active Incidents                                             │
│  INC-2024-0891  P1  Ransomware — Finance Dept  [Containing]  │
│  INC-2024-0890  P2  Phishing Campaign          [Investigating│
│  INC-2024-0889  P3  Suspicious PowerShell      [Monitoring]   │
└──────────────────────────────────────────────────────────────┘
```

---

## SOC Maturity Model

```mermaid
graph LR
    subgraph "SOC Maturity Levels"
        L1[Level 1<br/>Reactive<br/>Ad-hoc monitoring<br/>No formal process]
        L2[Level 2<br/>Proactive<br/>SIEM deployed<br/>Basic playbooks]
        L3[Level 3<br/>Managed<br/>Formal IR process<br/>Threat intel integration]
        L4[Level 4<br/>Optimized<br/>Automation/SOAR<br/>Threat hunting]
        L5[Level 5<br/>Innovative<br/>ML-driven detection<br/>Predictive capabilities]
    end
    
    L1 --> L2 --> L3 --> L4 --> L5
    
    style L1 fill:#e74c3c,color:#fff
    style L2 fill:#e67e22,color:#fff
    style L3 fill:#f1c40f,color:#000
    style L4 fill:#2ecc71,color:#fff
    style L5 fill:#3498db,color:#fff
```

| Capability | Level 1 | Level 2 | Level 3 | Level 4 | Level 5 |
|-----------|---------|---------|---------|---------|---------|
| Monitoring | Periodic log review | 24/7 monitoring | Cross-source correlation | Behavioral analytics | Predictive detection |
| Detection | Manual review | Signature-based | Threat intel enriched | Hunt-driven rules | ML anomaly detection |
| Response | Ad-hoc | Basic playbooks | Formal IR with SLA | SOAR automated | Autonomous containment |
| Intelligence | None | IOC feeds | TTP-based analysis | Adversary profiling | Predictive intelligence |
| Metrics | None | Basic counts | SLA-driven KPIs | Trend analysis | Continuous optimization |

---

## Key Takeaways

1. **SOC is people, process, and technology** — tools alone don't make a SOC
2. **Log collection must be comprehensive** — you can't detect what you can't see
3. **Normalization enables correlation** — use a common schema across all sources
4. **Triage is the most critical skill** — separating signal from noise prevents analyst burnout
5. **Threat intelligence provides context** — it turns alerts into understanding
6. **Metrics drive improvement** — measure MTTD, MTTR, and false positive rates continuously

---

## Examples

| File | Description |
|------|-------------|
| [siem-correlation-rules.yaml](examples/siem-correlation-rules.yaml) | Production SIEM correlation rules for common attack scenarios |
| [soc-runbook.md](examples/soc-runbook.md) | SOC analyst runbook for triage, investigation, and escalation |
