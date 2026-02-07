# 09 — Detection Engineering and Incident Response

## Overview

Detection engineering is the discipline of systematically building, testing, and maintaining threat detection capabilities. Incident response is the structured approach to handling security incidents from preparation through recovery. This section covers the MITRE ATT&CK framework, detection rule development, EDR concepts, the incident response lifecycle, digital forensics fundamentals, and post-incident activities.

---

## Table of Contents

1. [MITRE ATT&CK Framework](#mitre-attck-framework)
2. [Detection Engineering](#detection-engineering)
3. [Detection Rule Development](#detection-rule-development)
4. [Endpoint Detection and Response (EDR)](#endpoint-detection-and-response-edr)
5. [Incident Response Lifecycle](#incident-response-lifecycle)
6. [Digital Forensics Fundamentals](#digital-forensics-fundamentals)
7. [Post-Incident Activities](#post-incident-activities)
8. [Examples](#examples)

---

## MITRE ATT&CK Framework

ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge) is a globally accessible knowledge base of adversary behavior based on real-world observations. It provides a common language for describing attacks.

### ATT&CK Matrix Structure

```mermaid
graph TB
    subgraph "MITRE ATT&CK — Enterprise Matrix"
        T1[Reconnaissance] --> T2[Resource Development]
        T2 --> T3[Initial Access]
        T3 --> T4[Execution]
        T4 --> T5[Persistence]
        T5 --> T6[Privilege Escalation]
        T6 --> T7[Defense Evasion]
        T7 --> T8[Credential Access]
        T8 --> T9[Discovery]
        T9 --> T10[Lateral Movement]
        T10 --> T11[Collection]
        T11 --> T12[Command & Control]
        T12 --> T13[Exfiltration]
        T13 --> T14[Impact]
    end
    
    style T3 fill:#e74c3c,color:#fff
    style T6 fill:#e67e22,color:#fff
    style T8 fill:#f1c40f,color:#000
    style T10 fill:#e74c3c,color:#fff
    style T13 fill:#e74c3c,color:#fff
    style T14 fill:#c0392b,color:#fff
```

### Key Tactics and Detection Opportunities

| Tactic | Description | High-Value Techniques | Detection Data Source |
|--------|-------------|----------------------|---------------------|
| **Initial Access** | How adversary gets in | T1566 Phishing, T1190 Exploit Public App | Email gateway, WAF, IDS |
| **Execution** | How code runs | T1059 Command-Line, T1204 User Execution | Sysmon, EDR, script logs |
| **Persistence** | How adversary stays | T1053 Scheduled Task, T1547 Boot/Logon | Registry, cron, startup items |
| **Privilege Escalation** | How adversary gains higher access | T1068 Exploitation, T1078 Valid Accounts | Auth logs, process monitoring |
| **Defense Evasion** | How adversary hides | T1027 Obfuscation, T1070 Log Removal | Log integrity, process args |
| **Credential Access** | How adversary steals creds | T1003 OS Credential Dumping, T1110 Brute Force | LSASS access, auth logs |
| **Lateral Movement** | How adversary moves internally | T1021 Remote Services, T1080 Taint Shared Content | SMB logs, RDP logs, network |
| **Exfiltration** | How data leaves | T1048 Exfiltration Over Alt Protocol, T1567 Web Service | DLP, DNS, proxy, NetFlow |
| **Impact** | How adversary causes damage | T1486 Data Encrypted, T1489 Service Stop | File monitoring, service logs |

### Using ATT&CK for Detection Coverage

```mermaid
graph LR
    subgraph "ATT&CK-Based Detection Program"
        A[Map current detections<br/>to ATT&CK techniques] --> B[Identify coverage gaps<br/>across the matrix]
        B --> C[Prioritize gaps by<br/>threat intelligence]
        C --> D[Develop new detection<br/>rules for priority gaps]
        D --> E[Test rules against<br/>attack simulations]
        E --> F[Deploy and tune<br/>in production]
        F --> A
    end
    
    style B fill:#e74c3c,color:#fff
    style D fill:#27ae60,color:#fff
    style E fill:#3498db,color:#fff
```

---

## Detection Engineering

### Detection-as-Code

Modern detection engineering treats detection rules as software artifacts — version controlled, tested, peer-reviewed, and deployed via CI/CD.

```mermaid
flowchart LR
    Write[Write Detection Rule<br/>in code/YAML] --> Test[Unit Test<br/>Against known events]
    Test --> Review[Peer Review<br/>Pull request]
    Review --> Stage[Deploy to Staging<br/>Test with real data]
    Stage --> Tune[Tune Thresholds<br/>Reduce false positives]
    Tune --> Deploy[Deploy to Production<br/>SIEM/EDR]
    Deploy --> Monitor[Monitor Performance<br/>FP rate, detection rate]
    Monitor --> Iterate[Iterate<br/>Improve or retire]
    Iterate --> Write
    
    style Write fill:#3498db,color:#fff
    style Test fill:#27ae60,color:#fff
    style Deploy fill:#e74c3c,color:#fff
```

### Detection Types

| Type | Description | Strengths | Weaknesses |
|------|-------------|-----------|------------|
| **Signature-based** | Match on known IOCs (hashes, IPs, domains) | Fast, low FP for exact matches | Trivially bypassed by changing indicators |
| **Behavioral** | Detect TTPs regardless of specific indicators | Resilient to indicator changes | Higher false positive rate |
| **Statistical** | Detect anomalies from baseline | Catches novel attacks | Requires good baselines, alert fatigue |
| **ML-based** | Pattern recognition on large datasets | Scalable, finds subtle patterns | Black box, needs training data |
| **Threat-intel driven** | Match against curated threat feeds | Current, contextual | Reactive, misses novel threats |
| **Composite** | Combine multiple detection types | Defense in depth | Complex to maintain |

### Pyramid of Pain

David Bianco's Pyramid of Pain ranks indicators by how much pain they cause the adversary when defenders detect and block them:

```
            /\
           /  \
          / TTP \          ← Hardest to change (most painful for adversary)
         /  s    \
        /--------\
       / Proce-  \
      /  dures    \
     /-----------\
    / Network/   \
   / Host Arti-  \
  /   facts       \
 /----------------\
/ Tools            \       ← Moderate effort to change
/------------------\
/ Domain Names      \
/--------------------\
/ IP Addresses        \
/----------------------\
/ Hash Values           \  ← Trivial to change (least painful)
/________________________\
```

**Key insight**: Detect at the TOP of the pyramid (TTPs and behaviors) rather than the bottom (hashes and IPs) for lasting detection value.

---

## Detection Rule Development

### Rule Development Process

1. **Hypothesis**: What adversary behavior are we trying to detect?
2. **Data Requirement**: What logs/telemetry do we need?
3. **Logic Design**: What pattern distinguishes malicious from benign?
4. **Implementation**: Write the query/rule in SIEM or EDR
5. **Testing**: Validate against known-good and known-bad samples
6. **Tuning**: Adjust thresholds to minimize false positives
7. **Documentation**: Record purpose, logic, false positives, response steps

### Detection Rule Template

```yaml
# Detection Rule Specification
metadata:
  id: DET-2024-0042
  name: Suspicious PowerShell Download Cradle
  author: Detection Engineering Team
  created: 2024-11-15
  modified: 2024-11-15
  version: 1.0
  status: production

# MITRE ATT&CK Mapping
mitre:
  tactics:
    - Execution
    - Command and Control
  techniques:
    - T1059.001  # PowerShell
    - T1105      # Ingress Tool Transfer
  
# Detection Logic
detection:
  description: >
    Detects PowerShell commands that download and execute content from
    the internet, commonly used as initial infection vectors.
  
  data_sources:
    - Windows PowerShell Script Block Logging (Event 4104)
    - Sysmon Process Creation (Event 1)
    - EDR telemetry
  
  condition: >
    process.name == "powershell.exe" OR process.name == "pwsh.exe"
    AND command_line MATCHES any of:
      - "IEX(New-Object Net.WebClient).Download"
      - "Invoke-Expression"
      - "Invoke-WebRequest.*-OutFile"
      - "[System.Net.WebClient]"
      - "Start-BitsTransfer"
      - "certutil.*-urlcache"
      - "bitsadmin.*\/transfer"
    AND NOT process.parent IN known_legitimate_automation
  
  # Sigma format (platform-agnostic)
  sigma: |
    title: Suspicious PowerShell Download Cradle
    status: production
    logsource:
      category: process_creation
      product: windows
    detection:
      selection_process:
        Image|endswith:
          - '\powershell.exe'
          - '\pwsh.exe'
      selection_commands:
        CommandLine|contains:
          - 'IEX'
          - 'Invoke-Expression'
          - 'Invoke-WebRequest'
          - 'Net.WebClient'
          - 'Start-BitsTransfer'
          - 'DownloadString'
          - 'DownloadFile'
      filter_legitimate:
        ParentImage|endswith:
          - '\sccm\ccmexec.exe'
          - '\Microsoft\Intune\*'
      condition: selection_process and selection_commands and not filter_legitimate
    level: high

# Operational Context
operations:
  severity: high
  confidence: medium
  
  false_positives:
    - SCCM/Intune package deployment scripts
    - Chocolatey package manager
    - Legitimate admin scripts (should be whitelisted by hash or path)
  
  response_actions:
    - Check the URL being accessed — is it known malicious?
    - Examine downloaded content (sandbox analysis)
    - Review process tree — what spawned PowerShell?
    - Check if this is part of a known software deployment
    - If malicious, isolate host and check for persistence
  
  testing:
    true_positive_test: |
      # Safe test — download to null
      powershell -Command "IEX(New-Object Net.WebClient).DownloadString('http://httpbin.org/get')"
    expected_result: Alert should fire within 60 seconds
```

---

## Endpoint Detection and Response (EDR)

### EDR Capabilities

```mermaid
graph TB
    subgraph "EDR Platform Capabilities"
        COLLECT[Telemetry Collection<br/>Process, file, network, registry]
        DETECT[Detection Engine<br/>Behavioral rules + ML]
        RESPOND[Response Actions<br/>Isolate, kill, quarantine]
        HUNT[Threat Hunting<br/>Historical search]
        FORENSIC[Forensics<br/>Timeline, artifacts]
    end
    
    Agent[EDR Agent<br/>on endpoint] --> COLLECT
    COLLECT --> DETECT
    DETECT --> RESPOND
    COLLECT --> HUNT
    COLLECT --> FORENSIC
    
    style DETECT fill:#e74c3c,color:#fff
    style RESPOND fill:#e67e22,color:#fff
```

### EDR Telemetry Sources

| Telemetry | What It Captures | Detection Use |
|-----------|-----------------|---------------|
| Process creation | Name, path, args, parent, user | Execution patterns, LOLBins |
| File operations | Create, modify, delete, rename | Ransomware, dropper activity |
| Network connections | Source, dest, port, protocol | C2 beaconing, lateral movement |
| Registry changes | Key create, modify, delete | Persistence mechanisms |
| DNS queries | Domain, type, response | C2 domains, tunneling |
| Module loading | DLLs loaded by processes | DLL hijacking, injection |
| Script execution | PowerShell, WMI, VBS content | Fileless malware |

### Major EDR Platforms

| Platform | Vendor | Key Strengths |
|----------|--------|--------------|
| CrowdStrike Falcon | CrowdStrike | Cloud-native, strong threat intel |
| Microsoft Defender for Endpoint | Microsoft | Deep Windows integration, included with E5 |
| SentinelOne | SentinelOne | Autonomous AI response, rollback |
| Carbon Black | VMware/Broadcom | Process recording, strong hunting |
| Elastic Security | Elastic | Open rules, customizable, SIEM+EDR |
| Wazuh | Wazuh | Open source, agent-based, HIDS |

---

## Incident Response Lifecycle

### NIST SP 800-61 Framework

```mermaid
graph LR
    subgraph "Incident Response Lifecycle"
        P[1. Preparation<br/>Plans, tools, training]
        DnA[2. Detection &<br/>Analysis]
        CER[3. Containment,<br/>Eradication &<br/>Recovery]
        PA[4. Post-Incident<br/>Activity]
    end
    
    P --> DnA
    DnA --> CER
    CER --> PA
    PA --> P
    
    DnA <-->|Re-analysis<br/>during containment| CER
    
    style P fill:#3498db,color:#fff
    style DnA fill:#e67e22,color:#fff
    style CER fill:#e74c3c,color:#fff
    style PA fill:#27ae60,color:#fff
```

### Phase 1: Preparation

| Preparation Item | Description |
|-----------------|-------------|
| IR Plan | Documented procedures approved by leadership |
| IR Team | Defined roles: Incident Commander, Analysts, Communications, Legal |
| Communication Plan | Internal escalation + external notification (regulators, customers) |
| Tools & Access | SIEM, EDR, forensic tools, admin credentials ready |
| Training | Tabletop exercises quarterly, full simulations annually |
| Retainers | External IR firm on retainer for surge capacity |
| Contact Lists | Up-to-date contacts for all stakeholders, law enforcement |

### Phase 2: Detection & Analysis

```mermaid
flowchart TB
    subgraph "Detection & Analysis"
        Detect[Alert/Report received] --> Validate[Validate — is this real?]
        Validate --> Classify[Classify incident type<br/>Malware, phishing, breach,<br/>insider, DDoS, ransomware]
        Classify --> Scope[Determine scope<br/>How many systems?<br/>What data affected?]
        Scope --> Severity[Assign severity<br/>P1/P2/P3/P4]
        Severity --> Timeline[Build initial timeline<br/>First known activity → detection]
        Timeline --> IOCs[Extract IOCs<br/>IPs, domains, hashes, TTPs]
        IOCs --> Document[Document findings<br/>Update incident ticket]
    end
    
    style Detect fill:#f39c12,color:#000
    style Scope fill:#e74c3c,color:#fff
    style IOCs fill:#3498db,color:#fff
```

### Phase 3: Containment, Eradication & Recovery

| Sub-Phase | Actions |
|-----------|---------|
| **Short-term Containment** | Isolate affected hosts, block malicious IPs/domains, disable compromised accounts |
| **Evidence Preservation** | Image affected systems, capture memory, preserve logs before any changes |
| **Long-term Containment** | Apply temporary mitigations while maintaining business operations |
| **Eradication** | Remove malware, close attack vector, patch vulnerability, reset credentials |
| **Recovery** | Restore from clean backups, rebuild compromised systems, monitor closely |
| **Verification** | Confirm threat is eliminated, monitor for re-compromise indicators |

### Phase 4: Post-Incident Activity

Covered in detail in the [Post-Incident Activities](#post-incident-activities) section.

---

## Digital Forensics Fundamentals

### Order of Volatility

Collect evidence in order from most volatile to least volatile:

```
1. CPU registers, cache          (seconds)
2. RAM / running processes       (power off = lost)
3. Network connections           (active state)
4. Temporary files / swap        (may be overwritten)
5. Disk contents                 (persistent)
6. Remote logging / monitoring   (centralized)
7. Physical configuration        (hardware)
8. Archival media / backups      (cold storage)
```

### Forensic Process

```mermaid
flowchart LR
    Identify[1. Identify<br/>What to collect] --> Preserve[2. Preserve<br/>Prevent modification]
    Preserve --> Collect[3. Collect<br/>Forensic imaging]
    Collect --> Analyze[4. Analyze<br/>Timeline, artifacts]
    Analyze --> Report[5. Report<br/>Document findings]
    Report --> Present[6. Present<br/>Communicate results]
    
    style Preserve fill:#e74c3c,color:#fff
    style Collect fill:#e67e22,color:#fff
```

### Key Forensic Artifacts (Windows)

| Artifact | Location | Evidence Type |
|----------|----------|---------------|
| Prefetch | `C:\Windows\Prefetch\` | Program execution history |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve` | Program execution + file hashes |
| ShimCache | `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache` | Program execution |
| NTFS $MFT | Volume root | File system metadata, timestamps |
| USN Journal | `$Extend\$UsnJrnl` | File system changes |
| Event Logs | `C:\Windows\System32\winevt\Logs\` | Authentication, process, network |
| Registry hives | `C:\Windows\System32\config\` | Persistence, user activity |
| Browser history | `%AppData%\Local\{browser}\` | Web activity, downloads |
| PowerShell logs | Event Log + transcript files | Script execution |

### Key Forensic Artifacts (Linux)

| Artifact | Location | Evidence Type |
|----------|----------|---------------|
| Auth logs | `/var/log/auth.log` or `/var/log/secure` | Authentication events |
| Syslog | `/var/log/syslog` or `/var/log/messages` | System events |
| Bash history | `~/.bash_history` | Command history |
| Cron jobs | `/var/spool/cron/`, `/etc/crontab` | Scheduled tasks (persistence) |
| SSH keys | `~/.ssh/authorized_keys` | Unauthorized access |
| Process info | `/proc/` | Running processes, network |
| Systemd | `/etc/systemd/system/` | Service persistence |
| File timestamps | `stat`, `find -newer` | File modification timeline |

### Timeline Analysis

```bash
# Create a super-timeline using plaso/log2timeline
log2timeline.py --storage-file timeline.plaso /path/to/disk_image.E01

# Filter and export to CSV
psort.py -o l2tcsv -w timeline.csv timeline.plaso \
    "date > '2024-11-10 00:00:00' AND date < '2024-11-16 00:00:00'"

# Key things to look for in timeline:
# - First known malicious activity (patient zero)
# - Persistence mechanisms installed
# - Lateral movement (logons from compromised host)
# - Data staging and exfiltration
# - Cleanup/anti-forensic actions by attacker
```

---

## Post-Incident Activities

### Lessons Learned / Post-Mortem

Every significant incident should have a blameless post-mortem within 5 business days of resolution.

**Post-Mortem Agenda**:

1. **Incident Summary** — What happened in 3-5 sentences
2. **Timeline** — Detailed chronological reconstruction
3. **Root Cause** — How did the adversary get in? What allowed them to succeed?
4. **Detection Gap** — Why didn't we catch this sooner?
5. **Response Assessment** — What went well? What could be improved?
6. **Action Items** — Specific, assignable, measurable improvements

### Improvement Categories

| Category | Examples |
|----------|---------|
| **Detection** | New SIEM rules, additional log sources, improved correlation |
| **Prevention** | Patch management, configuration hardening, access control |
| **Response** | Updated playbooks, better tooling, faster containment procedures |
| **Training** | Security awareness, phishing simulations, tabletop exercises |
| **Architecture** | Network segmentation, zero trust, stronger authentication |

---

## Key Takeaways

1. **MITRE ATT&CK is the common language** — map all detections and incidents to it
2. **Detect behaviors, not just indicators** — aim for the top of the Pyramid of Pain
3. **Detection-as-code is essential** — version control, test, and CI/CD your rules
4. **EDR is your most powerful endpoint tool** — but it requires tuning and monitoring
5. **Incident response is a lifecycle** — preparation determines your success during a crisis
6. **Forensics requires discipline** — preserve evidence before analyzing
7. **Post-mortems drive improvement** — every incident is a learning opportunity

---

## Examples

| File | Description |
|------|-------------|
| [detection-rules-sigma.md](examples/detection-rules-sigma.md) | Sigma detection rules for high-priority ATT&CK techniques |
| [incident-response-playbook.md](examples/incident-response-playbook.md) | IR playbooks for ransomware, phishing, and data breach scenarios |
