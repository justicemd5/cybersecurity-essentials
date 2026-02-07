# 12 — Advanced Topics

## Overview

This section covers advanced cybersecurity domains for practitioners ready to go deeper: offensive security, penetration testing methodologies, red and purple teaming, threat hunting, malware analysis fundamentals, AI/ML security considerations, and software supply chain security. These topics build on all previous sections and represent the cutting edge of the discipline.

---

## Table of Contents

1. [Offensive Security Foundations](#offensive-security-foundations)
2. [Penetration Testing Methodology](#penetration-testing-methodology)
3. [Red Teaming and Purple Teaming](#red-teaming-and-purple-teaming)
4. [Threat Hunting](#threat-hunting)
5. [Malware Analysis Fundamentals](#malware-analysis-fundamentals)
6. [AI/ML Security](#aiml-security)
7. [Software Supply Chain Security](#software-supply-chain-security)
8. [Zero Trust Architecture](#zero-trust-architecture)
9. [Examples](#examples)

---

## Offensive Security Foundations

### Ethical Hacking Principles

| Principle | Description |
|-----------|-------------|
| **Authorization** | Always have written permission (scope, rules of engagement, emergency contacts) |
| **Scope** | Only test systems explicitly in scope — never exceed boundaries |
| **Do No Harm** | Avoid actions that could cause denial of service or data loss |
| **Confidentiality** | Findings are confidential; report only to authorized parties |
| **Documentation** | Log all actions with timestamps for reproducibility and legal protection |

### Attack Lifecycle

```mermaid
graph LR
    Recon[1. Reconnaissance<br/>OSINT, network scanning]
    Enum[2. Enumeration<br/>Service fingerprinting,<br/>vulnerability identification]
    Exploit[3. Exploitation<br/>Initial access,<br/>foothold established]
    Post[4. Post-Exploitation<br/>Privilege escalation,<br/>lateral movement]
    Exfil[5. Objectives<br/>Data access/exfil,<br/>persistence]
    Report[6. Reporting<br/>Findings, evidence,<br/>recommendations]
    
    Recon --> Enum --> Exploit --> Post --> Exfil --> Report
    
    style Exploit fill:#e74c3c,color:#fff
    style Post fill:#e67e22,color:#fff
    style Report fill:#27ae60,color:#fff
```

### Essential Offensive Tools

| Category | Tool | Purpose |
|----------|------|---------|
| **Reconnaissance** | Nmap, Masscan, Shodan | Network discovery and port scanning |
| **Web Testing** | Burp Suite, OWASP ZAP | Web application vulnerability testing |
| **Exploitation** | Metasploit, Cobalt Strike | Exploitation framework and C2 |
| **Post-Exploitation** | BloodHound, Mimikatz, Rubeus | AD enumeration, credential extraction |
| **Password** | Hashcat, John the Ripper | Password hash cracking |
| **Networking** | Responder, Impacket, CrackMapExec | Network protocol attacks, lateral movement |
| **Wireless** | Aircrack-ng, Bettercap | Wireless network testing |
| **Social Engineering** | Gophish, SET | Phishing campaigns, pretexting |

---

## Penetration Testing Methodology

### Test Types

| Type | Knowledge | Simulates | Duration |
|------|:---------:|-----------|:--------:|
| **Black Box** | No internal knowledge | External attacker | 2–4 weeks |
| **Gray Box** | Some internal info (credentials, network diagram) | Insider or compromised external | 1–3 weeks |
| **White Box** | Full access (source code, architecture, credentials) | Full security assessment | 2–4 weeks |

### Methodology Frameworks

| Framework | Scope | Description |
|-----------|-------|-------------|
| **PTES** (Penetration Testing Execution Standard) | General | 7-phase methodology: intel gathering → threat modeling → vuln analysis → exploitation → post-exploitation → reporting |
| **OWASP Testing Guide** | Web Applications | Comprehensive web app testing methodology (11 categories, 91 tests) |
| **OSSTMM** | General | Open-Source Security Testing Methodology Manual |
| **NIST SP 800-115** | Technical | Technical Guide to Information Security Testing and Assessment |

### Penetration Test Phases

```mermaid
flowchart TB
    subgraph "Phase 1: Pre-Engagement"
        PE1[Define scope and rules of engagement]
        PE2[Legal authorization obtained]
        PE3[Emergency contacts established]
        PE4[Testing infrastructure prepared]
    end
    
    subgraph "Phase 2: Reconnaissance"
        R1[Passive OSINT<br/>DNS, WHOIS, LinkedIn, GitHub]
        R2[Active scanning<br/>Port scanning, service enumeration]
        R3[Vulnerability identification<br/>CVE mapping, misconfigurations]
    end
    
    subgraph "Phase 3: Exploitation"
        E1[Exploit vulnerabilities<br/>Web, network, social engineering]
        E2[Establish foothold<br/>Reverse shell, web shell]
        E3[Escalate privileges<br/>Local admin → Domain Admin]
    end
    
    subgraph "Phase 4: Post-Exploitation"
        PX1[Lateral movement<br/>Pivot to other systems]
        PX2[Data identification<br/>Crown jewels access]
        PX3[Persistence<br/>Demonstrate long-term access]
    end
    
    subgraph "Phase 5: Reporting"
        RP1[Document all findings with evidence]
        RP2[Risk-rate each finding]
        RP3[Provide remediation guidance]
        RP4[Executive and technical reports]
    end
    
    PE1 --> PE2 --> PE3 --> PE4
    PE4 --> R1 --> R2 --> R3
    R3 --> E1 --> E2 --> E3
    E3 --> PX1 --> PX2 --> PX3
    PX3 --> RP1 --> RP2 --> RP3 --> RP4
```

### Common Findings and Severity

| Finding | Typical Severity | MITRE ATT&CK | Impact |
|---------|:----------------:|:------------:|--------|
| Default/weak credentials | Critical | T1078 | Unauthorized access |
| SQL injection | Critical | T1190 | Data breach |
| Unpatched public-facing services | Critical | T1190 | Remote code execution |
| Kerberoastable service accounts | High | T1558.003 | Domain compromise path |
| LLMNR/NBT-NS poisoning | High | T1557.001 | Credential theft |
| Missing SMB signing | Medium | T1557 | Relay attacks |
| Excessive Active Directory privileges | High | T1078 | Lateral movement |
| Weak password policy | Medium | T1110 | Brute force success |

---

## Red Teaming and Purple Teaming

### Red Team vs. Penetration Test

| Aspect | Penetration Test | Red Team |
|--------|:----------------:|:--------:|
| **Objective** | Find as many vulnerabilities as possible | Test detection and response capabilities |
| **Scope** | Defined systems and applications | Organization-wide (agreed objectives) |
| **Stealth** | Not required | Essential — simulate real adversary |
| **Duration** | 1–4 weeks | 1–6 months |
| **Blue team awareness** | Usually aware | Usually unaware |
| **Success metric** | Vulnerabilities found | Objectives achieved without detection |
| **Adversary simulation** | Generic techniques | Specific threat actor TTPs |

### Purple Team Model

```mermaid
graph TB
    subgraph "Purple Team Exercise"
        RT[Red Team<br/>Execute attack TTPs]
        BT[Blue Team<br/>Detect and respond]
        PT[Purple Team Facilitator<br/>Coordinate, document, optimize]
    end
    
    RT -->|Execute technique| Attack[Attack Simulation<br/>e.g., T1003 LSASS dump]
    Attack -->|Observe| BT
    BT -->|Detection result| PT
    RT -->|What we did| PT
    
    PT -->|Gap identified| Improve[Improve Detection<br/>New rule, better visibility]
    PT -->|Validated| Document[Document Coverage<br/>ATT&CK heatmap update]
    
    Improve --> RT
    Document --> RT
    
    style RT fill:#e74c3c,color:#fff
    style BT fill:#3498db,color:#fff
    style PT fill:#9b59b6,color:#fff
```

### Adversary Emulation with MITRE ATT&CK

```yaml
# Example: Adversary emulation plan for APT29 (Cozy Bear)
adversary: APT29 / Cozy Bear
target_sectors: Government, Technology, Healthcare
objective: Simulate APT29 TTPs to validate detection capabilities

phases:
  - name: Initial Access
    techniques:
      - id: T1566.001
        name: Spearphishing Attachment
        procedure: Send phishing email with ISO file containing LNK shortcut
        tool: Custom phishing framework
        expected_detection: Email gateway, EDR
  
  - name: Execution
    techniques:
      - id: T1059.001
        name: PowerShell
        procedure: LNK executes encoded PowerShell download cradle
        tool: Custom loader
        expected_detection: Script block logging, EDR
  
  - name: Persistence
    techniques:
      - id: T1053.005
        name: Scheduled Task
        procedure: Create scheduled task for persistence
        tool: schtasks.exe
        expected_detection: Sysmon Event 1, scheduled task creation events
  
  - name: Credential Access
    techniques:
      - id: T1003.001
        name: LSASS Memory
        procedure: Dump LSASS using comsvcs.dll (avoid Mimikatz signature)
        tool: rundll32.exe comsvcs.dll MiniDump
        expected_detection: Sysmon Event 10 (process access), EDR
  
  - name: Lateral Movement
    techniques:
      - id: T1021.006
        name: Windows Remote Management
        procedure: Use WinRM with stolen credentials
        tool: Evil-WinRM
        expected_detection: WinRM connection logs, authentication events
  
  - name: Exfiltration
    techniques:
      - id: T1567.002
        name: Exfiltration to Cloud Storage
        procedure: Upload staged data to OneDrive via Graph API
        tool: Custom script using Microsoft Graph
        expected_detection: DLP, proxy logs, CASB
```

---

## Threat Hunting

### What Is Threat Hunting?

Threat hunting is the **proactive** search for adversaries in your environment that have evaded existing detection mechanisms. Unlike reactive alerting, hunting starts with a hypothesis and uses human analysis to find evidence of compromise.

### Hunting Process

```mermaid
flowchart LR
    Hypothesis[1. Form Hypothesis<br/>Based on threat intel,<br/>ATT&CK, anomalies] 
    Collect[2. Collect Data<br/>Query SIEM, EDR,<br/>network data]
    Analyze[3. Analyze<br/>Look for patterns,<br/>anomalies, IOCs]
    Decision{4. Finding?}
    
    Hypothesis --> Collect --> Analyze --> Decision
    Decision -->|Yes| Incident[Create Incident<br/>Escalate to IR]
    Decision -->|No| Document[Document Hunt<br/>Update hypothesis]
    Decision -->|Improve| Detection[Create Detection Rule<br/>Automate future detection]
    
    Incident --> Improve2[Lessons → New Hunt]
    Detection --> Improve2
    Document --> Improve2
    Improve2 --> Hypothesis
    
    style Hypothesis fill:#9b59b6,color:#fff
    style Incident fill:#e74c3c,color:#fff
    style Detection fill:#27ae60,color:#fff
```

### Hunting Techniques

| Technique | Description | Example |
|-----------|-------------|---------|
| **Hypothesis-driven** | Start from threat intel or ATT&CK technique | "APT group X targets our sector with DLL side-loading — let's hunt for it" |
| **IOC search** | Search for known indicators from threat intel | Search for specific C2 domains, file hashes, or IP addresses |
| **Anomaly-based** | Look for statistical outliers | Unusual process parent-child relationships, rare binaries executing |
| **Baseline deviation** | Compare current activity to known baselines | New services installed, unusual scheduled tasks, first-time admin tool usage |

### Example Hunt Queries

```spl
# Hunt: Rare processes executing on servers (Splunk)
# Hypothesis: Attacker using uncommon tools that don't match server baseline
index=sysmon EventCode=1 
    host_type=server
| stats count by Image
| where count < 5
| lookup known_server_software Image OUTPUT expected
| where isnull(expected)
| sort count

# Hunt: DNS beaconing pattern detection (Splunk)
# Hypothesis: C2 implant beaconing at regular intervals
index=dns
| bucket _time span=1m
| stats count by src_ip, query, _time
| streamstats window=60 stdev(count) as std, avg(count) as avg by src_ip, query
| where std < 1 AND avg > 0.5
| stats count by src_ip, query
| where count > 30
| sort -count

# Hunt: Unsigned DLLs loaded by signed processes (Elastic KQL)
# Hypothesis: DLL side-loading attack
process.code_signature.exists: true AND
dll.code_signature.exists: false AND
dll.path: ("C:\\Users\\*" OR "C:\\Temp\\*" OR "C:\\ProgramData\\*")
```

---

## Malware Analysis Fundamentals

### Analysis Types

| Type | Description | Tools | Time | Risk |
|------|-------------|-------|:----:|:----:|
| **Static analysis** | Examine without executing | strings, file, PE parsers, disassemblers | Fast | Low |
| **Dynamic analysis** | Execute in controlled environment | Sandbox, debugger, process monitor | Medium | Medium |
| **Code analysis** | Reverse engineer the binary | IDA Pro, Ghidra, x64dbg | Slow | Low |
| **Automated sandboxing** | Submit to automated analysis platform | Any.Run, Joe Sandbox, Cuckoo | Fast | Low |

### Static Analysis Workflow

```bash
# 1. File identification
file suspicious.exe
# PE32 executable (GUI) Intel 80386, for MS Windows

# 2. Hash calculation
sha256sum suspicious.exe
# a1b2c3d4... → Check VirusTotal, MalBazaar

# 3. String extraction
strings -n 8 suspicious.exe | head -50
# Look for: URLs, IPs, registry keys, file paths, commands

# 4. PE header analysis
python -c "import pefile; pe = pefile.PE('suspicious.exe'); print(pe.dump_info())"
# Check: imports, exports, sections, timestamps, entropy

# 5. YARA rule matching
yara -r /rules/malware_rules.yar suspicious.exe

# 6. Entropy analysis (high entropy = packed/encrypted)
python -c "
import math, collections
data = open('suspicious.exe','rb').read()
freq = collections.Counter(data)
entropy = -sum((c/len(data)) * math.log2(c/len(data)) for c in freq.values())
print(f'Entropy: {entropy:.2f}')  # > 7.0 = likely packed
"
```

### Dynamic Analysis Indicators

| Indicator | What It Reveals |
|-----------|----------------|
| Network connections | C2 servers, exfiltration destinations |
| File system changes | Dropped payloads, modified files, persistence |
| Registry modifications | Persistence keys, configuration storage |
| Process creation | Child processes, injection targets |
| API calls | Capabilities (crypto, network, file, process manipulation) |
| DNS queries | C2 domain resolution, DGA patterns |

---

## AI/ML Security

### AI Threat Landscape

```mermaid
graph TB
    subgraph "AI Security Concerns"
        A[Adversarial ML<br/>Manipulating model behavior]
        B[Data Poisoning<br/>Corrupting training data]
        C[Model Theft<br/>Extracting model parameters]
        D[Prompt Injection<br/>Manipulating LLM behavior]
        E[Privacy Leakage<br/>Extracting training data]
        F[Supply Chain<br/>Compromised model weights/libraries]
    end
    
    style A fill:#e74c3c,color:#fff
    style D fill:#e67e22,color:#fff
    style F fill:#9b59b6,color:#fff
```

### OWASP Top 10 for LLM Applications

| # | Risk | Description | Mitigation |
|:-:|------|-------------|------------|
| 1 | **Prompt Injection** | Attacker manipulates LLM via crafted input | Input sanitization, output validation, least privilege |
| 2 | **Insecure Output Handling** | LLM output used unsanitized in downstream systems | Treat LLM output as untrusted, encode before rendering |
| 3 | **Training Data Poisoning** | Malicious data corrupts model behavior | Data validation, provenance tracking, anomaly detection |
| 4 | **Model Denial of Service** | Resource exhaustion via crafted inputs | Rate limiting, input size limits, timeouts |
| 5 | **Supply Chain Vulnerabilities** | Compromised models, datasets, or libraries | Verify model provenance, scan dependencies |
| 6 | **Sensitive Information Disclosure** | Model reveals training data or secrets | Data sanitization, differential privacy, output filtering |
| 7 | **Insecure Plugin Design** | LLM plugins with excessive permissions | Least privilege for tools, input validation |
| 8 | **Excessive Agency** | LLM given too much autonomy or permissions | Human-in-the-loop, action confirmation, scope limits |
| 9 | **Overreliance** | Trusting LLM output without verification | Fact-checking, human review, watermarking |
| 10 | **Model Theft** | Unauthorized access to proprietary model | Access controls, watermarking, rate limiting API |

### Securing AI/ML Systems

```
Defense Principles for AI Systems:

1. Input Validation
   - Sanitize all user inputs before passing to models
   - Implement input length and format restrictions
   - Use allowlists for structured inputs

2. Output Control  
   - Treat model output as untrusted data
   - Implement content filtering on outputs
   - Never execute model output as code without sandboxing

3. Access Control
   - Apply least privilege to model API access
   - Rate limit API calls per user/session
   - Monitor for anomalous usage patterns

4. Data Protection
   - Remove PII from training data
   - Use differential privacy during training
   - Implement data provenance tracking

5. Model Security
   - Sign and verify model weights
   - Monitor for model drift (may indicate poisoning)
   - Maintain model inventory and versioning
```

---

## Software Supply Chain Security

### Supply Chain Attack Vectors

```mermaid
graph TB
    subgraph "Software Supply Chain"
        DEV[Developer<br/>Compromised credentials,<br/>malicious insider]
        SCM[Source Code<br/>Unauthorized commits,<br/>dependency confusion]
        BUILD[Build System<br/>Compromised CI/CD,<br/>modified build process]
        DEPS[Dependencies<br/>Typosquatting,<br/>vulnerable libraries]
        DIST[Distribution<br/>Compromised packages,<br/>unsigned artifacts]
        DEPLOY[Deployment<br/>Tampered configs,<br/>unsigned images]
    end
    
    DEV --> SCM --> BUILD --> DIST --> DEPLOY
    DEPS --> BUILD
    
    style DEV fill:#e74c3c,color:#fff
    style DEPS fill:#e67e22,color:#fff
    style BUILD fill:#f1c40f,color:#000
```

### SLSA Framework (Supply-chain Levels for Software Artifacts)

| Level | Requirements | Protection Against |
|:-----:|-------------|-------------------|
| 0 | No guarantees | — |
| 1 | Build process documented | Post-hoc investigation |
| 2 | Hosted build service, signed provenance | Tampering after build |
| 3 | Hardened build platform, non-falsifiable provenance | Compromise of build platform |
| 4 | Two-person review, hermetic builds | Insider threats |

### Supply Chain Security Controls

| Control | Description | Tools |
|---------|-------------|-------|
| **Dependency scanning (SCA)** | Identify known CVEs in dependencies | Snyk, Dependabot, OWASP DC |
| **Lock files** | Pin exact dependency versions | package-lock.json, Pipfile.lock, go.sum |
| **Artifact signing** | Cryptographically sign build outputs | Cosign, Sigstore, GPG |
| **SBOM generation** | Document all components in software | Syft, Trivy, CycloneDX |
| **Provenance attestation** | Prove where and how artifacts were built | SLSA, in-toto, Sigstore |
| **Private registries** | Control which packages can be used | Artifactory, Nexus, GitHub Packages |
| **Commit signing** | Verify author of source code changes | GPG commit signing, Sigstore gitsign |

---

## Zero Trust Architecture

### Core Principles

```mermaid
graph TB
    subgraph "Zero Trust Principles"
        NTN[Never Trust,<br/>Always Verify]
        LP[Least Privilege<br/>Access]
        AB[Assume<br/>Breach]
    end
    
    NTN --> V1[Verify identity<br/>for every request]
    NTN --> V2[Validate device<br/>health and compliance]
    
    LP --> L1[Just-in-time<br/>access]
    LP --> L2[Just-enough<br/>access]
    
    AB --> A1[Micro-segmentation]
    AB --> A2[Continuous<br/>monitoring]
    AB --> A3[Minimize blast<br/>radius]
    
    style NTN fill:#e74c3c,color:#fff
    style LP fill:#e67e22,color:#fff
    style AB fill:#3498db,color:#fff
```

### Zero Trust Architecture Components

```mermaid
graph LR
    subgraph "Zero Trust Architecture"
        User[User/Device] --> PEP[Policy Enforcement<br/>Point (PEP)]
        PEP --> PDP[Policy Decision<br/>Point (PDP)]
        
        PDP --> IdP[Identity Provider<br/>AuthN + MFA]
        PDP --> Device[Device Trust<br/>Compliance check]
        PDP --> Context[Context Engine<br/>Location, time, risk]
        PDP --> Policy[Policy Engine<br/>RBAC/ABAC rules]
        
        PDP -->|Allow| Resource[Protected<br/>Resource]
        PDP -->|Deny| Block[Access Denied]
        
        Monitor[Continuous<br/>Monitoring] --> PDP
    end
    
    style PEP fill:#e67e22,color:#fff
    style PDP fill:#e74c3c,color:#fff
    style Resource fill:#27ae60,color:#fff
```

### Zero Trust Maturity Model (CISA)

| Pillar | Traditional | Advanced | Optimal |
|--------|-------------|----------|---------|
| **Identity** | Password-based auth | MFA everywhere | Continuous validation, risk-based auth |
| **Devices** | Basic compliance | EDR + device attestation | Real-time device trust scoring |
| **Networks** | Perimeter-based | Micro-segmentation | Software-defined, encrypted microsegments |
| **Applications** | On-prem, VPN access | SaaS + ZTNA | Per-app access policies, continuous authorization |
| **Data** | Flat access controls | Classification-based | Automated DLP, encryption, tokenization |

---

## Key Takeaways

1. **Offensive security validates defenses** — you can't know if your controls work without testing them
2. **Red teams test the SOC, not just the infrastructure** — detection and response matter as much as prevention
3. **Threat hunting finds what automation misses** — human creativity catches sophisticated adversaries
4. **AI systems are both a tool and an attack surface** — secure them like any other critical system
5. **Supply chain security is everyone's problem** — verify dependencies, sign artifacts, generate SBOMs
6. **Zero Trust is a journey, not a product** — implement incrementally, measure continuously

---

## Examples

| File | Description |
|------|-------------|
| [threat-hunting-queries.md](examples/threat-hunting-queries.md) | Threat hunting hypotheses with SIEM/EDR queries |
| [pentest-report-template.md](examples/pentest-report-template.md) | Penetration test report template with findings format |
