# SOC Analyst Runbook

## Purpose

This runbook provides standardized procedures for SOC analysts performing alert triage, investigation, escalation, and documentation. Following these procedures ensures consistent response quality and audit-ready documentation.

---

## Table of Contents

1. [Alert Triage Procedure](#1-alert-triage-procedure)
2. [Investigation Procedures by Alert Type](#2-investigation-procedures-by-alert-type)
3. [Escalation Criteria](#3-escalation-criteria)
4. [Communication Templates](#4-communication-templates)
5. [Evidence Collection Checklist](#5-evidence-collection-checklist)
6. [Shift Handoff Procedure](#6-shift-handoff-procedure)

---

## 1. Alert Triage Procedure

### Step-by-Step Triage (Every Alert)

**Target Time: < 15 minutes for initial triage**

#### Step 1: Read and Understand the Alert (2 minutes)
- [ ] Read the alert title, description, and severity
- [ ] Identify the detection rule that triggered
- [ ] Note the time of the event and the time of the alert (detection latency)

#### Step 2: Identify Key Entities (3 minutes)
- [ ] **Source**: IP address, hostname, user account
- [ ] **Destination**: IP address, hostname, service
- [ ] **Action**: What action was performed?
- [ ] **Outcome**: Success or failure?

#### Step 3: Contextualize (5 minutes)
- [ ] Is the source IP internal or external?
- [ ] Is the user a regular user, admin, or service account?
- [ ] Is the affected asset critical? (Check asset inventory/CMDB)
- [ ] Is there a change ticket or maintenance window?
- [ ] Has this alert fired before for this entity? (Check alert history)

#### Step 4: Enrich with Threat Intelligence (3 minutes)
- [ ] Check source IP against threat intel (VirusTotal, AbuseIPDB, OTX)
- [ ] Check domains/URLs against reputation services
- [ ] Check file hashes against malware databases
- [ ] Check if IOCs match any active threat campaigns

#### Step 5: Make a Triage Decision (2 minutes)

| Decision | Action | Documentation |
|----------|--------|---------------|
| **False Positive** | Close alert, document reason, request rule tuning | Update FP tracking sheet |
| **True Positive — Benign** | Close alert, document business justification | Note expected behavior |
| **True Positive — Suspicious** | Continue investigation (Section 2) | Create investigation ticket |
| **True Positive — Malicious** | Escalate immediately (Section 3) | Create incident ticket |

---

## 2. Investigation Procedures by Alert Type

### 2A. Brute Force / Authentication Anomaly

**Objective**: Determine if credentials were compromised.

```
Investigation Steps:
1. Query auth logs for the source IP in the last 24 hours
   - How many unique accounts were targeted?
   - Were any attempts successful?
   
2. If successful login follows failures:
   ⚠️ HIGH PRIORITY — Credential likely compromised
   - Check what the user did after login
   - Look for lateral movement indicators
   - Check for data access / exfiltration

3. Geo-location check:
   - Is the source IP from an expected location?
   - Does it match the user's normal login pattern?

4. Source IP reputation:
   - Is this a known malicious IP?
   - Is it a VPN/proxy/TOR exit node?
   - Is it a cloud provider IP (possible bot)?

5. Account status check:
   - Is the targeted account active?
   - Is it a service account? (higher risk)
   - Does it have admin privileges?
```

**SIEM Query (Splunk)**:
```spl
index=auth source_ip="<ALERT_SOURCE_IP>"
| stats count by event.action, user.name, event.outcome
| sort -count
```

**Decision Matrix**:
| Successful Login? | External Source? | Admin Account? | Action |
|:-:|:-:|:-:|--------|
| Yes | Yes | Yes | **P1 — Immediate escalation and containment** |
| Yes | Yes | No | P2 — Force password reset, investigate session |
| Yes | No | Any | P3 — Verify with user, check for compromise |
| No | Yes | Any | P4 — Monitor, block IP if persistent |

---

### 2B. Malware / Endpoint Alert

**Objective**: Determine scope and contain if active.

```
Investigation Steps:
1. EDR Check:
   - Is the process still running?
   - Was the malware quarantined or just detected?
   - What was the detection name/family?

2. File Analysis:
   - Submit hash to VirusTotal
   - Check file origin (download, email attachment, USB)
   - Check if file was executed (process creation events)

3. Network Analysis:
   - Did the host make any C2 connections?
   - Check DNS logs for suspicious domains
   - Check proxy logs for beaconing patterns
   
4. Lateral Movement Check:
   - Did the host connect to other internal hosts after infection?
   - Check for SMB connections, remote service creation
   - Check for credential dumping indicators

5. Scope Assessment:
   - Search for the same file hash across all endpoints
   - Search for the same C2 domain/IP across network logs
   - Check email logs — was this a phishing campaign?
```

**Containment Actions** (if active threat confirmed):
1. Isolate the host via EDR (network quarantine)
2. Block C2 IPs/domains at firewall and DNS
3. Disable the user account if credentials may be compromised
4. Notify the user's manager

---

### 2C. Data Exfiltration / DLP Alert

**Objective**: Determine if sensitive data left the organization.

```
Investigation Steps:
1. What data was involved?
   - File names and classification labels
   - Data volume (bytes transferred)
   - Data sensitivity (PII, financial, IP?)

2. Where was data sent?
   - External email address (personal? competitor?)
   - Cloud storage (personal Dropbox, Google Drive?)
   - USB device?
   - Encoded/tunneled (DNS, ICMP, steganography)?

3. Who initiated the transfer?
   - Is this the data owner?
   - Is this within their normal job duties?
   - Are they on a PIP or about to leave the company?

4. Was this authorized?
   - Check with the user's manager
   - Check data handling policies
   - Check for approved data sharing agreements
```

**Escalation Triggers**:
- Any PII/PHI data involved → Escalate to Privacy Officer
- Financial/trading data → Escalate to Compliance
- Source code/IP → Escalate to Legal
- Large volume (>100 files or >1GB) → Escalate to Tier 2

---

### 2D. Suspicious DNS Activity

**Objective**: Determine if DNS is being used for C2 or exfiltration.

```
Investigation Steps:
1. Domain Analysis:
   - When was the domain registered? (< 30 days = suspicious)
   - What is the domain reputation?
   - Does it use a DGA (Domain Generation Algorithm) pattern?
   - Is it a known C2 framework domain?

2. Query Pattern Analysis:
   - Query frequency (beaconing interval?)
   - Query length (long queries = possible tunneling)
   - Subdomain entropy (high entropy = encoded data)
   - TXT record queries (used for C2 responses)

3. Source Host Analysis:
   - Which process is making DNS queries?
   - Is the host showing other suspicious behavior?
   - Check EDR for associated file/process activity

4. Network Context:
   - Is the host bypassing the corporate DNS resolver?
   - Are queries going to non-standard DNS servers?
```

---

## 3. Escalation Criteria

### When to Escalate to Tier 2

| Condition | Priority | Escalation Target |
|-----------|:--------:|-------------------|
| Confirmed credential compromise (admin) | P1 | Tier 2 + SOC Manager |
| Active ransomware/wiper execution | P1 | Tier 2 + Tier 3 + SOC Manager + CISO |
| Active data exfiltration | P1 | Tier 2 + DPO |
| Confirmed C2 communication | P1 | Tier 2 + Tier 3 |
| Lateral movement detected | P1 | Tier 2 + Tier 3 |
| Multiple hosts with same malware | P2 | Tier 2 |
| Credential compromise (non-admin) | P2 | Tier 2 |
| Insider threat indicators | P2 | Tier 2 + HR + Legal |
| Cloud infrastructure compromise | P2 | Tier 2 + Cloud Team |
| Complex alert you can't determine | P3 | Tier 2 |

### Escalation Process

1. **Do NOT wait** — escalate immediately for P1
2. Create incident ticket with all findings so far
3. Send alert via the escalation channel (Slack/Teams #soc-escalations)
4. Call the on-call Tier 2 analyst for P1 events
5. Continue monitoring and gathering context until Tier 2 takes over
6. **Document everything** — timestamps, actions taken, observations

---

## 4. Communication Templates

### Escalation Message (Internal)

```
🚨 ESCALATION — [P1/P2/P3]

Alert: [Alert Name] — [Alert ID]
Time: [Event Time UTC]
Detection Rule: [Rule Name/ID]

Summary:
[2-3 sentence summary of what was detected]

Key Entities:
- Source: [IP/Host/User]
- Destination: [IP/Host/Service]
- Action: [What happened]

Investigation So Far:
- [Finding 1]
- [Finding 2]
- [Finding 3]

Threat Intel:
- [Relevant IOC matches or reputation data]

Recommended Next Steps:
- [Action 1]
- [Action 2]

Analyst: [Your Name]
Ticket: [INC-YYYY-NNNN]
```

### Stakeholder Notification (for confirmed incidents)

```
Subject: Security Incident Notification — [INC-YYYY-NNNN]

Priority: [P1/P2]
Status: [Investigating / Containing / Contained]
Affected Systems: [List]
Affected Users: [Count/List]
Business Impact: [Description]

Summary:
[3-5 sentence executive summary]

Current Actions:
- [Action 1 with ETA]
- [Action 2 with ETA]

Next Update: [Time UTC]
Incident Commander: [Name]
```

---

## 5. Evidence Collection Checklist

When investigating a potential incident, collect and preserve:

### Network Evidence
- [ ] Full packet capture (PCAP) from affected timeframe
- [ ] Firewall logs (source/dest, allow/deny)
- [ ] DNS query logs
- [ ] Proxy/web filter logs
- [ ] VPN connection logs
- [ ] NetFlow/IPFIX data

### Host Evidence
- [ ] EDR timeline export for affected hosts
- [ ] Windows Event Logs (Security, System, PowerShell, Sysmon)
- [ ] Linux audit logs (auditd, auth.log, syslog)
- [ ] Process listing at time of incident
- [ ] Network connections at time of incident
- [ ] Volatile memory capture (if possible before reboot)
- [ ] Disk image (for forensics, if needed)

### Identity Evidence
- [ ] Authentication logs for affected accounts
- [ ] MFA audit logs
- [ ] Privilege changes (group membership modifications)
- [ ] Password reset history

### Application Evidence
- [ ] Application access logs
- [ ] API call logs
- [ ] Database query logs (if data access suspected)
- [ ] Cloud audit trail (CloudTrail, Activity Log)

### Preservation Notes
- **Chain of custody**: Document who collected what, when, from where
- **Hashing**: SHA256 hash all evidence files immediately after collection
- **Storage**: Store in read-only, access-controlled evidence repository
- **Retention**: Preserve for minimum 1 year or as required by legal

---

## 6. Shift Handoff Procedure

### End-of-Shift Checklist

1. **Active Incidents** — Update all active incident tickets with latest status
2. **Pending Alerts** — Document any alerts awaiting response or context
3. **Ongoing Investigations** — Write up investigation progress and next steps
4. **Blocked Items** — Note anything waiting on another team's response
5. **Notable Events** — Summarize anything unusual observed during shift

### Handoff Template

```
SHIFT HANDOFF — [Date] [Outgoing Shift] → [Incoming Shift]

ACTIVE INCIDENTS:
1. INC-2024-0891 (P1) — Ransomware — Finance Dept
   Status: Containing — 3 hosts isolated, scanning remaining network
   Next: Complete network sweep, begin forensic imaging
   Owner: [Analyst Name]

2. INC-2024-0890 (P2) — Phishing Campaign
   Status: Investigating — 12 recipients identified, 3 clicked
   Next: Credential reset for 3 users, email purge in progress
   Owner: [Analyst Name]

PENDING ALERTS:
- Alert #45291 — Suspicious DNS — Awaiting response from user's manager
- Alert #45287 — DLP trigger — Waiting for Compliance team review

NOTABLE:
- Threat intel reports new Lazarus Group campaign targeting our industry
- Firewall maintenance scheduled tonight 02:00-04:00 UTC (expect log gap)

HANDOFF COMPLETED BY: [Name] at [Time UTC]
HANDOFF RECEIVED BY: [Name] at [Time UTC]
```
