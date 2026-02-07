# Incident Response Playbooks

## Table of Contents

1. [Playbook: Ransomware](#playbook-1-ransomware)
2. [Playbook: Business Email Compromise (BEC)](#playbook-2-business-email-compromise-bec)
3. [Playbook: Data Breach / Exfiltration](#playbook-3-data-breach--exfiltration)

---

## Playbook 1: Ransomware

### Classification

| Field | Value |
|-------|-------|
| **Incident Type** | Ransomware |
| **Default Severity** | P1 — Critical |
| **MITRE ATT&CK** | T1486 (Data Encrypted for Impact), T1490 (Inhibit System Recovery) |
| **SLA** | 15 min acknowledge, immediate containment |

### Detection Triggers

- EDR alert: Rapid file encryption activity
- SIEM: Mass file rename/modification in short timeframe
- User report: Files inaccessible, ransom note displayed
- Backup system: Anomalous backup deletion or modification
- Network: Known ransomware C2 communication

### Immediate Actions (First 30 Minutes)

```
⚠️ CRITICAL: Do NOT power off affected systems — this destroys volatile 
   evidence and decryption keys in memory. Isolate from network instead.
```

#### Step 1: Contain (0–15 minutes)
- [ ] Isolate affected endpoints from network via EDR or by disabling switch port
- [ ] Block identified C2 IPs/domains at firewall and DNS
- [ ] Disable affected user accounts
- [ ] Isolate network segments if spreading laterally
- [ ] **DO NOT** attempt to decrypt or delete ransom notes

#### Step 2: Assess Scope (15–30 minutes)
- [ ] How many endpoints are affected? (Check EDR for file encryption indicators)
- [ ] Are file servers / NAS affected?
- [ ] Are backups accessible and intact?
- [ ] Is Active Directory compromised?
- [ ] What data types are affected? (PII, financial, IP?)

#### Step 3: Preserve Evidence
- [ ] Capture memory dump from affected systems (if possible without reboot)
- [ ] Screenshot ransom notes — record the ransom amount, wallet, and any IDs
- [ ] Preserve firewall and proxy logs
- [ ] Export EDR timeline for affected hosts
- [ ] **Maintain chain of custody log**

### Investigation

#### Determine Initial Access Vector
- [ ] Check email logs: Was there a phishing email with attachment/link?
- [ ] Check VPN logs: Was there unauthorized remote access?
- [ ] Check vulnerability scanners: Was an internet-facing service exploited?
- [ ] Check RDP logs: Was RDP exposed and brute-forced?

#### Determine Scope of Compromise
- [ ] Check for data exfiltration BEFORE encryption (double extortion)
- [ ] Review DNS logs for large data transfers to unknown domains
- [ ] Check for credential theft (DCSync, LSASS dumps)
- [ ] Identify patient zero — the first compromised system
- [ ] Map lateral movement path from patient zero to current scope

#### Identify Ransomware Variant
- [ ] Submit ransom note and encrypted file sample to ID Ransomware (https://id-ransomware.malwarehunterteam.com)
- [ ] Check for known decryptors (https://www.nomoreransom.org)
- [ ] Research the ransomware group's TTPs and negotiate tactics

### Eradication & Recovery

#### Priority Order
1. **Validate backup integrity** — Test restore BEFORE wiping anything
2. **Rebuild from clean images** — Do NOT trust "cleaned" systems
3. **Reset ALL credentials** — Assume all domain credentials are compromised
4. **Patch the initial entry point** — Close what let them in
5. **Restore data from backups** — Newest clean backup
6. **Monitor closely** — Adversary may have maintained alternate access

#### Recovery Checklist
- [ ] Rebuild Active Directory from known-good backup (if DC affected)
- [ ] Reset all user passwords (force at next login)
- [ ] Reset all service account passwords
- [ ] Reset KRBTGT password (twice, 12 hours apart)
- [ ] Rebuild affected servers from golden images
- [ ] Restore data from verified-clean backups
- [ ] Re-scan all restored systems before connecting to network
- [ ] Enable enhanced monitoring on all recovered systems

### Communication

| Stakeholder | When | Content |
|-------------|------|---------|
| SOC Manager / CISO | Immediately | Initial scope and containment status |
| Legal Counsel | Within 1 hour | Assess notification obligations |
| Executive Leadership | Within 2 hours | Business impact and recovery timeline |
| Insurance (if cyber policy) | Within 4 hours | Incident notification per policy |
| Law Enforcement (FBI IC3) | Within 24 hours | If critical infrastructure or large impact |
| Affected individuals | Per legal counsel | If PII compromised — per GDPR/state law |

### Ransom Payment Decision

```
⚠️ The decision to pay a ransom is a BUSINESS decision, not a technical one.
   It must involve executive leadership, legal counsel, and potentially
   law enforcement. The SOC team provides technical recommendations only.
```

**Factors to consider**:
- Are backups available and clean?
- Was data exfiltrated (double extortion risk)?
- Is the ransomware group known to provide working decryptors?
- Are there OFAC sanctions implications? (paying sanctioned entities is illegal)
- What is the business impact of extended downtime vs. payment?

---

## Playbook 2: Business Email Compromise (BEC)

### Classification

| Field | Value |
|-------|-------|
| **Incident Type** | Business Email Compromise / Account Takeover |
| **Default Severity** | P2 — High (P1 if wire transfer initiated) |
| **MITRE ATT&CK** | T1566 (Phishing), T1078 (Valid Accounts), T1114 (Email Collection) |
| **SLA** | 30 min acknowledge, 1 hour containment |

### Detection Triggers

- Email gateway: Phishing email identified post-delivery
- User report: Suspicious email from known contact
- SIEM: Impossible travel on email account login
- SIEM: New inbox rules created (forwarding, deletion)
- Finance team: Unusual wire transfer request from executive
- Microsoft 365: Risky sign-in alert

### Immediate Actions (First 60 Minutes)

#### Step 1: Determine If Account Is Compromised
- [ ] Check sign-in logs for suspicious locations or devices
- [ ] Check for new inbox rules (auto-forward, auto-delete)
- [ ] Check for MFA modifications (new phone number, new auth app)
- [ ] Check OAuth app consent grants
- [ ] Check for new email delegates or shared mailbox access

#### Step 2: Contain
- [ ] Reset the user's password immediately
- [ ] Revoke all active sessions (Azure AD: `Revoke-AzureADUserAllRefreshToken`)
- [ ] Revoke suspicious OAuth app consents
- [ ] Remove malicious inbox rules
- [ ] Enable MFA if not already enabled
- [ ] Block sign-in temporarily if scope is unclear

#### Step 3: If Wire Transfer Was Initiated
```
🚨 TIME-CRITICAL — Financial fraud has a golden hour
```
- [ ] **IMMEDIATELY** contact the bank to halt/reverse the transfer
- [ ] Contact the receiving bank to freeze the account
- [ ] File a complaint with FBI IC3 (ic3.gov)
- [ ] Notify legal counsel and CFO
- [ ] Preserve all email communications related to the transfer

### Investigation

#### Email Analysis
- [ ] Retrieve the original phishing email (if applicable)
- [ ] Analyze headers, links, and attachments
- [ ] Check if other users received the same email
- [ ] Submit phishing URLs/attachments to sandbox analysis

#### Account Activity Review
- [ ] Export mailbox audit log for the past 30 days
- [ ] Review sent items: Did attacker send emails as the user?
- [ ] Review deleted items: Did attacker delete evidence?
- [ ] Check for downloaded attachments or exported mailboxes
- [ ] Review SharePoint/OneDrive activity for data access

#### Scope Assessment
- [ ] Were other accounts targeted with credential harvesting from this account?
- [ ] Did the attacker pivot to other accounts (reply-chain attacks)?
- [ ] Were any internal phishing emails sent from the compromised account?
- [ ] Check if financial information was accessed (invoices, bank details)

### Eradication & Recovery

- [ ] Confirm all malicious inbox rules removed
- [ ] Confirm all unauthorized OAuth apps revoked
- [ ] Confirm all unauthorized delegates removed
- [ ] Confirm MFA is enrolled on a verified device
- [ ] Review and reset any other accounts using same password
- [ ] Notify contacts who may have received malicious emails from this account
- [ ] Conduct targeted phishing awareness for affected users

---

## Playbook 3: Data Breach / Exfiltration

### Classification

| Field | Value |
|-------|-------|
| **Incident Type** | Data Breach / Unauthorized Data Exfiltration |
| **Default Severity** | P1 if PII/regulated data; P2 otherwise |
| **MITRE ATT&CK** | T1041 (Exfiltration Over C2), T1048 (Alt Protocol), T1567 (Web Service) |
| **SLA** | 15 min acknowledge, immediate investigation |

### Detection Triggers

- DLP alert: Sensitive data transmitted externally
- SIEM: Large outbound data transfer to unusual destination
- Cloud: S3 bucket / Azure Blob made public
- DNS: Unusually long or high-volume DNS queries (tunneling)
- EDR: Data staging activity (compression, encryption before transfer)
- Insider threat program: Employee on exit accessing unusual data

### Immediate Actions (First 60 Minutes)

#### Step 1: Stop the Bleeding
- [ ] Block outbound connections to the exfiltration destination (IP/domain)
- [ ] If cloud storage exposed: Revert to private access immediately
- [ ] If insider: Preserve access logs BEFORE disabling account
- [ ] If external attacker: Isolate compromised systems

#### Step 2: Assess What Data Was Accessed/Exfiltrated
- [ ] Identify data classification of affected files/records
- [ ] Determine volume of data exfiltrated (bytes, record count)
- [ ] Determine data types: PII, PHI, financial, trade secrets, source code?
- [ ] Determine number of individuals affected (if PII)
- [ ] Determine geographic scope (EU residents = GDPR; California = CCPA)

#### Step 3: Preserve Evidence
- [ ] Capture all DLP alert details and raw logs
- [ ] Export proxy/firewall logs showing data transfer
- [ ] Preserve DNS logs if tunneling suspected
- [ ] Image affected endpoints
- [ ] Preserve cloud audit logs (CloudTrail, Activity Log)

### Investigation

#### External Attacker Exfiltration
- [ ] How did the attacker gain initial access?
- [ ] What credentials were used to access the data?
- [ ] What tools were used for exfiltration? (rclone, curl, custom malware)
- [ ] Was data encrypted before exfiltration? (harder to DLP detect)
- [ ] What C2 infrastructure was used?
- [ ] How long did the attacker have access? (dwell time)

#### Insider Exfiltration
- [ ] What data was accessed vs. what the user normally accesses?
- [ ] What method was used? (USB, email, cloud upload, print)
- [ ] Is the user leaving the company or have a grievance?
- [ ] Has the user accessed this data historically or is this new?
- [ ] Were any DLP controls bypassed? How?

#### Data Impact Assessment
- [ ] Create a definitive list of data fields exposed
- [ ] Determine if data was encrypted at rest (reduces impact)
- [ ] Assess exploitability of exposed data (e.g., Social Security numbers vs. email addresses)
- [ ] Check dark web / paste sites for evidence of data publication

### Regulatory Notification Requirements

| Regulation | Notification Deadline | Authority |
|-----------|:--------------------:|-----------|
| GDPR (EU) | 72 hours | Supervisory Authority |
| CCPA (California) | "Expedient" / 72 hours | CA Attorney General |
| HIPAA (US Healthcare) | 60 days (individuals), 60 days (HHS) | HHS OCR |
| PCI DSS | Immediately | Card brands + acquirer |
| SEC (Public companies) | 4 business days | SEC (Form 8-K) |
| State breach notification laws | Varies (30-90 days) | State Attorney General |

### Eradication & Recovery

- [ ] Close the attack vector (patch, access control, credential reset)
- [ ] Revoke compromised credentials and API keys
- [ ] Rotate encryption keys if key material was accessed
- [ ] Implement additional DLP controls for the data type
- [ ] Review and restrict access to sensitive data stores
- [ ] If PII: Prepare notification letters and credit monitoring offers
- [ ] If published: Engage takedown services for data removal

### Post-Breach Legal Checklist
- [ ] Engage outside counsel (creates attorney-client privilege)
- [ ] Engage forensic firm under counsel's direction (work product protection)
- [ ] Determine notification obligations by jurisdiction
- [ ] Prepare notification content (approved by legal)
- [ ] Establish call center for affected individuals (if large scale)
- [ ] File regulatory notifications within required timeframes
- [ ] Prepare for potential regulatory inquiry or litigation
