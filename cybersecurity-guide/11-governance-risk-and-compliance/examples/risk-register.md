# Risk Register

## Register Metadata

| Field | Value |
|-------|-------|
| **Organization** | [Organization Name] |
| **Last Updated** | 2024-11-15 |
| **Risk Owner** | CISO — Maria Garcia |
| **Review Frequency** | Quarterly |
| **Next Review** | 2025-02-15 |
| **Risk Appetite** | Medium (risk scores ≤ 8 are generally acceptable) |

---

## Scoring Criteria

### Likelihood Scale

| Score | Rating | Description |
|:-----:|:------:|-------------|
| 1 | Unlikely | Less than 10% probability in next 12 months |
| 2 | Possible | 10–35% probability in next 12 months |
| 3 | Likely | 35–70% probability in next 12 months |
| 4 | Almost Certain | Greater than 70% probability in next 12 months |

### Impact Scale

| Score | Rating | Financial Impact | Operational Impact | Reputational Impact |
|:-----:|:------:|:----------------:|:------------------:|:-------------------:|
| 1 | Low | < $50K | < 4 hours downtime | Internal awareness only |
| 2 | Medium | $50K – $500K | 4–24 hours downtime | Limited public awareness |
| 3 | High | $500K – $5M | 1–7 days downtime | Significant media coverage |
| 4 | Critical | > $5M | > 7 days downtime | Major public/regulatory scrutiny |

### Risk Score = Likelihood × Impact

| Score Range | Rating | Action Required |
|:-----------:|:------:|-----------------|
| 1–3 | 🟢 Low | Monitor. Accept or address in regular maintenance. |
| 4–6 | 🟡 Medium | Active management. Implement controls within 90 days. |
| 8–12 | 🟠 High | Urgent. Implement controls within 30 days. Report to CISO. |
| 16 | 🔴 Critical | Emergency. Immediate action required. Report to Board. |

---

## Active Risks

### R-001: Ransomware Attack on Critical Systems

| Field | Value |
|-------|-------|
| **Risk ID** | R-001 |
| **Category** | Cyber Threat |
| **Description** | A ransomware attack encrypts critical business systems (ERP, databases, file servers), causing extended operational disruption and potential data exfiltration (double extortion). |
| **Threat Actor** | Criminal ransomware groups (LockBit, BlackCat, Cl0p) |
| **Affected Assets** | All critical systems (Tier 1 and Tier 2) |
| **Likelihood** | 3 — Likely (sector heavily targeted; several peer companies breached in 2024) |
| **Impact** | 4 — Critical (estimated $2M–$10M in recovery, business disruption, regulatory fines) |
| **Inherent Risk** | **12 — 🟠 High** |

**Existing Controls**:
| Control | Status | Effectiveness |
|---------|:------:|:-------------:|
| EDR deployed on all endpoints | ✅ Active | High |
| Daily backups with offline/immutable copies | ✅ Active | High |
| Network segmentation between zones | ✅ Active | Medium |
| Email filtering with sandbox detonation | ✅ Active | Medium |
| Security awareness training (quarterly) | ✅ Active | Medium |
| Vulnerability patching (monthly cycle) | ⚠️ Partial | Medium |
| Incident response plan and retainer | ✅ Active | High |

| **Residual Likelihood** | 2 — Possible |
|-------|-------|
| **Residual Impact** | 3 — High (reduced by backups and IR capability) |
| **Residual Risk** | **6 — 🟡 Medium** |
| **Treatment** | Mitigate |
| **Risk Owner** | CISO |

**Planned Improvements**:
- [ ] Accelerate patching SLA for internet-facing systems (Q1 2025)
- [ ] Deploy ZTNA to replace VPN (Q2 2025)
- [ ] Conduct ransomware tabletop exercise (Q1 2025)

---

### R-002: Cloud Misconfiguration Exposes Customer Data

| Field | Value |
|-------|-------|
| **Risk ID** | R-002 |
| **Category** | Cloud Security |
| **Description** | A cloud misconfiguration (public S3 bucket, overly permissive IAM, exposed database) leads to unauthorized access and exfiltration of customer personal data, triggering breach notification requirements. |
| **Threat Actor** | Opportunistic attackers, automated scanners, insider error |
| **Affected Assets** | AWS production environment, customer database (500K records) |
| **Likelihood** | 3 — Likely (cloud misconfigs are the #1 cause of cloud breaches) |
| **Impact** | 4 — Critical (GDPR fines up to 4% revenue, class action risk, customer loss) |
| **Inherent Risk** | **12 — 🟠 High** |

**Existing Controls**:
| Control | Status | Effectiveness |
|---------|:------:|:-------------:|
| CSPM tool (Prowler) scanning weekly | ✅ Active | Medium |
| S3 Block Public Access (account-level) | ✅ Active | High |
| IaC (Terraform) with security reviews | ✅ Active | Medium |
| AWS Config conformance packs | ⚠️ Partial | Medium |
| Database encryption at rest | ✅ Active | High |

| **Residual Likelihood** | 2 — Possible |
|-------|-------|
| **Residual Impact** | 3 — High (encryption limits exposed data, but breach notification still required) |
| **Residual Risk** | **6 — 🟡 Medium** |
| **Treatment** | Mitigate |
| **Risk Owner** | Cloud Architect — Sarah Chen |

**Planned Improvements**:
- [ ] Increase CSPM scanning to daily (Q4 2024)
- [ ] Implement Checkov in CI/CD pipeline for IaC (Q1 2025)
- [ ] Deploy AWS Macie for automated PII detection in S3 (Q1 2025)

---

### R-003: Supply Chain Compromise via Third-Party Software

| Field | Value |
|-------|-------|
| **Risk ID** | R-003 |
| **Category** | Supply Chain |
| **Description** | A compromised third-party software component (library, SaaS, managed service) is used as an attack vector to breach [Organization Name] systems or data. |
| **Threat Actor** | Nation-state APTs, criminal groups |
| **Affected Assets** | All systems using third-party components |
| **Likelihood** | 2 — Possible (SolarWinds, MOVEit, 3CX precedents, but targeted) |
| **Impact** | 4 — Critical (wide blast radius, hard to detect, extended dwell time) |
| **Inherent Risk** | **8 — 🟠 High** |

**Existing Controls**:
| Control | Status | Effectiveness |
|---------|:------:|:-------------:|
| SCA scanning in CI/CD (Snyk) | ✅ Active | Medium |
| Vendor security assessments | ✅ Active | Medium |
| Network segmentation | ✅ Active | Medium |
| EDR monitoring | ✅ Active | Medium |

| **Residual Likelihood** | 2 — Possible |
|-------|-------|
| **Residual Impact** | 3 — High |
| **Residual Risk** | **6 — 🟡 Medium** |
| **Treatment** | Mitigate + Transfer (cyber insurance) |
| **Risk Owner** | CISO |

---

### R-004: Insider Threat — Data Theft by Departing Employee

| Field | Value |
|-------|-------|
| **Risk ID** | R-004 |
| **Category** | Insider Threat |
| **Description** | A departing employee (voluntary or involuntary) exfiltrates sensitive business data (customer lists, source code, trade secrets) before or during exit. |
| **Likelihood** | 3 — Likely (industry data shows 20% of employees take data when leaving) |
| **Impact** | 3 — High (competitive harm, IP loss, potential litigation) |
| **Inherent Risk** | **9 — 🟠 High** |

**Existing Controls**:
| Control | Status | Effectiveness |
|---------|:------:|:-------------:|
| DLP on email and cloud storage | ⚠️ Partial (email only) | Low |
| Access revocation within 24h of termination | ✅ Active | High |
| Non-disclosure agreements | ✅ Active | Deterrent only |
| USB device control | ✅ Active | Medium |

| **Residual Likelihood** | 2 — Possible |
|-------|-------|
| **Residual Impact** | 3 — High |
| **Residual Risk** | **6 — 🟡 Medium** |
| **Treatment** | Mitigate |
| **Risk Owner** | CISO + HR Director |

**Planned Improvements**:
- [ ] Extend DLP to cloud storage and endpoint (Q1 2025)
- [ ] Implement UEBA for insider threat detection (Q2 2025)
- [ ] Establish HR → Security notification process for departures (Q4 2024)

---

### R-005: Distributed Denial of Service (DDoS)

| Field | Value |
|-------|-------|
| **Risk ID** | R-005 |
| **Category** | Cyber Threat |
| **Description** | A volumetric or application-layer DDoS attack overwhelms customer-facing services, causing prolonged unavailability and revenue loss. |
| **Likelihood** | 3 — Likely (DDoS attacks common, low barrier for attackers) |
| **Impact** | 2 — Medium ($100K–$200K per incident in lost revenue, recovery costs) |
| **Inherent Risk** | **6 — 🟡 Medium** |

**Existing Controls**:
| Control | Status | Effectiveness |
|---------|:------:|:-------------:|
| CDN with DDoS protection (Cloudflare) | ✅ Active | High |
| Auto-scaling infrastructure | ✅ Active | Medium |
| Rate limiting on APIs | ✅ Active | Medium |
| ISP scrubbing service | ✅ Active | High |

| **Residual Likelihood** | 2 — Possible |
|-------|-------|
| **Residual Impact** | 1 — Low (CDN absorbs most attacks) |
| **Residual Risk** | **2 — 🟢 Low** |
| **Treatment** | Mitigate (current controls sufficient) |
| **Risk Owner** | Platform Engineering Lead |

---

### R-006: Regulatory Non-Compliance (GDPR)

| Field | Value |
|-------|-------|
| **Risk ID** | R-006 |
| **Category** | Compliance |
| **Description** | Failure to meet GDPR requirements for data processing, data subject rights, or breach notification results in regulatory investigation and fines. |
| **Likelihood** | 2 — Possible (processing EU data, history of minor findings) |
| **Impact** | 4 — Critical (fines up to 4% global revenue, reputational damage) |
| **Inherent Risk** | **8 — 🟠 High** |

**Existing Controls**:
| Control | Status | Effectiveness |
|---------|:------:|:-------------:|
| Data Processing Register (Article 30) | ✅ Active | High |
| Cookie consent management | ✅ Active | Medium |
| Data subject rights process | ✅ Active | Medium |
| Privacy impact assessments for new processing | ⚠️ Partial | Medium |
| DPO appointed | ✅ Active | High |
| Breach notification procedure | ✅ Active | High |

| **Residual Likelihood** | 1 — Unlikely |
|-------|-------|
| **Residual Impact** | 3 — High (regulatory fines still possible) |
| **Residual Risk** | **3 — 🟢 Low** |
| **Treatment** | Mitigate |
| **Risk Owner** | DPO / Legal Counsel |

---

## Risk Summary Dashboard

```
Risk Heat Map (Residual Risk):

                        IMPACT
              Low(1)   Medium(2)   High(3)   Critical(4)
            ┌─────────┬──────────┬─────────┬───────────┐
  Almost    │         │          │         │           │
  Certain(4)│         │          │         │           │
            ├─────────┼──────────┼─────────┼───────────┤
  Likely(3) │         │          │         │           │
            │         │          │         │           │
            ├─────────┼──────────┼─────────┼───────────┤
  Possible  │  R-005  │          │ R-001   │           │
  (2)       │         │          │ R-002   │           │
            │         │          │ R-003   │           │
            │         │          │ R-004   │           │
            ├─────────┼──────────┼─────────┼───────────┤
  Unlikely  │         │          │ R-006   │           │
  (1)       │         │          │         │           │
            └─────────┴──────────┴─────────┴───────────┘

Risk Trend (Last 4 Quarters):
  Q1 2024: Total inherent risk = 61  │  Residual = 35
  Q2 2024: Total inherent risk = 58  │  Residual = 32
  Q3 2024: Total inherent risk = 55  │  Residual = 29 ← Improving
  Q4 2024: Total inherent risk = 55  │  Residual = 29
```
