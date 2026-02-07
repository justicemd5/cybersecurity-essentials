# Example: Defense in Depth Architecture — E-Commerce Platform

## Purpose

Design a complete defense-in-depth architecture for a production e-commerce platform, showing how multiple independent security layers protect against different attack vectors.

## Explanation

This example walks through a realistic e-commerce system and applies layered security controls at every tier. The goal is to demonstrate that no single control is trusted to stop an attacker — each layer independently contributes to defense.

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph "Layer 1: Edge / Perimeter"
        CF[Cloudflare / CDN<br/>DDoS protection, WAF, bot management]
    end

    subgraph "Layer 2: Network"
        ALB[Application Load Balancer<br/>TLS termination, health checks]
        FW[Network Firewall / Security Groups<br/>Allow only 443 inbound]
    end

    subgraph "Layer 3: Application - DMZ"
        APIGW[API Gateway<br/>Rate limiting, JWT validation, request schema validation]
    end

    subgraph "Layer 4: Application - Internal"
        APP[App Servers<br/>Input validation, business logic, AuthZ]
        AUTH[Auth Service<br/>MFA, session management, token issuance]
    end

    subgraph "Layer 5: Data"
        DB[(Database<br/>Encrypted at rest, parameterized queries, row-level security)]
        CACHE[Redis Cache<br/>Encrypted, authenticated, no external access]
    end

    subgraph "Layer 6: Monitoring & Response"
        SIEM[SIEM<br/>Log correlation, alerting]
        EDR[EDR Agents<br/>Process monitoring, file integrity]
        IDS[Network IDS<br/>Traffic analysis, anomaly detection]
    end

    CF --> ALB
    ALB --> FW
    FW --> APIGW
    APIGW --> APP
    APIGW --> AUTH
    APP --> DB
    APP --> CACHE
    APP -.-> SIEM
    ALB -.-> SIEM
    EDR -.-> SIEM
    IDS -.-> SIEM
```

---

## Layer-by-Layer Breakdown

### Layer 1: Edge / Perimeter

| Control | Threat Mitigated | Configuration |
|---------|-----------------|---------------|
| DDoS protection | Volumetric + application-layer DDoS | Cloudflare Pro or AWS Shield Advanced |
| WAF rules | OWASP Top 10 (SQLi, XSS, etc.) | Managed ruleset + custom rules for business logic |
| Bot management | Credential stuffing, scraping | Challenge suspicious traffic patterns |
| Geo-blocking | Reduce noise from non-target regions | Block or challenge traffic from countries with no customers |
| TLS enforcement | Downgrade attacks | HSTS with preload, minimum TLS 1.2 |

**What happens if this layer is bypassed:** Attacker reaches the load balancer with malicious traffic, but still faces network firewall rules, API gateway validation, and application-level controls.

### Layer 2: Network

| Control | Threat Mitigated | Configuration |
|---------|-----------------|---------------|
| Security groups | Unauthorized network access | Inbound: 443 from CDN IPs only; no SSH from internet |
| Network segmentation | Lateral movement | Separate VPCs/subnets for web tier, app tier, data tier |
| VPC flow logs | Reconnaissance detection | Log all accepted and rejected traffic |
| Private subnets | Direct data tier access | Database and cache in private subnet, no public IP |
| Network ACLs | Broad traffic filtering | Deny all by default, allow specific port/protocol combinations |

**What happens if this layer is bypassed:** Attacker can reach the API gateway but faces rate limiting, authentication checks, and input validation.

### Layer 3: Application — DMZ (API Gateway)

| Control | Threat Mitigated | Configuration |
|---------|-----------------|---------------|
| Rate limiting | Brute force, DoS | 100 requests/min per IP for auth endpoints; 1000/min general |
| JWT validation | Token forgery | RS256 signature verification; check expiry, issuer, audience |
| Request schema validation | Injection, malformed input | JSON Schema validation; reject unexpected fields |
| Request size limits | Buffer overflow, resource exhaustion | 1MB max body size; 8KB max header size |
| API versioning | Exploiting deprecated endpoints | Only serve current API version; decommission old versions |

**What happens if this layer is bypassed:** Attacker reaches application servers but faces business logic authorization, parameterized database queries, and monitoring.

### Layer 4: Application — Internal

| Control | Threat Mitigated | Configuration |
|---------|-----------------|---------------|
| Input validation | Injection attacks | Server-side validation on all inputs; allowlist, not blocklist |
| Authorization checks | Privilege escalation, IDOR | Check permissions on every request, not just at login |
| Secure session management | Session hijacking | HttpOnly + Secure + SameSite cookies; 15-min idle timeout |
| MFA enforcement | Account takeover | TOTP or WebAuthn for all user accounts |
| Business logic validation | Fraud, price manipulation | Server-side price calculation; order amount verification |
| Output encoding | XSS | Context-aware encoding on all dynamic output |

**What happens if this layer is bypassed:** Attacker accesses the database but faces encryption at rest, row-level security, and parameterized queries preventing injection.

### Layer 5: Data

| Control | Threat Mitigated | Configuration |
|---------|-----------------|---------------|
| Encryption at rest | Data theft from disk/backup | AES-256 with KMS-managed keys |
| Encryption in transit | MITM between app and database | TLS for all database connections; mutual TLS for service mesh |
| Parameterized queries | SQL injection | No string concatenation in queries; ORM strict mode |
| Row-level security | Unauthorized data access | PostgreSQL RLS policies; users see only their own data |
| Backup encryption | Backup theft | Encrypted backups with separate key; test restores quarterly |
| Database audit logging | Unauthorized access detection | Log all DDL, privileged operations, and access to sensitive tables |

**What happens if this layer is bypassed:** Attacker has data, but SIEM detects anomalous access patterns, EDR detects unusual process behavior, and incident response procedures activate.

### Layer 6: Monitoring & Response

| Control | Threat Mitigated | Configuration |
|---------|-----------------|---------------|
| SIEM correlation | Multi-stage attacks | Correlate WAF blocks + failed logins + unusual data access |
| EDR agents | Malware, unauthorized processes | Monitor process creation, file changes, network connections |
| Network IDS | Network-based attacks | Suricata/Zeek analyzing east-west traffic |
| Alerting | Delayed response | PagerDuty integration for critical alerts; <15 min response SLA |
| Incident response runbooks | Inconsistent response | Pre-defined playbooks for common scenarios |
| Forensic readiness | Post-incident analysis | Immutable log storage (30-day hot, 1-year cold) |

---

## Attack Scenario: Credential Stuffing → Account Takeover → Data Exfiltration

Let's trace how defense in depth handles a multi-stage attack:

```
Attack Phase              Layer That Blocks/Detects
─────────────────────────────────────────────────────
1. Bot sends stolen       → Layer 1: Bot management challenges
   credentials at scale      suspicious automation patterns

2. Some requests pass     → Layer 3: Rate limiting caps at 
   bot detection              100 auth attempts/min/IP

3. Attacker distributes   → Layer 4: MFA required — stolen
   across IPs                 password alone is insufficient

4. Attacker compromises   → Layer 4: Session scoped to 
   MFA via SIM swap           original device fingerprint;
                              step-up auth for sensitive ops

5. Attacker accesses      → Layer 5: Row-level security limits
   account                    access to that user's data only

6. Attacker attempts      → Layer 6: SIEM detects unusual 
   bulk data export           data access volume; alert fires

7. Incident response      → Layer 6: Account locked, session
   activates                  revoked, forensic investigation
                              begins
```

**Key insight:** The attacker had to bypass **six independent layers**. Each layer they passed increased detection probability. By Layer 6, even partial success triggered an alert.

---

## Cost of Layered Security

| Layer | Approximate Monthly Cost (Mid-size) | Setup Effort |
|-------|:-----------------------------------:|:------------:|
| Edge / CDN + WAF | $200 – $2,000 | Low |
| Network segmentation | Included in cloud provider | Medium |
| API Gateway | $100 – $500 | Medium |
| Application security controls | Engineering time | High |
| Data encryption | $50 – $200 (KMS) | Medium |
| SIEM + Monitoring | $500 – $5,000 | High |

Defense in depth is not free, but the cost of a breach (average $4.45M in 2023 per IBM) dwarfs the investment.

---

## Expected Outcome

After studying this architecture:

1. You understand how each layer provides independent protection
2. You can trace an attack through layers and identify where it would be stopped
3. You recognize that no single control is sufficient
4. You can justify security investments by mapping them to specific layers and threats

## Key Takeaway

Defense in depth is not about having "lots of security tools." It is about **independent, overlapping controls** at different architectural layers so that the failure of any single control does not result in a breach.
