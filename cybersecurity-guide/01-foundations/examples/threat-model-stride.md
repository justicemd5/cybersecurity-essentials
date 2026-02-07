# Example: STRIDE Threat Model — Web Application

## Purpose

Walk through a complete STRIDE threat model for a realistic web application, demonstrating the process from system decomposition through mitigation planning.

## Scenario

**ShopStream** is an e-commerce platform with the following architecture:

- **Frontend:** React SPA served via CDN
- **API Server:** Node.js REST API behind an API gateway
- **Auth Service:** Handles login, registration, password reset
- **Payment Service:** Processes credit card transactions (PCI DSS scope)
- **Database:** PostgreSQL (user data, orders, products)
- **Message Queue:** RabbitMQ (order processing pipeline)
- **Object Storage:** S3 (product images, invoices)

---

## Step 1: System Decomposition — Data Flow Diagram

```mermaid
flowchart TD
    User([Customer Browser])
    CDN[CDN / Static Assets]
    APIGW[API Gateway]
    AUTH[Auth Service]
    API[API Server]
    PAY[Payment Service]
    DB[(PostgreSQL)]
    MQ[RabbitMQ]
    S3[S3 Object Storage]
    PSP[Payment Service Provider]

    User -->|HTTPS| CDN
    User -->|HTTPS| APIGW
    APIGW -->|JWT validation| AUTH
    APIGW -->|Forward| API
    API -->|Query/Write| DB
    API -->|Publish order| MQ
    API -->|Read/Write| S3
    MQ -->|Consume order| PAY
    PAY -->|Process payment| PSP

    subgraph "Trust Boundary: Public Internet"
        User
    end

    subgraph "Trust Boundary: DMZ"
        CDN
        APIGW
    end

    subgraph "Trust Boundary: Internal Network"
        AUTH
        API
        PAY
        DB
        MQ
        S3
    end

    subgraph "Trust Boundary: External"
        PSP
    end
```

---

## Step 2: Identify Trust Boundaries

| Boundary | Components | Notes |
|----------|-----------|-------|
| Public Internet ↔ DMZ | User → API Gateway | All user input is untrusted |
| DMZ ↔ Internal | API Gateway → API Server | Gateway should validate before forwarding |
| Internal ↔ External | Payment Service → PSP | External dependency; responses must be validated |
| Service ↔ Service | API → DB, API → MQ | Mutual authentication required |

---

## Step 3: STRIDE Analysis Per Component

### API Gateway

| Threat | Applicable? | Scenario | Severity |
|--------|:-----------:|----------|:--------:|
| **Spoofing** | ✅ | Attacker sends requests with forged JWT tokens | High |
| **Tampering** | ✅ | Man-in-the-middle modifies request body if TLS is misconfigured | High |
| **Repudiation** | ✅ | User denies placing an order; no request logging at gateway | Medium |
| **Info Disclosure** | ✅ | Verbose error messages reveal internal service topology | Medium |
| **DoS** | ✅ | Volumetric DDoS or application-layer slowloris attack | High |
| **Elevation of Privilege** | ✅ | Bypass rate limiting to brute-force auth endpoints | High |

### Auth Service

| Threat | Applicable? | Scenario | Severity |
|--------|:-----------:|----------|:--------:|
| **Spoofing** | ✅ | Credential stuffing using breached password lists | Critical |
| **Tampering** | ✅ | Attacker modifies password reset token in transit | High |
| **Repudiation** | ✅ | Admin account actions not logged | High |
| **Info Disclosure** | ✅ | User enumeration via different error messages for "user not found" vs "wrong password" | Medium |
| **DoS** | ✅ | Flood login endpoint to lock out legitimate users | High |
| **Elevation of Privilege** | ✅ | JWT `role` claim manipulation if signature not verified | Critical |

### Payment Service

| Threat | Applicable? | Scenario | Severity |
|--------|:-----------:|----------|:--------:|
| **Spoofing** | ✅ | Attacker impersonates internal API server to payment service | Critical |
| **Tampering** | ✅ | Modify order amount between API server and payment service | Critical |
| **Repudiation** | ✅ | Disputed transactions without end-to-end audit trail | High |
| **Info Disclosure** | ✅ | Credit card numbers logged in plaintext | Critical |
| **DoS** | ✅ | Queue flooding prevents order processing | High |
| **Elevation of Privilege** | ✅ | Payment service has unnecessary database write access | Medium |

### Database

| Threat | Applicable? | Scenario | Severity |
|--------|:-----------:|----------|:--------:|
| **Spoofing** | ✅ | Unauthorized service connects using shared credentials | High |
| **Tampering** | ✅ | SQL injection modifies order records | Critical |
| **Repudiation** | ✅ | No audit trail for who modified which records | High |
| **Info Disclosure** | ✅ | Database backup stored unencrypted in S3 | Critical |
| **DoS** | ✅ | Resource exhaustion via unoptimized queries | Medium |
| **Elevation of Privilege** | ✅ | Application uses database superuser account | High |

---

## Step 4: Risk Rating (DREAD)

Rating scale: 1 (Low) – 10 (Critical)

| Threat | Damage | Reproducibility | Exploitability | Affected Users | Discoverability | **Score** |
|--------|:------:|:---------------:|:--------------:|:--------------:|:---------------:|:---------:|
| JWT forgery at API Gateway | 8 | 7 | 6 | 9 | 5 | **7.0** |
| Credential stuffing on Auth | 9 | 9 | 8 | 8 | 8 | **8.4** |
| Payment amount tampering | 10 | 4 | 5 | 7 | 3 | **5.8** |
| SQL injection on Database | 10 | 7 | 6 | 10 | 6 | **7.8** |
| PII in plaintext logs | 9 | 10 | 9 | 8 | 7 | **8.6** |

---

## Step 5: Mitigations

| Threat | Mitigation | Control Type |
|--------|-----------|-------------|
| JWT forgery | RS256 asymmetric signing; token validation at gateway; short expiry (15 min) | Preventive |
| Credential stuffing | Rate limiting (10 attempts/min/IP); MFA enforcement; breached password check | Preventive + Detective |
| Payment tampering | Mutual TLS between services; HMAC signing on order messages; idempotency keys | Preventive |
| SQL injection | Parameterized queries only; ORM with strict mode; WAF as secondary control | Preventive |
| PII in logs | Structured logging with PII redaction middleware; log auditing; no raw request body logging | Preventive + Detective |

---

## Expected Outcome

After completing a STRIDE threat model:

1. You have a data flow diagram with explicit trust boundaries
2. Every component has been evaluated against all 6 STRIDE categories
3. Threats are rated by risk, not just listed
4. Mitigations are mapped to specific threats, not applied generically
5. The model is a **living document** that updates with every architecture change

## Common Pitfalls

- **Incomplete scope:** Only modeling the "happy path" and ignoring error handling, admin interfaces, and background jobs
- **Vague mitigations:** "Use encryption" without specifying what, where, and which algorithm
- **One-time exercise:** Threat models rot quickly; tie them to your CI/CD or architecture review process
- **Ignoring trust boundaries:** The most dangerous threats occur at boundary crossings
