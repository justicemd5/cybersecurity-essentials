# 05 — Application Security

> Most breaches exploit application-layer vulnerabilities, not network firewalls. Secure code is not optional — it's the primary defense.

---

## Learning Objectives

- Integrate security into every phase of the SDLC
- Understand and defend against the OWASP Top 10
- Implement proper input validation, authentication, and secrets handling
- Apply cryptography correctly (and know when you're doing it wrong)
- Design secure APIs

---

## 5.1 — Secure SDLC

```mermaid
flowchart LR
    A[Requirements] --> B[Design]
    B --> C[Development]
    C --> D[Testing]
    D --> E[Deployment]
    E --> F[Operations]
    F --> A

    A1[Security requirements<br/>Abuse cases] -.-> A
    B1[Threat modeling<br/>Architecture review] -.-> B
    C1[Secure coding standards<br/>SAST, pre-commit hooks] -.-> C
    D1[DAST, penetration testing<br/>Dependency scanning] -.-> D
    E1[Secrets management<br/>Config hardening] -.-> E
    F1[Monitoring, patching<br/>Incident response] -.-> F
```

### Key Principle: Shift Left

Finding and fixing vulnerabilities earlier is exponentially cheaper:

| Phase Found | Relative Cost to Fix |
|:----------:|:-------------------:|
| Requirements | 1x |
| Design | 5x |
| Development | 10x |
| Testing | 25x |
| Production | 100x+ |

---

## 5.2 — OWASP Top 10 (2021)

| # | Vulnerability | Impact | Key Defense |
|:-:|-------------|--------|------------|
| A01 | Broken Access Control | Unauthorized data access, privilege escalation | Server-side authorization on every request |
| A02 | Cryptographic Failures | Data exposure, credential theft | TLS 1.3, AES-256, proper key management |
| A03 | Injection | Data theft, system compromise | Parameterized queries, input validation |
| A04 | Insecure Design | Fundamental architectural flaws | Threat modeling, secure design patterns |
| A05 | Security Misconfiguration | System compromise via defaults | Hardening checklists, IaC scanning |
| A06 | Vulnerable Components | Exploit via known CVEs | Dependency scanning, patching |
| A07 | Identity & Auth Failures | Account takeover | MFA, secure session management |
| A08 | Software & Data Integrity | Supply chain attacks, tampered updates | Code signing, SRI, artifact verification |
| A09 | Security Logging & Monitoring | Undetected breaches | Centralized logging, alerting |
| A10 | Server-Side Request Forgery | Internal network access, cloud metadata theft | Input validation, network restrictions |

---

## 5.3 — Input Validation

**Rule:** Never trust any input from any source — URL parameters, headers, cookies, request bodies, file uploads, and even data from your own database (it may have been tampered with).

### Validation Strategy

```mermaid
flowchart TD
    A[Input Received] --> B{Schema Valid?}
    B -->|No| C[Reject: 400 Bad Request]
    B -->|Yes| D{Type Correct?}
    D -->|No| C
    D -->|Yes| E{Length Within Bounds?}
    E -->|No| C
    E -->|Yes| F{Allowlist Match?}
    F -->|No| C
    F -->|Yes| G{Business Logic Valid?}
    G -->|No| C
    G -->|Yes| H[Accept and Process]
    H --> I[Output Encode for Context]
```

**Allowlist over blocklist:** Define what IS allowed, not what ISN'T. Blocklists always have gaps.

---

## 5.4 — Cryptography Essentials

| Use Case | Algorithm | Key Size | Notes |
|----------|----------|---------|-------|
| Symmetric encryption | AES-256-GCM | 256-bit | Authenticated encryption — preferred |
| Asymmetric encryption | RSA-OAEP | 2048+ bit | For key exchange; use ECC for performance |
| Digital signatures | Ed25519 or ECDSA P-256 | 256-bit | JWT signing, code signing |
| Password hashing | Argon2id | N/A | bcrypt as fallback; NEVER MD5/SHA for passwords |
| Data hashing | SHA-256 or SHA-3 | 256-bit | File integrity, checksums |
| Key derivation | HKDF or PBKDF2 | N/A | Derive multiple keys from one secret |
| TLS | TLS 1.3 | N/A | Minimum TLS 1.2; prefer 1.3 |

**Common cryptography mistakes:**
- Using ECB mode (patterns preserved)
- Using MD5 or SHA-1 for anything security-sensitive
- Rolling your own crypto
- Hardcoding encryption keys
- Not using authenticated encryption (AES-CBC without HMAC)

---

## 5.5 — Secrets Management

```mermaid
flowchart LR
    subgraph "❌ Bad Practices"
        B1[Hardcoded in source]
        B2[In .env files in git]
        B3[In CI/CD env vars<br/>visible in logs]
        B4[Shared via Slack/email]
    end

    subgraph "✅ Good Practices"
        G1[Secrets Manager<br/>AWS SM, Vault, GCP SM]
        G2[Short-lived credentials<br/>STS, OIDC federation]
        G3[Automatic rotation<br/>No human in the loop]
        G4[Audit logging<br/>Who accessed what, when]
    end
```

---

## Examples

| File | Description |
|------|-------------|
| [vulnerable-app-analysis.md](examples/vulnerable-app-analysis.md) | Analyze vulnerabilities in a sample web application |
| [secure-api-example.yaml](examples/secure-api-example.yaml) | OpenAPI spec with security best practices |
| [input-validation-patterns.md](examples/input-validation-patterns.md) | Input validation patterns for common data types |

---

**Next → [06 - Cloud Security](../06-cloud-security/README.md)**
