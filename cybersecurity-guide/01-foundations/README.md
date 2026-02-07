# 01 — Cybersecurity Foundations

> Before touching any tool, firewall rule, or detection engine, you need a mental framework for how security works. This section builds that framework.

---

## Learning Objectives

After completing this section, you will be able to:

- Articulate the CIA triad and explain why each property matters differently per system
- Apply defense-in-depth as an architectural strategy, not a buzzword
- Explain zero trust principles and how they differ from perimeter security
- Conduct a basic threat model using STRIDE
- Identify and reduce attack surfaces in real systems
- Recognize common attacker motivations and how they shape attack patterns

---

## 1.1 — The CIA Triad

The three foundational properties of information security:

| Property | Definition | Breach Example |
|----------|-----------|----------------|
| **Confidentiality** | Information is accessible only to authorized entities | Database dump leaked on the internet |
| **Integrity** | Information is accurate and unaltered by unauthorized parties | Attacker modifies wire transfer amount |
| **Availability** | Systems and data are accessible when needed | DDoS takes down an e-commerce site during Black Friday |

### Why This Matters

Every security control you ever implement maps back to one or more of these properties. When evaluating a security decision, ask: *"Which leg of the triad does this protect, and at what cost to the others?"*

**Common pitfall:** Organizations over-index on confidentiality (encryption everywhere) while neglecting integrity (no file integrity monitoring) and availability (no DDoS protection, no tested backups).

### Extended Properties

Modern frameworks add:

- **Authenticity** — Proof that data comes from a claimed source
- **Non-repudiation** — A party cannot deny having performed an action
- **Accountability** — Actions can be traced to a responsible entity

```mermaid
graph TD
    A[Information Security] --> B[Confidentiality]
    A --> C[Integrity]
    A --> D[Availability]
    B --> B1[Encryption]
    B --> B2[Access Controls]
    B --> B3[Data Classification]
    C --> C1[Hashing / Checksums]
    C --> C2[Digital Signatures]
    C --> C3[File Integrity Monitoring]
    D --> D1[Redundancy]
    D --> D2[DDoS Protection]
    D --> D3[Backup & Recovery]
    
    style A fill:#1a1a2e,color:#e94560
    style B fill:#16213e,color:#e94560
    style C fill:#16213e,color:#e94560
    style D fill:#16213e,color:#e94560
```

---

## 1.2 — Defense in Depth

Defense in depth is a layered security strategy where multiple independent controls protect a single asset. If one layer fails, the next layer contains the threat.

### The Layers

```mermaid
graph LR
    subgraph "Defense in Depth Layers"
        A[Physical Security] --> B[Perimeter / Network]
        B --> C[Host / OS]
        C --> D[Application]
        D --> E[Data]
    end

    subgraph "Controls at Each Layer"
        A1[Badge access, cameras, locks]
        B1[Firewalls, IDS/IPS, DMZ]
        C1[Hardening, patching, AV/EDR]
        D1[Input validation, AuthN/AuthZ, WAF]
        E1[Encryption at rest, DLP, access logging]
    end

    A --- A1
    B --- B1
    C --- C1
    D --- D1
    E --- E1
```

### Attacker Perspective

An attacker encountering defense in depth must chain multiple exploits across different layers. Each layer:
- Increases attacker cost (time, tools, skill)
- Increases detection probability
- Limits blast radius if a layer is bypassed

### Anti-Pattern: Single Point of Reliance

Relying on a single control (e.g., "we have a WAF, so we don't need input validation") is the most dangerous pattern in security architecture. A WAF bypass immediately exposes the application.

---

## 1.3 — Zero Trust Architecture

Zero trust replaces the legacy "castle and moat" model with a principle: **never trust, always verify**.

### Core Principles

1. **Verify explicitly** — Authenticate and authorize every request based on all available data points (identity, device, location, behavior)
2. **Least privilege access** — Grant minimum permissions required, scoped by time and context
3. **Assume breach** — Design systems as if the attacker is already inside the network

### Zero Trust vs. Perimeter Security

```mermaid
graph TB
    subgraph "Perimeter Security (Legacy)"
        direction TB
        FW[Firewall] --> TRUSTED[Trusted Internal Network]
        TRUSTED --> S1[Server A]
        TRUSTED --> S2[Server B]
        TRUSTED --> S3[Server C]
        S1 <--> S2
        S2 <--> S3
        S1 <--> S3
    end

    subgraph "Zero Trust"
        direction TB
        PDP[Policy Decision Point]
        UA[User A] -->|AuthN + AuthZ| PDP
        UB[User B] -->|AuthN + AuthZ| PDP
        PDP -->|Scoped Access| R1[Resource 1]
        PDP -->|Scoped Access| R2[Resource 2]
        PDP -->|Scoped Access| R3[Resource 3]
    end
```

In the perimeter model, once inside the firewall, lateral movement is trivial. In zero trust, every resource access requires independent verification.

### Production Reality

Full zero trust is a multi-year journey. Practical steps:
1. Implement strong identity verification (MFA everywhere)
2. Microsegment the network
3. Apply least privilege to all service accounts
4. Log and monitor all access decisions
5. Encrypt all internal traffic (mutual TLS)

---

## 1.4 — Threat Modeling

Threat modeling is a structured approach to identifying what can go wrong, how likely it is, and what to do about it. It should happen **before** code is written, not after a breach.

### STRIDE Framework

| Threat | Property Violated | Example |
|--------|------------------|---------|
| **S**poofing | Authenticity | Attacker impersonates a user via stolen session token |
| **T**ampering | Integrity | Man-in-the-middle modifies API response |
| **R**epudiation | Non-repudiation | User denies making a financial transaction; no audit log exists |
| **I**nformation Disclosure | Confidentiality | Error message reveals database schema |
| **D**enial of Service | Availability | Attacker floods login endpoint with requests |
| **E**levation of Privilege | Authorization | Regular user accesses admin API via IDOR |

### Threat Modeling Process

```mermaid
flowchart TD
    A[1. Decompose the System] --> B[2. Identify Trust Boundaries]
    B --> C[3. Identify Threats per Component]
    C --> D[4. Rate Threats - DREAD or Risk Matrix]
    D --> E[5. Define Mitigations]
    E --> F[6. Validate Mitigations]
    F --> G[7. Iterate on Design Changes]
    G --> A
```

**Key insight:** Threat modeling is iterative. Every architecture change, new integration, or feature addition should trigger a re-evaluation.

---

## 1.5 — Attack Surface

The attack surface is the sum of all points where an attacker can attempt to enter or extract data from a system.

### Categories

- **Network attack surface** — Open ports, exposed services, API endpoints
- **Software attack surface** — Libraries, dependencies, custom code, input parsers
- **Human attack surface** — Phishing, social engineering, insider threats
- **Physical attack surface** — USB ports, unlocked workstations, dumpster diving

### Reducing Attack Surface

| Action | Effect |
|--------|--------|
| Close unused ports | Fewer network entry points |
| Remove unused software packages | Fewer exploitable binaries |
| Disable default accounts | Eliminate known credentials |
| Minimize API surface | Fewer endpoints to test and defend |
| Network segmentation | Limit blast radius |
| Principle of least privilege | Limit what compromised accounts can do |

---

## 1.6 — Attacker Motivations and Threat Actors

Understanding *who* attacks and *why* shapes your defensive priorities.

| Threat Actor | Motivation | Typical Targets | Sophistication |
|-------------|-----------|----------------|---------------|
| Script kiddies | Notoriety, curiosity | Low-hanging fruit, unpatched systems | Low |
| Cybercriminals | Financial gain | PII, payment data, ransomware targets | Medium-High |
| Hacktivists | Ideological | Government, corporations | Medium |
| Nation-states (APT) | Espionage, disruption | Critical infrastructure, defense, IP | Very High |
| Insiders | Revenge, greed, coercion | Employer's data and systems | Varies |
| Competitors | Business advantage | Trade secrets, customer data | Medium |

### The Cyber Kill Chain (Lockheed Martin)

```mermaid
flowchart LR
    A[Reconnaissance] --> B[Weaponization]
    B --> C[Delivery]
    C --> D[Exploitation]
    D --> E[Installation]
    E --> F[Command & Control]
    F --> G[Actions on Objectives]
```

Defenders aim to **break the chain** at the earliest possible stage. Detection at the reconnaissance phase is far cheaper than incident response after actions on objectives.

---

## Examples

All examples for this section are in the [`examples/`](examples/) directory:

| File | Description |
|------|-------------|
| [cia-triad-analysis.md](examples/cia-triad-analysis.md) | Analyze CIA triad trade-offs for a real system |
| [threat-model-stride.md](examples/threat-model-stride.md) | Complete STRIDE threat model for a web application |
| [attack-surface-audit.md](examples/attack-surface-audit.md) | Practical attack surface audit checklist |
| [security-anti-patterns.md](examples/security-anti-patterns.md) | Common security anti-patterns vs. best practices |
| [defense-in-depth-architecture.md](examples/defense-in-depth-architecture.md) | Layered security architecture for an e-commerce platform |

---

**Next → [02 - Network Security](../02-network-security/README.md)**
