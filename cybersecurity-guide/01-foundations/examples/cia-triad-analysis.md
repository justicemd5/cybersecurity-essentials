# Example: CIA Triad Trade-Off Analysis

## Purpose

Demonstrate how to analyze a real system through the lens of the CIA triad, identifying which properties matter most and how security controls map to each.

## Scenario

You are the security engineer for **MedVault**, a cloud-hosted electronic health records (EHR) platform. The system stores patient records, allows physicians to update treatment plans, and provides a patient portal for viewing lab results.

---

## Analysis

### System Components

| Component | Description |
|-----------|-------------|
| Patient Portal | Web app for patients to view records |
| Physician Dashboard | Web app for doctors to read/write records |
| EHR Database | PostgreSQL database storing all health records |
| API Gateway | REST API serving both frontends |
| Audit Log Service | Immutable log of all data access |

### CIA Prioritization

For a healthcare system, **all three properties are critical**, but their relative priority differs by component:

| Component | Confidentiality | Integrity | Availability | Rationale |
|-----------|:-:|:-:|:-:|-----------|
| EHR Database | 🔴 Critical | 🔴 Critical | 🟡 High | HIPAA requires confidentiality; incorrect records can kill patients |
| Patient Portal | 🔴 Critical | 🟡 High | 🟡 High | PHI exposure is a breach; patients tolerate short outages |
| Physician Dashboard | 🔴 Critical | 🔴 Critical | 🔴 Critical | Doctors need accurate data available during emergencies |
| API Gateway | 🟡 High | 🔴 Critical | 🔴 Critical | Tampered API responses could alter treatment data |
| Audit Log Service | 🟡 High | 🔴 Critical | 🟡 High | Logs must be tamper-proof for compliance |

### Controls Mapped to CIA

```
┌─────────────────────────────────────────────────────────┐
│                    CONFIDENTIALITY                        │
├─────────────────────────────────────────────────────────┤
│  • AES-256 encryption at rest (database, backups)        │
│  • TLS 1.3 for all data in transit                       │
│  • Field-level encryption for SSN, DOB                   │
│  • Role-based access: doctors see only their patients    │
│  • Data masking in non-production environments           │
│  • Session timeout after 15 minutes of inactivity        │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│                      INTEGRITY                           │
├─────────────────────────────────────────────────────────┤
│  • Database checksums on critical fields                 │
│  • Append-only audit log with cryptographic chaining     │
│  • Input validation on all API endpoints                 │
│  • Digital signatures on prescription records            │
│  • Database transaction isolation (SERIALIZABLE)         │
│  • API response signing for physician dashboard          │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│                     AVAILABILITY                         │
├─────────────────────────────────────────────────────────┤
│  • Multi-AZ database deployment with automatic failover  │
│  • Rate limiting on API gateway (prevent DDoS)           │
│  • CDN for static assets                                 │
│  • Read replicas for physician dashboard queries         │
│  • RPO: 1 minute | RTO: 5 minutes for database          │
│  • Chaos engineering: monthly failover drills            │
└─────────────────────────────────────────────────────────┘
```

---

## Trade-Off Example

**Scenario:** The security team proposes mandatory re-authentication for every patient record access (confidentiality improvement).

**Trade-off analysis:**

- ✅ **Confidentiality:** Significantly improved — stolen sessions can't access multiple records
- ❌ **Availability:** Degraded — emergency room doctors lose time re-authenticating during critical moments
- ⚖️ **Resolution:** Implement step-up authentication only for *bulk access* (>5 records in 10 minutes), and allow session-based access for individual records with a 15-minute timeout

This is the essence of security engineering: not maximizing a single property, but finding the right balance for the threat environment.

---

## Expected Outcome

After completing this exercise for your own systems, you should have:

1. A component inventory with CIA prioritization
2. A mapping of existing controls to CIA properties
3. Identified gaps where a property is under-protected
4. Trade-off documentation for any proposed control changes

## Key Takeaway

The CIA triad is not a checklist — it is a **decision framework**. Every security investment should be justifiable in terms of which property it protects, for which asset, against which threat.
