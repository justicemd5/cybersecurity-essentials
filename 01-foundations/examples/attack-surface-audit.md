# Example: Attack Surface Audit Checklist

## Purpose

Provide a structured, repeatable checklist for auditing the attack surface of a production system. This is not a vulnerability scan — it is a systematic inventory of *where* an attacker could interact with your system.

## Explanation

Attack surface reduction is one of the highest-ROI security activities. You cannot defend what you do not know exists. This checklist is designed to be executed quarterly or after any significant architecture change.

---

## Network Attack Surface

### External-Facing Services

```bash
# Discover open ports on your external IPs
# Run from an external vantage point (not inside your network)
nmap -sS -sV -p- --open -oN external-scan.txt <your-public-ip-range>

# Check for unexpected services
# Expected: 80 (HTTP→redirect), 443 (HTTPS), maybe 22 (SSH with key-only)
# Red flags: 3306 (MySQL), 5432 (PostgreSQL), 6379 (Redis), 9200 (Elasticsearch)
```

| Check | Status | Notes |
|-------|:------:|-------|
| All external-facing ports documented | ☐ | |
| No database ports exposed to internet | ☐ | |
| No management interfaces (admin panels) externally accessible | ☐ | |
| SSH restricted to bastion host or VPN only | ☐ | |
| All HTTP redirects to HTTPS | ☐ | |
| TLS configuration rated A+ on SSL Labs | ☐ | |
| DNS zone transfer disabled | ☐ | |
| Unused subdomains removed or pointed to nothing | ☐ | |
| Cloud storage buckets not publicly accessible | ☐ | |
| API endpoints require authentication | ☐ | |

### Internal Network

| Check | Status | Notes |
|-------|:------:|-------|
| Network segmentation in place (prod/staging/dev/corp) | ☐ | |
| East-west traffic filtered (not flat network) | ☐ | |
| Service-to-service communication authenticated | ☐ | |
| Legacy protocols disabled (Telnet, FTP, SNMPv1) | ☐ | |
| Internal DNS does not leak to external resolvers | ☐ | |

---

## Software Attack Surface

### Dependencies

```bash
# Node.js — check for known vulnerabilities
npm audit --production

# Python — check for known vulnerabilities  
pip-audit

# Container images — scan for CVEs
trivy image your-app:latest

# Check for outdated dependencies
npm outdated
pip list --outdated
```

| Check | Status | Notes |
|-------|:------:|-------|
| All dependencies pinned to specific versions | ☐ | |
| No known critical/high CVEs in dependencies | ☐ | |
| Dependency audit integrated into CI/CD | ☐ | |
| Unused dependencies removed | ☐ | |
| Private registry used (not pulling directly from public) | ☐ | |

### Application

| Check | Status | Notes |
|-------|:------:|-------|
| All API endpoints documented and intentional | ☐ | |
| Debug endpoints disabled in production | ☐ | |
| Default credentials changed on all services | ☐ | |
| Error messages do not reveal internal details | ☐ | |
| File upload functionality restricted (type, size, destination) | ☐ | |
| Admin interfaces behind separate authentication | ☐ | |
| Unused features/routes removed from codebase | ☐ | |
| GraphQL introspection disabled in production | ☐ | |
| CORS policy explicitly configured (not wildcard) | ☐ | |

---

## Human Attack Surface

| Check | Status | Notes |
|-------|:------:|-------|
| Security awareness training completed (last 12 months) | ☐ | |
| Phishing simulation conducted (last 6 months) | ☐ | |
| Offboarding process revokes all access within 24 hours | ☐ | |
| Shared accounts eliminated | ☐ | |
| MFA enforced for all employees | ☐ | |
| Privileged access requires separate credentials | ☐ | |
| Contractor access time-limited and scoped | ☐ | |

---

## Cloud / Infrastructure Attack Surface

| Check | Status | Notes |
|-------|:------:|-------|
| Cloud account root/owner credentials secured with MFA + hardware key | ☐ | |
| No IAM users with `*:*` permissions | ☐ | |
| Service accounts use minimal required permissions | ☐ | |
| CloudTrail / Activity Log / Audit Log enabled | ☐ | |
| Publicly accessible resources inventoried and justified | ☐ | |
| Secrets stored in vault (not environment variables or code) | ☐ | |
| Infrastructure as Code (IaC) scanned for misconfigurations | ☐ | |

---

## Physical Attack Surface

| Check | Status | Notes |
|-------|:------:|-------|
| Server rooms require badge + biometric access | ☐ | |
| USB ports disabled on servers (BIOS/OS level) | ☐ | |
| Workstations auto-lock after 5 minutes | ☐ | |
| Visitor access logged and escorted | ☐ | |
| Sensitive documents shredded (not just recycled) | ☐ | |

---

## Attack Surface Inventory Template

After completing the audit, compile results into an inventory:

```
Asset: api.shopstream.com
Type: External API endpoint
Open Ports: 443/tcp (HTTPS)
Authentication: JWT bearer token required
Authorization: Role-based (customer, merchant, admin)
Data Sensitivity: High (PII, payment data)
Last Reviewed: 2026-02-07
Owner: Platform Team
Risk Rating: High
Notes: Rate limiting in place; WAF enabled
```

---

## Expected Outcome

After completing this audit:

1. A complete inventory of all interaction points with your system
2. Identified items that should not be exposed (shadow IT, forgotten services)
3. Prioritized remediation list for reducing attack surface
4. Baseline for future comparison (detect attack surface drift)

## Key Takeaway

Attack surface audits are not one-time events. Systems grow organically — new endpoints appear, developers expose debug tools, cloud resources get misconfigured. Schedule this quarterly at minimum.
