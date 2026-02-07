# Container Image Vulnerability Scan Report

## Scan Metadata

| Field | Value |
|-------|-------|
| **Image** | `registry.example.com/web-app:v2.4.1` |
| **Digest** | `sha256:a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2` |
| **Scanner** | Trivy v0.52.0 |
| **Scan Date** | 2024-11-15T08:30:00Z |
| **Base Image** | `node:20-alpine3.19` |
| **Total Packages** | 287 (OS: 42, npm: 245) |
| **Image Size** | 187 MB |

---

## Summary

| Severity | Count | Status |
|:--------:|:-----:|:------:|
| 🔴 Critical | 2 | ❌ Pipeline blocked |
| 🟠 High | 5 | ⚠️ Remediation required within 7 days |
| 🟡 Medium | 12 | ⚠️ Remediation required within 30 days |
| 🔵 Low | 8 | ℹ️ Track in backlog |
| ⚪ Negligible | 3 | ℹ️ Informational |
| **Total** | **30** | |

**Policy Result: ❌ FAILED** — 2 critical vulnerabilities exceed the pipeline threshold.

---

## Critical Vulnerabilities

### CVE-2024-21626 — runc Container Escape

| Field | Detail |
|-------|--------|
| **Package** | runc 1.1.10 |
| **Fixed In** | 1.1.12 |
| **CVSS Score** | 8.6 (Critical) |
| **Attack Vector** | Local (from within container) |
| **Exploitability** | Proof of concept available |
| **MITRE ATT&CK** | T1611 — Escape to Host |

**Description**: A file descriptor leak in runc allows an attacker inside a container to gain access to the host filesystem by exploiting the `/proc/self/fd` directory during container initialization.

**Impact**: Complete container escape. An attacker with code execution inside any container on the node can:
- Read/write any file on the host
- Access other containers on the same node
- Pivot to the Kubernetes control plane via kubelet credentials

**Remediation**:
```bash
# Update base image or runtime
# If using containerd:
sudo apt-get update && sudo apt-get install -y runc=1.1.12-0ubuntu1

# If building with Docker:
# Update Docker Engine which bundles runc
sudo apt-get install docker-ce=5:25.0.3-1~ubuntu
```

**Workaround** (if immediate patching not possible):
- Ensure all pods run with `readOnlyRootFilesystem: true`
- Enforce `allowPrivilegeEscalation: false`
- Use seccomp RuntimeDefault profile

---

### CVE-2024-3094 — xz/liblzma Backdoor

| Field | Detail |
|-------|--------|
| **Package** | xz-utils 5.6.0 |
| **Fixed In** | 5.6.1+really5.4.5-1 (downgrade) |
| **CVSS Score** | 10.0 (Critical) |
| **Attack Vector** | Network |
| **Exploitability** | Active exploitation |
| **MITRE ATT&CK** | T1195.002 — Supply Chain Compromise |

**Description**: A malicious maintainer inserted a backdoor into xz/liblzma that hooks into OpenSSH's authentication flow via systemd, allowing remote code execution on affected systems.

**Impact**: Remote code execution without authentication on any container running affected xz versions with OpenSSH.

**Remediation**:
```dockerfile
# Pin to safe xz version in Dockerfile
RUN apk add --no-cache xz=5.4.5-r0

# Or better: use distroless base images that don't include xz
FROM gcr.io/distroless/nodejs20-debian12:nonroot
```

---

## High Vulnerabilities

| CVE | Package | Installed | Fixed | CVSS | Description |
|-----|---------|-----------|-------|:----:|-------------|
| CVE-2024-22365 | pam 1.5.2 | 1.5.2-6 | 1.5.2-7 | 7.8 | Local privilege escalation via PAM module loading |
| CVE-2024-0567 | gnutls 3.8.2 | 3.8.2-1 | 3.8.3-1 | 7.5 | Certificate verification bypass in TLS handshake |
| CVE-2023-50387 | bind-libs 9.18.19 | 9.18.19-1 | 9.18.24-1 | 7.5 | KeyTrap: CPU exhaustion via DNSSEC validation |
| CVE-2024-28849 | follow-redirects (npm) | 1.15.4 | 1.15.6 | 7.4 | Authorization header leak on cross-origin redirect |
| CVE-2024-29041 | express (npm) | 4.18.2 | 4.19.2 | 7.5 | Open redirect via malformed URL |

---

## Medium Vulnerabilities (Sample)

| CVE | Package | Installed | Fixed | CVSS | Description |
|-----|---------|-----------|-------|:----:|-------------|
| CVE-2024-2236 | libgcrypt 1.10.2 | 1.10.2-1 | 1.10.3-1 | 5.9 | Side-channel attack in RSA decryption |
| CVE-2024-0727 | openssl 3.1.4 | 3.1.4-1 | 3.1.5-1 | 5.5 | NULL dereference in PKCS12 parsing |
| CVE-2023-52425 | expat 2.5.0 | 2.5.0-2 | 2.6.0-1 | 5.3 | XML parsing DoS via large tokens |

---

## SBOM Summary (Software Bill of Materials)

### OS Packages (Alpine 3.19)

| Package | Version | License |
|---------|---------|---------|
| alpine-baselayout | 3.4.3-r2 | GPL-2.0 |
| busybox | 1.36.1-r15 | GPL-2.0 |
| ca-certificates | 20240226-r0 | GPL-2.0+ |
| libcrypto3 | 3.1.4-r5 | Apache-2.0 |
| libssl3 | 3.1.4-r5 | Apache-2.0 |
| musl | 1.2.4_git20230717-r4 | MIT |
| nodejs | 20.11.1-r0 | MIT |
| zlib | 1.3.1-r0 | Zlib |

### npm Dependencies (Top 20 by Risk)

| Package | Version | Direct/Transitive | Known CVEs |
|---------|---------|:-----------------:|:----------:|
| express | 4.18.2 | Direct | 1 |
| follow-redirects | 1.15.4 | Transitive | 1 |
| jsonwebtoken | 9.0.2 | Direct | 0 |
| axios | 1.6.5 | Direct | 0 |
| pg | 8.11.3 | Direct | 0 |
| helmet | 7.1.0 | Direct | 0 |
| cors | 2.8.5 | Direct | 0 |

---

## Remediation Plan

### Immediate (Block Pipeline — Fix Before Deploy)

| Priority | CVE | Action | Owner | ETA |
|:--------:|-----|--------|-------|-----|
| P0 | CVE-2024-21626 | Update container runtime to runc ≥ 1.1.12 | Platform Team | 24 hours |
| P0 | CVE-2024-3094 | Rebuild image from Alpine 3.19.1+ or switch to distroless | App Team | 24 hours |

### Short-Term (7 Days)

| Priority | CVE | Action | Owner | ETA |
|:--------:|-----|--------|-------|-----|
| P1 | CVE-2024-22365 | Update pam to 1.5.2-7 | Platform Team | 7 days |
| P1 | CVE-2024-0567 | Update gnutls to 3.8.3+ | Platform Team | 7 days |
| P1 | CVE-2023-50387 | Update bind-libs to 9.18.24+ | Platform Team | 7 days |
| P1 | CVE-2024-28849 | `npm audit fix` — update follow-redirects | App Team | 3 days |
| P1 | CVE-2024-29041 | Update express to 4.19.2+ | App Team | 3 days |

### Medium-Term (30 Days)

| Priority | Action | Owner |
|:--------:|--------|-------|
| P2 | Update all medium-severity packages | App Team |
| P2 | Migrate to distroless base image | App Team |
| P2 | Add Cosign signature verification to admission controller | Platform Team |
| P2 | Enable SBOM attestation in CI pipeline | DevOps Team |

---

## Automation Integration

```yaml
# .github/workflows/image-scan.yml
name: Container Image Scan
on:
  push:
    branches: [main]
  pull_request:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build image
        run: docker build -t myapp:${{ github.sha }} .

      - name: Run Trivy scan
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: myapp:${{ github.sha }}
          format: 'sarif'
          output: 'trivy-results.sarif'
          severity: 'CRITICAL,HIGH'
          exit-code: '1'  # Fail pipeline on critical/high

      - name: Upload scan results to GitHub Security
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'trivy-results.sarif'

      - name: Generate SBOM
        run: |
          trivy image --format cyclonedx \
            --output sbom-cyclonedx.json \
            myapp:${{ github.sha }}

      - name: Upload SBOM artifact
        uses: actions/upload-artifact@v4
        with:
          name: sbom
          path: sbom-cyclonedx.json
```
