# Cybersecurity Essentials — A Hands-On Learning Guide

> A comprehensive, production-oriented cybersecurity guide for software engineers, SOC analysts, and platform engineers transitioning into or deepening their security expertise.

---

## Who This Guide Is For

- **Software engineers** transitioning into cybersecurity roles
- **Junior to mid-level security engineers** seeking structured domain knowledge
- **SOC analysts** wanting deeper technical foundations
- **Platform/DevOps engineers** building security into infrastructure

**Prerequisites:** Basic Linux CLI, networking fundamentals (IP, TCP, DNS), and at least one programming language. No prior cybersecurity tooling experience required.

---

## Repository Structure

```
cybersecurity-guide/
├── README.md                              ← You are here
├── LEARNING_PLAN.md                       ← Week-by-week study plan with checkboxes
│
│   ── Defensive Foundations (Sections 1–12) ──
├── 01-foundations/                         ← Security principles, threat modeling, mental models
├── 02-network-security/                   ← TCP/IP, firewalls, IDS/IPS, segmentation
├── 03-operating-system-security/          ← Linux/Windows hardening, process isolation
├── 04-identity-and-access-management/     ← AuthN/AuthZ, OAuth2, RBAC/ABAC
├── 05-application-security/               ← OWASP Top 10, secure SDLC, offensive web attacks
├── 06-cloud-security/                     ← AWS/Azure/GCP, cloud IAM, misconfigs
├── 07-container-and-kubernetes-security/  ← Image scanning, K8s RBAC, network policies
├── 08-security-operations-soc/            ← SIEM, log collection, alert triage
├── 09-detection-and-response/             ← MITRE ATT&CK, EDR, incident response
├── 10-vulnerability-management/           ← Scanning, CVSS, patch management
├── 11-governance-risk-and-compliance/     ← ISO 27001, NIST, SOC 2, GDPR
├── 12-advanced-topics/                    ← Red teaming, threat hunting, AI security
│
│   ── Offensive Security / OSCP Track (Sections 13–20) ──
├── 13-shells-and-post-exploitation/       ← Reverse shells, file transfers, post-exploitation
├── 14-password-attacks/                   ← Hash cracking, brute forcing, credential extraction
├── 15-linux-privilege-escalation/         ← Sudo, SUID, cron, capabilities, kernel exploits
├── 16-windows-privilege-escalation/       ← Services, tokens, registry, Potato attacks
├── 17-active-directory-attacks/           ← Kerberoasting, lateral movement, DCSync, BloodHound
├── 18-pivoting-and-tunneling/             ← SSH forwarding, Chisel, Ligolo-ng, proxychains
├── 19-client-side-and-evasion/            ← Office macros, HTA, shellcode runners, AV evasion
├── 20-exploit-development/                ← Public exploit research, modification, cross-compiling
│
└── appendix/                              ← Tools reference, glossary, lab setup
```

---

## How to Use This Guide

### Study Approach

1. **Sequential study:** Sections are ordered by increasing complexity. Start at `01-foundations` and work forward.
2. **Domain-specific deep dive:** Jump directly to any section if you already have foundations covered.
3. **Hands-on first:** Every section has dedicated example files. Read the theory, then work through every example.

### Example File Convention

Every example lives in its own file under an `examples/` directory within each section. Each example file contains:

- **Purpose** — What the example demonstrates
- **Explanation** — Context and walkthrough
- **Configuration/Code** — Commented, production-grade content
- **Expected Outcome** — What you should observe or conclude

### Learning Plan

For a structured week-by-week guide with tool setup instructions, exercises, and checkpoints, see **[LEARNING_PLAN.md](LEARNING_PLAN.md)**. It covers exactly what to install, how to configure it, and what to practice for every section.

### Diagram Convention

Diagrams use **Mermaid** syntax (renderable on GitHub, GitLab, and most Markdown viewers). Each major section includes at least one diagram that illustrates a security flow, attack path, trust boundary, or architecture — never decoration.

---

## Domain Overview

| # | Domain | Key Topics | Complexity |
|---|--------|-----------|------------|
| 01 | Foundations | CIA triad, defense in depth, zero trust, threat modeling | ⭐ |
| 02 | Network Security | Firewalls, IDS/IPS, DNS security, segmentation | ⭐⭐ |
| 03 | OS Security | Linux/Windows hardening, process isolation, auditing | ⭐⭐ |
| 04 | Identity & Access Management | OAuth2, OIDC, RBAC/ABAC, privilege escalation | ⭐⭐ |
| 05 | Application Security | OWASP Top 10, secure SDLC, offensive web attacks | ⭐⭐⭐ |
| 06 | Cloud Security | Shared responsibility, cloud IAM, misconfigurations | ⭐⭐⭐ |
| 07 | Container & K8s Security | Image scanning, K8s RBAC, pod security standards | ⭐⭐⭐ |
| 08 | Security Operations (SOC) | SIEM, log correlation, alert triage | ⭐⭐⭐ |
| 09 | Detection & Response | MITRE ATT&CK, EDR, forensics | ⭐⭐⭐⭐ |
| 10 | Vulnerability Management | CVSS, scanning, remediation tracking | ⭐⭐⭐ |
| 11 | GRC | ISO 27001, NIST CSF, SOC 2, GDPR | ⭐⭐⭐ |
| 12 | Advanced Topics | Red teaming, threat hunting, AI security | ⭐⭐⭐⭐⭐ |
| | **── OSCP Offensive Track ──** | | |
| 13 | Shells & Post-Exploitation | Reverse/bind shells, stabilisation, file transfers | ⭐⭐⭐ |
| 14 | Password Attacks | Hash cracking, Hashcat/John, Responder, credential extraction | ⭐⭐⭐ |
| 15 | Linux Privilege Escalation | Sudo, SUID, cron, capabilities, kernel exploits | ⭐⭐⭐⭐ |
| 16 | Windows Privilege Escalation | Services, tokens, Potato attacks, registry exploits | ⭐⭐⭐⭐ |
| 17 | Active Directory Attacks | Kerberoasting, lateral movement, DCSync, BloodHound | ⭐⭐⭐⭐⭐ |
| 18 | Pivoting & Tunneling | SSH forwarding, Chisel, Ligolo-ng, multi-hop | ⭐⭐⭐⭐ |
| 19 | Client-Side & AV Evasion | Office macros, HTA, shellcode runners, AMSI bypass | ⭐⭐⭐⭐ |
| 20 | Exploit Research & Modification | searchsploit, exploit modification, cross-compiling | ⭐⭐⭐⭐ |

---

## Key Principles of This Guide

1. **Production-oriented** — Examples reflect real-world configurations, not toy demos.
2. **Attacker perspective included** — Understanding offense is essential for defense.
3. **Why, not just how** — Every control is explained in terms of the threat it mitigates.
4. **Common pitfalls highlighted** — We call out what goes wrong in real environments.
5. **Tool-agnostic where possible** — Concepts over vendor lock-in, with specific tool examples where useful.

---

## Recommended Lab Environment

For hands-on exercises, you'll benefit from:

- A Linux VM (Ubuntu 22.04+ or Kali Linux for offensive sections)
- Docker and Docker Compose installed
- A Kubernetes cluster (minikube or kind)
- An AWS/GCP/Azure free-tier account
- Wireshark, nmap, Burp Suite Community Edition

See [`appendix/lab-setup.md`](appendix/lab-setup.md) for detailed setup instructions.

---

## OSCP Exam Preparation

Sections **13–20** form a complete **Offensive Security (OSCP) preparation track**.
If your goal is OSCP, you can work through the defensive sections (1–12) first for
foundations, then focus entirely on sections 13–20, which cover:

- All OSCP exam domains (AD set, standalone machines, bonus points)
- Every major tool (Nmap, Burp, Hashcat, BloodHound, Chisel, Ligolo, Mimikatz, etc.)
- Realistic attack chains and decision trees
- Practice lab recommendations (Proving Grounds, HTB, TryHackMe)

See the **[LEARNING_PLAN.md](LEARNING_PLAN.md)** for a week-by-week study schedule that includes both tracks.

---

## Contributing

This guide is designed as a living document. If you find errors, want to add examples, or suggest improvements, open an issue or submit a pull request.

---

## License

This work is provided for educational purposes. Example configurations are illustrative and must be reviewed before use in production environments.

---

**Start here → [01 - Cybersecurity Foundations](01-foundations/README.md)**
