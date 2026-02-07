# 03 — Operating System Security

> The OS is the last line of defense before your applications and data. A hardened OS limits what an attacker can do even after gaining initial access.

---

## Learning Objectives

- Understand Linux and Windows security models at a practical level
- Implement user and permission management following least privilege
- Configure process isolation and mandatory access controls
- Harden a Linux server for production deployment
- Set up effective logging and auditing for incident detection

---

## 3.1 — Linux Security Model

### Permission Model

Linux uses Discretionary Access Control (DAC) as its primary model:

```
-rwxr-x--- 1 appuser appgroup 4096 Feb 07 10:00 app.py
│├─┤├─┤├─┤
│ │   │  │
│ │   │  └── Others: no access
│ │   └───── Group (appgroup): read + execute
│ └───────── Owner (appuser): read + write + execute
└──────────── Regular file
```

### Security Layers

```mermaid
graph TB
    subgraph "Linux Security Stack"
        A[Application] --> B[Mandatory Access Control<br/>SELinux / AppArmor]
        B --> C[Discretionary Access Control<br/>File Permissions, ACLs]
        C --> D[User / Group Model<br/>UIDs, GIDs, capabilities]
        D --> E[Kernel Security<br/>namespaces, cgroups, seccomp]
        E --> F[Hardware<br/>NX bit, ASLR, SMEP]
    end
```

### Key Security Mechanisms

| Mechanism | Purpose | Example |
|-----------|---------|---------|
| File permissions | Control read/write/execute per user/group/other | `chmod 640 config.yaml` |
| ACLs | Fine-grained permissions beyond user/group/other | `setfacl -m u:auditor:r config.yaml` |
| SELinux/AppArmor | Mandatory access control — even root is constrained | Prevent web server from reading `/etc/shadow` |
| Capabilities | Split root privileges into granular capabilities | Grant `CAP_NET_BIND_SERVICE` instead of running as root |
| Namespaces | Process isolation (PID, network, mount, user) | Containers use all namespace types |
| Cgroups | Resource limits (CPU, memory, I/O) | Prevent single process from exhausting system |
| Seccomp | Restrict system calls a process can make | Block `ptrace`, `mount` for a web server |

---

## 3.2 — Windows Security Model

### Key Components

| Component | Purpose |
|-----------|---------|
| Security Identifiers (SIDs) | Unique identity for every user, group, and computer |
| Access Control Lists (ACLs) | DACL (who can access) and SACL (what gets audited) |
| Local Security Authority (LSA) | Handles authentication and security policy |
| Security Account Manager (SAM) | Stores local user credential hashes |
| Active Directory (AD) | Centralized identity and policy management |
| Group Policy Objects (GPO) | Centralized configuration and security settings |
| Windows Defender / AMSI | Anti-malware and script scanning interface |
| Credential Guard | Isolates credential hashes using virtualization |

### Windows Attack Surface

```mermaid
flowchart LR
    subgraph "Common Windows Attack Vectors"
        A[Credential Theft] --> A1[Mimikatz, LSASS dump<br/>Pass-the-Hash, Kerberoasting]
        B[Privilege Escalation] --> B1[Unquoted service paths<br/>DLL hijacking, token manipulation]
        C[Lateral Movement] --> C1[PsExec, WMI, WinRM<br/>SMB, RDP, DCOM]
        D[Persistence] --> D1[Registry run keys, services<br/>Scheduled tasks, WMI events]
    end
```

---

## 3.3 — Hardening Principles

1. **Minimize installed software** — Every package is potential attack surface
2. **Disable unnecessary services** — If it's not needed, it should not be running
3. **Principle of least privilege** — No process runs as root unless absolutely required
4. **Enable auditing** — You can't detect what you don't log
5. **Keep systems patched** — Unpatched systems are the #1 entry point
6. **Use mandatory access controls** — DAC alone is insufficient
7. **Encrypt sensitive data** — At rest and in transit
8. **Network-restrict management** — SSH/RDP only from management networks

---

## 3.4 — Logging and Auditing

### What to Log

| Event Category | Linux Source | Windows Source | Why |
|---------------|-------------|---------------|-----|
| Authentication | `/var/log/auth.log`, `journalctl` | Security Event Log (4624, 4625) | Detect brute force, unauthorized access |
| Privilege escalation | `auditd` rules for `sudo`, `su` | Event ID 4672, 4673 | Detect compromised accounts |
| File access | `auditd` file watches | SACL on sensitive files | Detect data theft, tampering |
| Process execution | `auditd` execve, `sysmon` for Linux | Sysmon, Event ID 4688 | Detect malware, unauthorized tools |
| Network connections | `auditd` socket calls, netfilter logs | Windows Firewall logs, Sysmon | Detect C2, lateral movement |
| Service changes | `systemd` journal, `auditd` | Event ID 7045 (service install) | Detect persistence mechanisms |

### Linux Audit Rules (auditd)

```bash
# /etc/audit/rules.d/security.rules
# Monitor authentication files
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k privilege_escalation

# Monitor all command execution by root
-a always,exit -F arch=b64 -F euid=0 -S execve -k root_commands

# Monitor privilege escalation
-a always,exit -F arch=b64 -S setuid -S setgid -k privilege_change

# Monitor network configuration changes
-w /etc/sysconfig/network -p wa -k network_changes
-w /etc/hosts -p wa -k network_changes
```

---

## Examples

| File | Description |
|------|-------------|
| [linux-hardening.sh](examples/linux-hardening.sh) | Complete Linux server hardening script |
| [windows-security-baseline.md](examples/windows-security-baseline.md) | Windows Server security baseline configuration |
| [auditd-config.conf](examples/auditd-config.conf) | Production auditd configuration for threat detection |

---

**Next → [04 - Identity and Access Management](../04-identity-and-access-management/README.md)**
