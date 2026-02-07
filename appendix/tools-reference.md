# Cybersecurity Tools Reference

> A curated reference of cybersecurity tools organized by domain. Covers tools mentioned throughout this guide plus additional essential tools for each discipline.

---

## Network Security (Section 02)

| Tool | Type | License | Description |
|------|------|:-------:|-------------|
| **Nmap** | Scanner | Open source | Network discovery and port scanning |
| **Masscan** | Scanner | Open source | High-speed port scanner (entire Internet in ~6 min) |
| **Wireshark** | Analyzer | Open source | Network protocol analyzer with GUI |
| **tcpdump** | Analyzer | Open source | CLI packet capture and analysis |
| **Zeek (Bro)** | Monitor | Open source | Network traffic analysis framework |
| **Suricata** | IDS/IPS | Open source | High-performance IDS/IPS and NSM engine |
| **Snort** | IDS/IPS | Open source | Classic IDS/IPS with signature-based detection |
| **pfSense** | Firewall | Open source | FreeBSD-based firewall/router |
| **OpenVPN** | VPN | Open source | SSL VPN solution |
| **WireGuard** | VPN | Open source | Modern, high-performance VPN |

## Operating System Security (Section 03)

| Tool | Type | License | Description |
|------|------|:-------:|-------------|
| **Lynis** | Hardening | Open source | Linux/Unix security auditing tool |
| **CIS-CAT** | Hardening | Freemium | CIS Benchmark assessment tool |
| **auditd** | Logging | Open source | Linux audit framework |
| **OSSEC** | HIDS | Open source | Host-based intrusion detection |
| **osquery** | Monitoring | Open source | SQL-based OS instrumentation |
| **Sysmon** | Logging | Free | Advanced Windows system monitoring (Sysinternals) |
| **SELinux** | MAC | Open source | Mandatory access control for Linux |
| **AppArmor** | MAC | Open source | Application security profiles for Linux |

## Identity & Access Management (Section 04)

| Tool | Type | License | Description |
|------|------|:-------:|-------------|
| **Keycloak** | IdP | Open source | Identity and access management (SSO, OIDC, SAML) |
| **FreeIPA** | IAM | Open source | Identity management for Linux (Kerberos, LDAP) |
| **Vault** | Secrets | Open source | Secrets management (HashiCorp) |
| **BloodHound** | AD analysis | Open source | Active Directory attack path visualization |
| **Pingcastle** | AD audit | Free | Active Directory security assessment |
| **Mimikatz** | Credential | Open source | Windows credential extraction (offensive) |
| **CrackMapExec** | AD pentest | Open source | Post-exploitation tool for AD environments |

## Application Security (Section 05)

| Tool | Type | License | Description |
|------|------|:-------:|-------------|
| **Burp Suite** | DAST | Freemium | Web application security testing platform |
| **OWASP ZAP** | DAST | Open source | Web application vulnerability scanner |
| **Semgrep** | SAST | Open source | Static analysis for finding bugs and vulnerabilities |
| **SonarQube** | SAST | Open source | Code quality and security analysis |
| **Bandit** | SAST | Open source | Python security linter |
| **sqlmap** | Exploitation | Open source | Automated SQL injection tool |
| **Nikto** | Scanner | Open source | Web server vulnerability scanner |
| **Nuclei** | Scanner | Open source | Template-based vulnerability scanner |
| **OWASP Dependency-Check** | SCA | Open source | Known vulnerability scanner for dependencies |
| **Snyk** | SCA/SAST | Freemium | Developer-first security platform |

## Cloud Security (Section 06)

| Tool | Type | License | Description |
|------|------|:-------:|-------------|
| **Prowler** | Audit | Open source | AWS/Azure/GCP security assessment |
| **ScoutSuite** | Audit | Open source | Multi-cloud security auditing |
| **Checkov** | IaC scan | Open source | Infrastructure-as-code static analysis |
| **tfsec** | IaC scan | Open source | Terraform security scanner |
| **CloudSploit** | Audit | Open source | Cloud security configuration monitoring |
| **Steampipe** | Query | Open source | SQL-based cloud resource querying |
| **AWS Config** | Compliance | AWS service | AWS resource compliance monitoring |
| **Azure Policy** | Compliance | Azure service | Azure resource governance |

## Container & Kubernetes Security (Section 07)

| Tool | Type | License | Description |
|------|------|:-------:|-------------|
| **Trivy** | Scanner | Open source | Container image, filesystem, and IaC scanner |
| **Grype** | Scanner | Open source | Container image vulnerability scanner |
| **Cosign** | Signing | Open source | Container image signing and verification |
| **Falco** | Runtime | Open source | Cloud-native runtime security |
| **Kyverno** | Policy | Open source | Kubernetes policy engine |
| **OPA Gatekeeper** | Policy | Open source | Policy controller for Kubernetes |
| **kubeaudit** | Audit | Open source | Kubernetes cluster security audit |
| **kube-bench** | Benchmark | Open source | CIS Kubernetes Benchmark checks |
| **Tetragon** | Runtime | Open source | eBPF-based security observability |
| **Syft** | SBOM | Open source | SBOM generator for container images |

## SIEM & SOC (Section 08)

| Tool | Type | License | Description |
|------|------|:-------:|-------------|
| **Splunk** | SIEM | Commercial | Enterprise SIEM and analytics platform |
| **Elastic Security** | SIEM | Open source | SIEM built on Elasticsearch |
| **Microsoft Sentinel** | SIEM | Cloud service | Cloud-native SIEM (Azure) |
| **Wazuh** | SIEM/XDR | Open source | Security monitoring and threat detection |
| **Security Onion** | NSM/SIEM | Open source | Network security monitoring platform |
| **TheHive** | SOAR | Open source | Security incident response platform |
| **Cortex** | SOAR | Open source | Observable analysis and response engine |
| **Shuffle** | SOAR | Open source | Security automation and orchestration |
| **MISP** | TIP | Open source | Malware information sharing platform |
| **OpenCTI** | TIP | Open source | Cyber threat intelligence platform |

## Detection & Response (Section 09)

| Tool | Type | License | Description |
|------|------|:-------:|-------------|
| **Sigma** | Detection rules | Open source | Generic signature format for SIEM rules |
| **YARA** | Detection rules | Open source | Pattern matching for malware research |
| **Velociraptor** | DFIR | Open source | Endpoint monitoring, forensics, and response |
| **GRR** | DFIR | Open source | Remote live forensics (Google) |
| **Volatility** | Memory forensics | Open source | Memory analysis framework |
| **Autopsy** | Disk forensics | Open source | Digital forensics platform |
| **KAPE** | Triage | Free | Forensic artifact collection (Eric Zimmerman) |
| **Chainsaw** | Log analysis | Open source | Windows EVTX log analysis and Sigma rule scanning |
| **Hayabusa** | Log analysis | Open source | Windows event log fast forensics timeline generator |
| **CrowdStrike Falcon** | EDR | Commercial | Enterprise endpoint detection and response |
| **Microsoft Defender for Endpoint** | EDR | Commercial | Microsoft EDR solution |
| **SentinelOne** | EDR | Commercial | AI-powered endpoint protection |

## Vulnerability Management (Section 10)

| Tool | Type | License | Description |
|------|------|:-------:|-------------|
| **Nessus** | Scanner | Freemium | Vulnerability scanner (Tenable) |
| **OpenVAS** | Scanner | Open source | Open-source vulnerability scanner |
| **Qualys** | Scanner | Commercial | Cloud-based vulnerability management |
| **Rapid7 InsightVM** | Scanner | Commercial | Vulnerability management platform |
| **Nuclei** | Scanner | Open source | Fast template-based scanner |
| **Vulners** | Intelligence | Freemium | Vulnerability database and scanner |

## Offensive Security (Section 12)

| Tool | Type | License | Description |
|------|------|:-------:|-------------|
| **Metasploit** | Framework | Open source | Penetration testing framework |
| **Cobalt Strike** | C2 | Commercial | Adversary simulation and red team ops |
| **Sliver** | C2 | Open source | Open-source adversary emulation framework |
| **Havoc** | C2 | Open source | Modern C2 framework |
| **Caldera** | Emulation | Open source | Automated adversary emulation (MITRE) |
| **Atomic Red Team** | Testing | Open source | ATT&CK technique test library |
| **Responder** | Network | Open source | LLMNR/NBT-NS/mDNS poisoner |
| **Impacket** | Network | Open source | Network protocol Python library |
| **Ghidra** | Reversing | Open source | Software reverse engineering suite (NSA) |
| **IDA Pro** | Reversing | Commercial | Interactive disassembler |
| **x64dbg** | Debugging | Open source | Windows x64/x32 debugger |
| **Hashcat** | Cracking | Open source | Advanced password recovery (GPU) |
| **John the Ripper** | Cracking | Open source | Password cracker |
| **Gophish** | Phishing | Open source | Phishing campaign framework |

## GRC (Section 11)

| Tool | Type | License | Description |
|------|------|:-------:|-------------|
| **Drata** | Compliance | Commercial | Automated compliance platform (SOC 2, ISO 27001) |
| **Vanta** | Compliance | Commercial | Automated security monitoring for compliance |
| **OneTrust** | Privacy | Commercial | Privacy management platform |
| **SimpleRisk** | GRC | Open source | Risk management platform |
| **Eramba** | GRC | Open source | Governance, risk, and compliance platform |

---

## Tool Installation Cheat Sheet

```bash
# === Kali Linux (most tools pre-installed) ===
sudo apt update && sudo apt install -y \
    nmap wireshark tcpdump \
    burpsuite zaproxy sqlmap nikto \
    metasploit-framework \
    bloodhound neo4j crackmapexec \
    responder impacket-scripts \
    hashcat john \
    volatility3 autopsy \
    yara

# === Ubuntu/Debian ===
# Trivy
sudo apt install -y wget apt-transport-https gnupg
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | \
    gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] \
    https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -sc) main" | \
    sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt update && sudo apt install -y trivy

# Nuclei
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Semgrep
pip install semgrep

# Velociraptor
wget https://github.com/Velocidex/velociraptor/releases/latest/download/velociraptor-linux-amd64
chmod +x velociraptor-linux-amd64

# === Python tools (use venv) ===
python3 -m venv ~/security-tools
source ~/security-tools/bin/activate
pip install impacket scapy pefile yara-python sigma-cli
```
