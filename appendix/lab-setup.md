# Lab Environment Setup

> A comprehensive guide to building a local cybersecurity lab for practising the concepts covered in this repository. All labs use free/open-source tools and can run on a single machine with 16 GB RAM.

---

## Table of Contents

1. [Hardware Requirements](#hardware-requirements)
2. [Virtualization Platform](#virtualization-platform)
3. [Lab Network Architecture](#lab-network-architecture)
4. [VM Builds](#vm-builds)
5. [Active Directory Lab](#active-directory-lab)
6. [Security Tools VM (SIEM/IDS)](#security-tools-vm)
7. [Vulnerable Targets](#vulnerable-targets)
8. [Cloud Lab (Free Tier)](#cloud-lab-free-tier)
9. [Container & Kubernetes Lab](#container--kubernetes-lab)
10. [Practice Platforms](#practice-platforms)

---

## Hardware Requirements

| Component | Minimum | Recommended |
|-----------|:-------:|:-----------:|
| CPU | 4 cores | 8+ cores (VT-x/AMD-V required) |
| RAM | 16 GB | 32 GB |
| Storage | 100 GB SSD | 500 GB NVMe SSD |
| Network | 1 NIC | 2 NICs (one for isolated lab network) |
| OS (host) | Windows 10/11, Ubuntu 22.04+, macOS | Any — hypervisor support required |

---

## Virtualization Platform

### Option A: VirtualBox (Free, Cross-Platform)

```bash
# Ubuntu/Debian
sudo apt update && sudo apt install -y virtualbox virtualbox-ext-pack

# macOS (Homebrew)
brew install --cask virtualbox virtualbox-extension-pack

# Verify
VBoxManage --version
```

### Option B: VMware Workstation Player (Free for Personal Use)

Download from: https://www.vmware.com/products/workstation-player.html

### Option C: Proxmox VE (Free, Dedicated Lab Server)

Best if you have a dedicated machine. Install from ISO: https://www.proxmox.com/en/downloads

### Recommended: VirtualBox + Vagrant for Reproducibility

```bash
# Install Vagrant
# Ubuntu/Debian
sudo apt install -y vagrant

# macOS
brew install vagrant

# Verify
vagrant --version
```

---

## Lab Network Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     HOST MACHINE                            │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐    │
│  │              VirtualBox Internal Network             │    │
│  │                  10.0.0.0/24                         │    │
│  │                                                     │    │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐          │    │
│  │  │ Kali     │  │ Windows  │  │ Ubuntu   │          │    │
│  │  │ Attacker │  │ DC + WS  │  │ Server   │          │    │
│  │  │ 10.0.0.5 │  │ .10/.11  │  │ 10.0.0.20│          │    │
│  │  └──────────┘  └──────────┘  └──────────┘          │    │
│  │                                                     │    │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐          │    │
│  │  │ Security │  │ Vuln     │  │ pfSense  │          │    │
│  │  │ Onion/   │  │ Targets  │  │ Firewall │          │    │
│  │  │ Wazuh    │  │ 10.0.0.30│  │ 10.0.0.1 │          │    │
│  │  │ 10.0.0.40│  │  -39     │  └──────────┘          │    │
│  │  └──────────┘  └──────────┘                         │    │
│  └─────────────────────────────────────────────────────┘    │
│                                                             │
│  NAT Network (Internet access for updates)                  │
│  Host-Only Network (Management access from host)            │
└─────────────────────────────────────────────────────────────┘
```

### VirtualBox Network Setup

```bash
# Create Internal Network (isolated lab)
VBoxManage natnetwork add --netname LabNet --network "10.0.0.0/24" \
    --enable --dhcp off

# Alternative: Host-only adapter for host↔VM communication
VBoxManage hostonlyif create
VBoxManage hostonlyif ipconfig vboxnet0 --ip 10.0.0.1 --netmask 255.255.255.0
```

---

## VM Builds

### VM 1: Kali Linux (Attacker Machine)

```bash
# Option A: Download pre-built VM
# https://www.kali.org/get-kali/#kali-virtual-machines

# Option B: Vagrant
mkdir kali-lab && cd kali-lab
vagrant init kalilinux/rolling
vagrant up

# Post-install: Update and install extras
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y bloodhound neo4j gobuster seclists
```

**Key tools pre-installed:** Nmap, Burp Suite, Metasploit, Wireshark, John, Hashcat, SQLMap, Hydra, Responder, Impacket

**Resource allocation:** 2 CPU cores, 4 GB RAM, 80 GB disk

### VM 2: Windows Server 2022 (Domain Controller)

```powershell
# Download evaluation ISO (180-day trial):
# https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2022

# After OS install, configure as Domain Controller:
# 1. Set static IP
New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 10.0.0.10 `
    -PrefixLength 24 -DefaultGateway 10.0.0.1
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 127.0.0.1

# 2. Install AD DS role
Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools

# 3. Promote to Domain Controller
Install-ADDSForest -DomainName "lab.local" `
    -DomainNetbiosName "LAB" `
    -InstallDns:$true `
    -SafeModeAdministratorPassword (ConvertTo-SecureString "P@ssw0rd!" -AsPlainText -Force) `
    -Force:$true

# 4. After reboot — create vulnerable AD objects for testing
# Create users
@("jsmith", "mchen", "agarcia", "svc-sql", "svc-backup") | ForEach-Object {
    New-ADUser -Name $_ -SamAccountName $_ -Enabled $true `
        -AccountPassword (ConvertTo-SecureString "Password123!" -AsPlainText -Force) `
        -ChangePasswordAtLogon $false
}

# Create Kerberoastable service account
Set-ADUser -Identity "svc-sql" -ServicePrincipalNames @{Add="MSSQLSvc/sql01.lab.local:1433"}

# Create groups with excessive privilege
Add-ADGroupMember -Identity "Domain Admins" -Members "svc-backup"
```

**Resource allocation:** 2 CPU cores, 4 GB RAM, 60 GB disk

### VM 3: Windows 10/11 (Workstation)

```powershell
# Download evaluation ISO:
# https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise

# Join to domain after DC is running
Add-Computer -DomainName "lab.local" -Credential (Get-Credential) -Restart

# Install Sysmon for logging
# Download from: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
.\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
```

**Resource allocation:** 2 CPU cores, 4 GB RAM, 60 GB disk

### VM 4: Ubuntu Server (Linux Target + Services)

```bash
# Download: https://ubuntu.com/download/server

# Post-install
sudo apt update && sudo apt upgrade -y

# Install vulnerable services for practice
# SSH (already installed)
# Apache
sudo apt install -y apache2

# Install a deliberately vulnerable web app (DVWA)
sudo apt install -y docker.io
sudo docker run -d -p 8080:80 vulnerables/web-dvwa

# Install auditd for log analysis practice
sudo apt install -y auditd audispd-plugins
sudo systemctl enable auditd
```

**Resource allocation:** 1 CPU core, 2 GB RAM, 40 GB disk

---

## Active Directory Lab

### Automated AD Lab with BadBlood

BadBlood populates AD with realistic users, groups, OUs, and intentional misconfigurations for practice:

```powershell
# On Domain Controller
git clone https://github.com/davidprowe/BadBlood.git
cd BadBlood
.\Invoke-BadBlood.ps1
# Creates ~2500 users, groups, OUs with realistic misconfigurations
```

### AD Attack Practice Checklist

| Attack | Tools | Section Reference |
|--------|-------|:-----------------:|
| LLMNR/NBT-NS poisoning | Responder | Section 02 |
| Password spraying | CrackMapExec | Section 04 |
| Kerberoasting | Rubeus, GetUserSPNs.py | Section 12 |
| AS-REP roasting | Rubeus, GetNPUsers.py | Section 12 |
| BloodHound enumeration | SharpHound, BloodHound | Section 12 |
| DCSync | Mimikatz, secretsdump.py | Section 12 |
| Golden Ticket | Mimikatz | Section 12 |
| Pass-the-Hash | CrackMapExec, Impacket | Section 12 |
| GPO abuse | SharpGPOAbuse | Section 04 |

---

## Security Tools VM

### Option A: Security Onion (All-in-One)

Security Onion includes Elasticsearch, Kibana, Suricata, Zeek, Wazuh, and more.

```bash
# Download ISO: https://securityonionsolutions.com/
# Install as standalone (requires 12 GB RAM minimum for this VM)
# Follow the setup wizard after boot
```

**Resource allocation:** 4 CPU cores, 12 GB RAM, 200 GB disk

### Option B: Wazuh (Lighter Weight)

```bash
# Single-node Docker deployment
curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh
sudo bash wazuh-install.sh -a

# Or Docker Compose
git clone https://github.com/wazuh/wazuh-docker.git -b v4.7.0
cd wazuh-docker/single-node
docker-compose up -d
```

**Resource allocation:** 2 CPU cores, 4 GB RAM, 100 GB disk

### Option C: ELK Stack (DIY SIEM)

```bash
# Docker Compose for ELK
mkdir elk-lab && cd elk-lab
cat > docker-compose.yml << 'EOF'
version: '3.8'
services:
  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:8.12.0
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=false
      - "ES_JAVA_OPTS=-Xms1g -Xmx1g"
    ports: ["9200:9200"]
    volumes: ["esdata:/usr/share/elasticsearch/data"]
  
  kibana:
    image: docker.elastic.co/kibana/kibana:8.12.0
    ports: ["5601:5601"]
    depends_on: [elasticsearch]
  
  logstash:
    image: docker.elastic.co/logstash/logstash:8.12.0
    ports: ["5044:5044"]
    depends_on: [elasticsearch]
    volumes:
      - ./logstash/pipeline:/usr/share/logstash/pipeline

volumes:
  esdata:
EOF

docker-compose up -d
# Access Kibana at http://localhost:5601
```

### Forwarding Logs to Your SIEM

```bash
# On Linux targets — install Filebeat
curl -L -O https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-8.12.0-amd64.deb
sudo dpkg -i filebeat-8.12.0-amd64.deb

# Configure to send to your ELK/Wazuh
sudo nano /etc/filebeat/filebeat.yml
# Set output.elasticsearch.hosts: ["10.0.0.40:9200"]
sudo systemctl enable filebeat && sudo systemctl start filebeat

# On Windows targets — install Winlogbeat
# Download: https://www.elastic.co/downloads/beats/winlogbeat
# Configure winlogbeat.yml with SIEM IP
# Install as service: .\winlogbeat.exe install
```

---

## Vulnerable Targets

### Intentionally Vulnerable Applications

| Target | Type | Difficulty | Docker |
|--------|------|:----------:|:------:|
| **DVWA** | Web app (PHP) | Beginner | `docker run -d -p 8080:80 vulnerables/web-dvwa` |
| **Juice Shop** | Modern web app (Node.js) | Intermediate | `docker run -d -p 3000:3000 bkimminich/juice-shop` |
| **WebGoat** | Java web app | Intermediate | `docker run -d -p 8080:8080 webgoat/webgoat` |
| **Metasploitable 3** | Full OS (Win/Linux) | Intermediate | VM image (Vagrant) |
| **VulnHub** | Various OS images | Varies | VirtualBox VMs |
| **HackTheBox** | Online lab machines | Varies | VPN-based |

### Deploy Juice Shop (Recommended for Section 05 Practice)

```bash
docker pull bkimminich/juice-shop
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop

# Access at http://localhost:3000
# Covers: XSS, SQLi, broken auth, IDOR, SSRF, XXE, and more
```

### Deploy Damn Vulnerable Web Application (DVWA)

```bash
docker pull vulnerables/web-dvwa
docker run -d --name dvwa -p 8080:80 vulnerables/web-dvwa

# Access at http://localhost:8080
# Default credentials: admin / password
# Set security level to "Low" initially, increase as you learn
```

---

## Cloud Lab (Free Tier)

### AWS Free Tier Lab

```bash
# 1. Create AWS Free Tier account: https://aws.amazon.com/free/
# 2. Install AWS CLI
curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip"
unzip awscliv2.zip && sudo ./aws/install
aws configure

# 3. Practice exercises (all free tier eligible):
# - Create IAM users, groups, policies (Section 04, 06)
# - Enable CloudTrail and analyze logs (Section 06, 08)
# - Deploy a VPC with security groups (Section 02, 06)
# - Enable GuardDuty (30-day free trial) (Section 09)
# - Set up AWS Config rules (Section 11)
```

### Azure Free Account

```bash
# 1. Create Azure free account: https://azure.microsoft.com/free/
# 2. Install Azure CLI
curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash

# Practice:
# - Azure AD / Entra ID (identity, RBAC)
# - Microsoft Sentinel (free for 31 days on first workspace)
# - Network Security Groups
# - Azure Policy
```

---

## Container & Kubernetes Lab

### Local Kubernetes with Minikube

```bash
# Install minikube
curl -LO https://storage.googleapis.com/minikube/releases/latest/minikube-linux-amd64
sudo install minikube-linux-amd64 /usr/local/bin/minikube

# Install kubectl
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
sudo install kubectl /usr/local/bin/kubectl

# Start cluster
minikube start --cpus=2 --memory=4096 --driver=docker

# Practice exercises from Section 07:
# - Apply NetworkPolicies
# - Configure Pod Security Standards
# - Deploy Kyverno admission controller
# - Scan images with Trivy
```

### Install Security Tools

```bash
# Trivy (container/image scanning)
sudo apt install -y wget apt-transport-https gnupg lsb-release
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | sudo apt-key add -
echo "deb https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -sc) main" | \
    sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt update && sudo apt install -y trivy

# Kyverno
kubectl create -f https://github.com/kyverno/kyverno/releases/latest/download/install.yaml

# Falco (runtime security)
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco --namespace falco --create-namespace

# kubeaudit
# Download from: https://github.com/Shopify/kubeaudit/releases
```

---

## Practice Platforms

### Free Platforms

| Platform | Focus | URL |
|----------|-------|-----|
| **TryHackMe** | Guided learning paths | https://tryhackme.com |
| **HackTheBox Academy** | Structured courses | https://academy.hackthebox.com |
| **PentesterLab** | Web security | https://pentesterlab.com |
| **CyberDefenders** | Blue team / DFIR | https://cyberdefenders.org |
| **LetsDefend** | SOC analyst training | https://letsdefend.io |
| **OverTheWire** | Linux/security wargames | https://overthewire.org |
| **picoCTF** | CTF for beginners | https://picoctf.org |
| **Splunk BOTS** | SIEM analysis challenges | https://bots.splunk.com |

### Recommended Learning Path

```
Month 1-2: Foundations
├── Complete TryHackMe "Pre Security" path
├── Set up lab (this guide)
├── Study Sections 01-03 of this repository
└── Practice: OverTheWire Bandit (Linux fundamentals)

Month 3-4: Core Security
├── TryHackMe "SOC Level 1" or "Jr Penetration Tester"
├── Study Sections 04-06
├── Practice: DVWA, Juice Shop
└── Set up ELK SIEM and forward logs

Month 5-6: Operations
├── CyberDefenders blue team challenges
├── Study Sections 07-09
├── Practice: Kubernetes security lab, Sigma rules
└── HackTheBox easy machines

Month 7-9: Advanced
├── Study Sections 10-12
├── HackTheBox medium machines
├── Build detection rules for your SIEM
├── Purple team exercise: run attack → detect → improve
└── Practice threat hunting queries from Section 12

Month 10-12: Certification Prep
├── Choose track: CompTIA Security+ / CySA+ / OSCP / BTL1
├── Review weak areas using this repository
├── Full practice exams
└── Build portfolio: document lab exercises and findings
```

---

## Maintenance

```bash
# Monthly: Update all VMs
# Kali
sudo apt update && sudo apt full-upgrade -y

# Ubuntu targets
sudo apt update && sudo apt upgrade -y

# Docker images
docker images --format "{{.Repository}}:{{.Tag}}" | xargs -I {} docker pull {}

# Kubernetes
minikube update-check

# Snapshots: Take VM snapshots before major changes
VBoxManage snapshot "KaliLab" take "clean-baseline"
VBoxManage snapshot "WinDC" take "ad-configured"
```

> **Tip:** Automate lab standup/teardown with Vagrant or Ansible to quickly reset to a known-good state between exercises.
