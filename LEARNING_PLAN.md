# 🛡️ Cybersecurity Essentials — Interactive Learning Plan

> Your week-by-week, hands-on roadmap through every section of this guide. Each week has clear goals, reading assignments linked directly to the source material, tool setup instructions, daily activities, exercises, and checkboxes to track your progress.
>
> **How to use this file:** Work through each week in order. Check off each checkbox `[ ]` → `[x]` as you complete items. Links take you directly to the relevant README or example file. Come back here after each session to mark progress and see what's next.

---

## 📋 Table of Contents

- [How This Plan Is Structured](#how-this-plan-is-structured)
- [Week 0 — Lab Setup & Baseline](#week-0--lab-setup--baseline)
- [Week 1 — Foundations](#week-1--foundations)
- [Week 2 — Network Security: Theory & Firewalls](#week-2--network-security-theory--firewalls)
- [Week 3 — Network Security: IDS, DNS & Traffic Analysis](#week-3--network-security-ids-dns--traffic-analysis)
- [Week 4 — OS Security: Linux Hardening](#week-4--os-security-linux-hardening)
- [Week 5 — OS Security: Auditing & Windows](#week-5--os-security-auditing--windows)
- [Week 6 — Identity & Access Management](#week-6--identity--access-management)
- [Week 7 — Application Security: OWASP & Web Attacks](#week-7--application-security-owasp--web-attacks)
- [Week 8 — Application Security: SAST, DAST & Secure Development](#week-8--application-security-sast-dast--secure-development)
- [Week 9 — Cloud Security: IAM & Architecture](#week-9--cloud-security-iam--architecture)
- [Week 10 — Cloud Security: Auditing & Misconfigurations](#week-10--cloud-security-auditing--misconfigurations)
- [Week 11 — Container Security: Docker & Image Scanning](#week-11--container-security-docker--image-scanning)
- [Week 12 — Kubernetes Security: RBAC & Network Policies](#week-12--kubernetes-security-rbac--network-policies)
- [Week 13 — Kubernetes Security: Admission Controllers & Runtime](#week-13--kubernetes-security-admission-controllers--runtime)
- [Week 14 — SOC Operations: SIEM Setup & Log Collection](#week-14--soc-operations-siem-setup--log-collection)
- [Week 15 — SOC Operations: Correlation Rules & Triage](#week-15--soc-operations-correlation-rules--triage)
- [Week 16 — Detection Engineering: MITRE ATT&CK & Sigma](#week-16--detection-engineering-mitre-attck--sigma)
- [Week 17 — Incident Response: Playbooks & Forensics](#week-17--incident-response-playbooks--forensics)
- [Week 18 — Detection & Response: Practice Challenges](#week-18--detection--response-practice-challenges)
- [Week 19 — Vulnerability Management](#week-19--vulnerability-management)
- [Week 20 — Governance, Risk & Compliance](#week-20--governance-risk--compliance)
- [Week 21 — Offensive Security & Penetration Testing](#week-21--offensive-security--penetration-testing)
- [Week 22 — Threat Hunting & Malware Analysis](#week-22--threat-hunting--malware-analysis)
- [Week 23 — Purple Teaming & Adversary Emulation](#week-23--purple-teaming--adversary-emulation)
- [Week 24 — AI Security, Supply Chain & Capstone](#week-24--ai-security-supply-chain--capstone)
- [Final Checklist & Portfolio](#final-checklist--portfolio)
- **OSCP Offensive Track (Weeks 25–36)**
- [Week 25 — Shells & Post-Exploitation](#week-25--shells--post-exploitation)
- [Week 26 — Password Attacks](#week-26--password-attacks)
- [Week 27 — Linux Privilege Escalation](#week-27--linux-privilege-escalation)
- [Week 28 — Windows Privilege Escalation](#week-28--windows-privilege-escalation)
- [Week 29 — Active Directory Enumeration & Kerberos Attacks](#week-29--active-directory-enumeration--kerberos-attacks)
- [Week 30 — Active Directory Lateral Movement & Persistence](#week-30--active-directory-lateral-movement--persistence)
- [Week 31 — Pivoting & Tunneling](#week-31--pivoting--tunneling)
- [Week 32 — Client-Side Attacks & AV Evasion](#week-32--client-side-attacks--av-evasion)
- [Week 33 — Public Exploit Research & Modification](#week-33--public-exploit-research--modification)
- [Week 34 — Offensive Web Attacks (OSCP Depth)](#week-34--offensive-web-attacks-oscp-depth)
- [Week 35 — OSCP Simulation Lab 1 (Standalone Machines)](#week-35--oscp-simulation-lab-1-standalone-machines)
- [Week 36 — OSCP Simulation Lab 2 (AD Set)](#week-36--oscp-simulation-lab-2-ad-set)
- [OSCP Track — Final Checklist & Portfolio](#oscp-track--final-checklist--portfolio)
- [Cybersecurity Certifications — What to Pursue Next](#cybersecurity-certifications--what-to-pursue-next)

---

## How This Plan Is Structured

### Time Commitment

| Track | Daily Pace | Total Duration |
|-------|:----------:|:--------------:|
| **Full-time** | ~4 hrs/day | **24 weeks** |
| **Part-time** | ~1.5 hrs/day | **48 weeks** |
| **Weekend-only** | ~5 hrs/weekend | **48 weeks** |

### Each Week Contains

| Component | Purpose |
|-----------|---------|
| 🎯 **Goals** | What you'll be able to do by end of week |
| 📖 **Reading** | Specific sections of the README with direct links |
| 🔧 **Tool Setup** | Exact install commands with verification steps |
| 📅 **Daily Plan** | Day-by-day breakdown with time estimates |
| 🏋️ **Exercises** | Hands-on tasks with checkboxes |
| ✅ **Completion Criteria** | How you know you're done — check every box before moving on |

### Progress Key

```
[ ] Not started
[x] Completed
```

> **Tip:** Edit this file directly. Check boxes as you go. This is your personal tracker.

---

---

# PHASE 1 — SETUP & FUNDAMENTALS (Weeks 0–1)

---

## Week 0 — Lab Setup & Baseline

> **Goal:** Get a fully working lab environment so every subsequent week starts with tools ready. Budget 3–4 hours.

### 📖 Reference Material

- [ ] Read [appendix/lab-setup.md](appendix/lab-setup.md) — full lab architecture and VM guides
- [ ] Read [appendix/tools-reference.md](appendix/tools-reference.md) — browse the tools you'll encounter

### 🔧 Setup Tasks

#### Step 1: Verify Virtualisation Support

```bash
# Linux
egrep -c '(vmx|svm)' /proc/cpuinfo    # Must be > 0

# macOS
sysctl -a | grep machdep.cpu.features | grep VMX
```

- [ ] Virtualisation support confirmed

#### Step 2: Install VirtualBox + Vagrant

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install -y virtualbox virtualbox-ext-pack vagrant

# macOS
brew install --cask virtualbox vagrant

# Verify both
VBoxManage --version
vagrant --version
```

- [ ] VirtualBox installed and verified
- [ ] Vagrant installed and verified

#### Step 3: Install Docker & Docker Compose

```bash
# Ubuntu
sudo apt install -y docker.io docker-compose-v2
sudo usermod -aG docker $USER
newgrp docker

# macOS
brew install --cask docker

# Verify
docker run hello-world
docker compose version
```

- [ ] Docker installed and `hello-world` ran successfully
- [ ] Docker Compose available

#### Step 4: Install Core CLI Tools

```bash
sudo apt install -y \
    git curl wget jq yq \
    nmap wireshark-cli tcpdump \
    net-tools dnsutils whois \
    python3 python3-pip python3-venv
```

- [ ] All CLI tools installed

#### Step 5: Create Python Virtual Environment

```bash
python3 -m venv ~/security-venv
source ~/security-venv/bin/activate
pip install scapy pefile yara-python requests
```

- [ ] Python venv created and packages installed

#### Step 6: Install VS Code Mermaid Extension (for diagrams)

```bash
code --install-extension bierner.markdown-mermaid
```

- [ ] Mermaid diagrams render in VS Code preview

#### Step 7: Download Kali Linux VM

```bash
mkdir -p ~/lab/kali && cd ~/lab/kali
vagrant init kalilinux/rolling
# Edit Vagrantfile: config.vm.provider "virtualbox" do |v|
#   v.memory = 4096
#   v.cpus = 2
# end
vagrant up
vagrant ssh   # Verify you can SSH in
```

- [ ] Kali Linux VM running and accessible via `vagrant ssh`

#### Step 8: Create VirtualBox Lab Network

```bash
VBoxManage natnetwork add --netname "LabNet" --network "10.10.0.0/24" --enable
```

- [ ] LabNet network created

### ✅ Week 0 Complete

- [ ] VirtualBox + Vagrant working
- [ ] Docker running
- [ ] Kali VM boots and is accessible
- [ ] Python security venv ready
- [ ] Lab network created
- [ ] **I'm ready to start learning** 🚀

---

---

## Week 1 — Foundations

> 📂 **Section:** [01-foundations/README.md](01-foundations/README.md)
>
> 🎯 **Goals:** Understand the CIA triad, defense in depth, zero trust, STRIDE threat modeling, attack surfaces, and the Cyber Kill Chain. No tools needed — this is about building mental models.

### 🔧 Tools Needed

None — this week is conceptual. You only need this repo and a Markdown viewer.

### 📅 Daily Plan

#### Day 1 — CIA Triad & Defense in Depth *(1 hour)*

- [ ] Read [01-foundations/README.md](01-foundations/README.md) from the top through the **Defense in Depth** section
- [ ] Study the Mermaid diagrams — draw them on paper from memory to test understanding
- [ ] Open [01-foundations/examples/cia-triad-analysis.md](01-foundations/examples/cia-triad-analysis.md) — read it end to end

#### Day 2 — Zero Trust & Threat Modeling *(1.5 hours)*

- [ ] Read [01-foundations/README.md](01-foundations/README.md) from **Zero Trust** through **Threat Modeling (STRIDE)**
- [ ] Open [01-foundations/examples/threat-model-stride.md](01-foundations/examples/threat-model-stride.md) — study the complete STRIDE walkthrough
- [ ] On paper: draw the trust boundaries for a web app you use daily (e.g., Gmail, GitHub)

#### Day 3 — Attack Surfaces & Kill Chain *(1 hour)*

- [ ] Read the remaining sections of [01-foundations/README.md](01-foundations/README.md) — **Attack Surface**, **Cyber Kill Chain**
- [ ] Open [01-foundations/examples/attack-surface-audit.md](01-foundations/examples/attack-surface-audit.md) — study the audit methodology
- [ ] Open [01-foundations/examples/defense-in-depth-architecture.md](01-foundations/examples/defense-in-depth-architecture.md) — study the layered architecture

#### Day 4 — Anti-Patterns & Practice *(1.5 hours)*

- [ ] Read [01-foundations/examples/security-anti-patterns.md](01-foundations/examples/security-anti-patterns.md) — common mistakes to avoid
- [ ] **Exercise 1:** Pick any application you've built or maintain. Write a CIA analysis:
  - [ ] 3 Confidentiality risks
  - [ ] 3 Integrity risks
  - [ ] 3 Availability risks

#### Day 5 — Apply STRIDE & Review *(2 hours)*

- [ ] **Exercise 2:** Draw a data flow diagram (pen & paper) for a login flow you know. Apply STRIDE to every trust boundary. Refer back to [threat-model-stride.md](01-foundations/examples/threat-model-stride.md) for format.
- [ ] **Exercise 3:** List every entry point for a service you maintain (APIs, admin panels, SSH, dependencies). Classify each as Low / Medium / High exposure. Compare your approach to [attack-surface-audit.md](01-foundations/examples/attack-surface-audit.md).
- [ ] **Exercise 4:** Draw a defense-in-depth diagram for a web application from memory. Compare to [defense-in-depth-architecture.md](01-foundations/examples/defense-in-depth-architecture.md).

### ✅ Week 1 Completion Criteria

- [ ] I can explain the CIA triad with a real-world example for each pillar
- [ ] I can apply STRIDE to a data flow diagram
- [ ] I can draw a defense-in-depth diagram for a web application
- [ ] I can explain the difference between zero trust and perimeter-based security
- [ ] I can identify at least 5 security anti-patterns from memory
- [ ] I completed all 4 exercises above

---

---

# PHASE 2 — NETWORK & OS SECURITY (Weeks 2–5)

---

## Week 2 — Network Security: Theory & Firewalls

> 📂 **Section:** [02-network-security/README.md](02-network-security/README.md)
>
> 🎯 **Goals:** Understand TCP/IP security, network segmentation concepts, and be able to write and test iptables firewall rules.

### 🔧 Tool Setup

```bash
# On your host or Ubuntu VM
sudo apt install -y nmap wireshark tcpdump snort dnsutils bind9-utils iptables traceroute

# If Snort isn't in repos, use Docker
docker pull linton/docker-snort
```

- [ ] nmap installed — verify: `nmap --version`
- [ ] Wireshark installed — verify: `wireshark --version`
- [ ] tcpdump installed — verify: `tcpdump --version`
- [ ] Snort installed or Docker image pulled

**Set up a target VM (Ubuntu Server) on LabNet:**

```bash
# Create an Ubuntu Server VM in VirtualBox attached to LabNet
# Assign static IP 10.10.0.10
# Install a web server:
sudo apt install -y apache2
sudo systemctl start apache2
curl http://localhost   # Verify HTML returned
```

- [ ] Ubuntu target VM running with Apache on 10.10.0.10

**Configure Wireshark for non-root capture:**

```bash
sudo dpkg-reconfigure wireshark-common   # Select "Yes"
sudo usermod -aG wireshark $USER
newgrp wireshark
```

- [ ] Wireshark can capture without root

### 📅 Daily Plan

#### Day 1 — TCP/IP Security & Segmentation *(1.5 hours)*

- [ ] Read [02-network-security/README.md](02-network-security/README.md) from the top through **Network Segmentation**
- [ ] Study the Mermaid diagrams — understand the OSI layers relevant to security
- [ ] Open [02-network-security/examples/network-segmentation.md](02-network-security/examples/network-segmentation.md) — study segmentation strategies

#### Day 2 — Firewall Theory & iptables *(1.5 hours)*

- [ ] Read the **Firewalls** section of [02-network-security/README.md](02-network-security/README.md)
- [ ] Open [02-network-security/examples/firewall-rules.conf](02-network-security/examples/firewall-rules.conf) — read every rule and its comment
- [ ] On your Ubuntu VM, list current rules: `sudo iptables -L -v -n`

#### Day 3 — Hands-on: Apply Firewall Rules *(2 hours)*

- [ ] Apply the firewall rules from [firewall-rules.conf](02-network-security/examples/firewall-rules.conf) to your Ubuntu VM **one rule at a time**, verifying each
- [ ] **Exercise 1:** Write your own rules to:
  - [ ] Allow SSH (22) only from Kali (10.10.0.5)
  - [ ] Allow HTTP (80) and HTTPS (443) from any
  - [ ] Drop all other incoming traffic
  - [ ] Test from Kali: `nmap -p 22,80,443,8080 10.10.0.10` — verify only 22/80/443 are open

#### Day 4 — Port Scanning & Reconnaissance *(1.5 hours)*

- [ ] From Kali, run: `nmap -sV -sC 10.10.0.10` — interpret every line of output
- [ ] Run: `nmap -sS -p- 10.10.0.10` — understand SYN scan vs full connect
- [ ] Run: `nmap -O 10.10.0.10` — observe OS fingerprinting
- [ ] **Exercise 2:** Write a 1-paragraph summary of what an attacker would learn from your nmap scan. What would you change to reduce this information leakage?

#### Day 5 — Network Segmentation Deep Dive *(1 hour)*

- [ ] Re-read [network-segmentation.md](02-network-security/examples/network-segmentation.md)
- [ ] **Exercise 3:** Design a network architecture for a small company (web server, database, employee workstations, admin). Draw the segments, label trust zones, and write the firewall rules between each zone.

### ✅ Week 2 Completion Criteria

- [ ] I can write iptables rules from scratch
- [ ] I can run and interpret an nmap scan
- [ ] I can explain why network segmentation reduces blast radius
- [ ] I completed all 3 exercises

---

## Week 3 — Network Security: IDS, DNS & Traffic Analysis

> 📂 **Section:** [02-network-security/README.md](02-network-security/README.md) *(continued)*
>
> 🎯 **Goals:** Configure Snort IDS rules, understand DNS security, capture and analyse network traffic with Wireshark/tcpdump.

### 📅 Daily Plan

#### Day 1 — IDS/IPS Concepts & Snort Setup *(2 hours)*

- [ ] Read the **IDS/IPS** and **VPN** sections of [02-network-security/README.md](02-network-security/README.md)
- [ ] Open [02-network-security/examples/ids-snort-rules.conf](02-network-security/examples/ids-snort-rules.conf) — study every rule
- [ ] Set up Snort on your Ubuntu VM:
  ```bash
  sudo cp /path/to/02-network-security/examples/ids-snort-rules.conf /etc/snort/rules/local.rules
  sudo snort -T -c /etc/snort/snort.conf   # Test config
  ```
- [ ] Snort config test passes

#### Day 2 — Trigger Snort Alerts *(1.5 hours)*

- [ ] Start Snort in alert mode: `sudo snort -A console -c /etc/snort/snort.conf -i eth0`
- [ ] From Kali, run an nmap scan against the target
- [ ] **Exercise 1:** Verify Snort generates an alert. Screenshot or copy the alert output. Identify: rule SID, source IP, destination IP, alert message.
- [ ] Write a custom Snort rule to detect HTTP requests containing `/admin` in the URI. Test it by curling `http://10.10.0.10/admin`.
- [ ] Custom rule triggers on `/admin` request

#### Day 3 — DNS Security *(1.5 hours)*

- [ ] Read the **DNS Security** section of [02-network-security/README.md](02-network-security/README.md)
- [ ] Open [02-network-security/examples/dns-security-config.md](02-network-security/examples/dns-security-config.md) — study the configurations
- [ ] Practice DNS queries:
  ```bash
  dig example.com
  dig example.com +dnssec
  nslookup -type=any example.com
  ```
- [ ] **Exercise 2:** Capture DNS traffic with Wireshark while running `dig`. Identify the query, the response, the record type, and TTL. Explain what would change with DNSSEC enabled.

#### Day 4 — Traffic Capture & Analysis *(2 hours)*

- [ ] Open [02-network-security/examples/network-traffic-analysis.md](02-network-security/examples/network-traffic-analysis.md) — follow the walkthrough
- [ ] Capture traffic:
  ```bash
  # On the target Ubuntu VM
  sudo tcpdump -i eth0 -w ~/capture.pcap -c 500
  # From Kali: browse to http://10.10.0.10, SSH to it, run nmap
  ```
- [ ] Open `capture.pcap` in Wireshark. Find and annotate:
  - [ ] A complete TCP 3-way handshake (SYN → SYN-ACK → ACK)
  - [ ] An HTTP GET request and response
  - [ ] An SSH session initiation
  - [ ] The nmap scan packets

#### Day 5 — Review & Integration *(1.5 hours)*

- [ ] **Exercise 3:** Combine everything: With Snort running and tcpdump capturing, perform an nmap scan from Kali. Then:
  - [ ] Show the Snort alert that was triggered
  - [ ] Open the pcap in Wireshark and find the exact packets that triggered the alert
  - [ ] Explain: How would you tune this rule to reduce false positives in production?
- [ ] Review all 5 example files in [02-network-security/examples/](02-network-security/examples/) — ensure you understand each one

### ✅ Week 3 Completion Criteria

- [ ] I can configure Snort rules and trigger alerts
- [ ] I can capture traffic with tcpdump and analyse it in Wireshark
- [ ] I can trace a full TCP handshake in a packet capture
- [ ] I can explain DNS security concepts (DNSSEC, DNS over HTTPS)
- [ ] I completed all 3 exercises
- [ ] **I've finished all of Section 02** ✔️

---

## Week 4 — OS Security: Linux Hardening

> 📂 **Section:** [03-operating-system-security/README.md](03-operating-system-security/README.md)
>
> 🎯 **Goals:** Understand the Linux security model, harden an Ubuntu system, configure permissions properly, and set up fail2ban.

### 🔧 Tool Setup

```bash
# On your Ubuntu VM
sudo apt install -y \
    auditd audispd-plugins \
    apparmor-utils \
    aide \
    lynis \
    rkhunter \
    fail2ban \
    libpam-pwquality
```

- [ ] auditd installed — verify: `sudo auditctl -s`
- [ ] lynis installed — verify: `lynis --version`
- [ ] fail2ban installed — verify: `sudo fail2ban-client status`

### 📅 Daily Plan

#### Day 1 — Linux Security Model *(1.5 hours)*

- [ ] Read [03-operating-system-security/README.md](03-operating-system-security/README.md) from top through **File Permissions** and **Sudo**
- [ ] On your Ubuntu VM, explore:
  ```bash
  ls -la /etc/shadow         # Who can read passwords?
  ls -la /usr/bin/passwd      # What's the SUID bit doing here?
  cat /etc/sudoers            # How is sudo configured?
  ```
- [ ] Understand: owner/group/other, read/write/execute, SUID/SGID/sticky bit

#### Day 2 — Linux Hardening Script *(2 hours)*

- [ ] Open [03-operating-system-security/examples/linux-hardening.sh](03-operating-system-security/examples/linux-hardening.sh)
- [ ] **⚠️ Do NOT run this as a script.** Execute each command one at a time, understanding what it does:
  - [ ] Read lines 1–20: understand the purpose
  - [ ] Execute the kernel parameter hardening (sysctl) commands — verify each with `sysctl <param>`
  - [ ] Execute the SSH hardening steps — verify by checking `/etc/ssh/sshd_config`
  - [ ] Execute the user/permission hardening — verify with `ls -la`
  - [ ] Execute any service disabling — verify with `systemctl status <service>`
- [ ] **Exercise 1:** After applying all changes, run `ss -tlnp` to see listening services. Which services are still running? Should any be disabled?

#### Day 3 — Fail2ban & Password Policy *(1.5 hours)*

- [ ] Configure fail2ban for SSH:
  ```bash
  sudo cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local
  # Edit jail.local: set bantime=600, findtime=300, maxretry=3 for [sshd]
  sudo systemctl restart fail2ban
  ```
- [ ] From Kali, intentionally fail 4 SSH logins:
  ```bash
  ssh baduser@10.10.0.10   # Enter wrong password 4 times
  ```
- [ ] Verify the ban: `sudo fail2ban-client status sshd`
- [ ] **Exercise 2:** Check the fail2ban log (`/var/log/fail2ban.log`). Find the ban event. Unban the IP: `sudo fail2ban-client set sshd unbanip 10.10.0.5`. Verify.

#### Day 4 — Permission Audit & SUID Hunt *(1.5 hours)*

- [ ] **Exercise 3:** Find all SUID binaries:
  ```bash
  find / -perm -4000 -type f 2>/dev/null
  ```
  - [ ] List all results
  - [ ] Research each: is it expected? Use https://gtfobins.github.io/ to check which could be abused
  - [ ] Write down which SUID binaries are risky and why
- [ ] **Exercise 4:** Create a restricted user:
  ```bash
  sudo useradd -m -s /bin/rbash restricteduser
  sudo passwd restricteduser
  sudo mkdir /home/restricteduser/bin
  sudo ln -s /usr/bin/ls /home/restricteduser/bin/
  echo 'PATH=$HOME/bin' | sudo tee /home/restricteduser/.bash_profile
  ```
  - [ ] Switch to the user: `su - restricteduser`
  - [ ] Verify: `ls` works but `cat`, `vim`, `cd` do not

#### Day 5 — Lynis Baseline *(1.5 hours)*

- [ ] Run a baseline Lynis audit:
  ```bash
  sudo lynis audit system 2>&1 | tee ~/lynis-baseline.txt
  ```
- [ ] Note the hardening score (bottom of output)
- [ ] **Exercise 5:** Pick the top 5 suggestions from Lynis. Apply each fix. Re-run Lynis. Verify the score improved.
  - [ ] Fix 1 applied: ___________________
  - [ ] Fix 2 applied: ___________________
  - [ ] Fix 3 applied: ___________________
  - [ ] Fix 4 applied: ___________________
  - [ ] Fix 5 applied: ___________________
  - [ ] New Lynis score: ___ (was: ___)

### ✅ Week 4 Completion Criteria

- [ ] I can explain the Linux permission model (owner/group/other, SUID/SGID/sticky)
- [ ] I have applied hardening steps from the script and can explain each one
- [ ] I can configure fail2ban and verify it bans IPs
- [ ] I can find and assess SUID binaries for risk
- [ ] I improved my Lynis hardening score
- [ ] I completed all 5 exercises

---

## Week 5 — OS Security: Auditing & Windows

> 📂 **Section:** [03-operating-system-security/README.md](03-operating-system-security/README.md) *(continued)*
>
> 🎯 **Goals:** Configure auditd for Linux audit logging, understand Windows security baselines, and learn AppArmor/SELinux concepts.

### 🔧 Additional Setup

For Windows exercises, you need a **Windows Server 2022 Evaluation VM:**
1. Download ISO: https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2022
2. Create VM in VirtualBox (2 CPU, 4 GB RAM, 60 GB disk)
3. Attach to LabNet

- [ ] Windows Server VM installed *(optional — can skip Windows exercises if Linux-focused)*

### 📅 Daily Plan

#### Day 1 — auditd Configuration *(1.5 hours)*

- [ ] Read the **Logging** and **SELinux/AppArmor** sections of [03-operating-system-security/README.md](03-operating-system-security/README.md)
- [ ] Open [03-operating-system-security/examples/auditd-config.conf](03-operating-system-security/examples/auditd-config.conf) — study every rule
- [ ] Apply the audit rules:
  ```bash
  sudo cp 03-operating-system-security/examples/auditd-config.conf \
      /etc/audit/rules.d/custom.rules
  sudo systemctl restart auditd
  sudo auditctl -l   # Verify rules loaded
  ```
- [ ] Audit rules loaded and confirmed

#### Day 2 — Generate & Investigate Audit Events *(2 hours)*

- [ ] Trigger audit events:
  ```bash
  sudo touch /etc/passwd.bak
  sudo useradd testaudit
  sudo userdel testaudit
  ```
- [ ] Search audit logs:
  ```bash
  sudo ausearch -k passwd_changes   # or whatever key your rules use
  sudo aureport --auth               # Authentication report
  sudo aureport --file               # File access report
  ```
- [ ] **Exercise 1:** Someone modified `/etc/shadow`. Using only `ausearch` and `aureport`, determine: who, when, and what command they used. Write up your findings as if you were reporting to a manager.

#### Day 3 — AppArmor / SELinux *(1.5 hours)*

- [ ] Check your system's MAC:
  ```bash
  # AppArmor (Ubuntu default)
  sudo aa-status
  # SELinux (CentOS/RHEL)
  # sestatus
  ```
- [ ] List AppArmor profiles: `sudo aa-status`
- [ ] Put a profile in complain mode: `sudo aa-complain /usr/bin/evince`
- [ ] **Exercise 2:** Explain in your own words: What does AppArmor/SELinux protect against that traditional Unix permissions do not? Write 3 concrete examples.

#### Day 4 — Windows Security Baseline *(2 hours)*

- [ ] Open [03-operating-system-security/examples/windows-security-baseline.md](03-operating-system-security/examples/windows-security-baseline.md)
- [ ] If you have a Windows VM: apply the Group Policy settings described in the example
- [ ] If you don't have a Windows VM: read through the example and take notes on key settings (password policy, audit policy, user rights assignments)
- [ ] **Exercise 3:** Compare the Windows security baseline to the Linux hardening script. List 5 equivalent controls that exist on both platforms (e.g., password complexity, audit logging, service hardening).

#### Day 5 — Section Review *(1 hour)*

- [ ] Review all 3 examples in [03-operating-system-security/examples/](03-operating-system-security/examples/)
- [ ] **Exercise 4:** Write a 1-page "OS Hardening Cheat Sheet" from memory that covers: kernel params, SSH, passwords, SUID, services, logging, MAC. Compare to the section materials.

### ✅ Week 5 Completion Criteria

- [ ] I can configure auditd rules and query audit logs with ausearch/aureport
- [ ] I can explain what AppArmor/SELinux does and when to use each
- [ ] I understand Windows security baselines (even if only studied theoretically)
- [ ] I completed all 4 exercises
- [ ] **I've finished all of Section 03** ✔️

---

---

# PHASE 3 — IDENTITY, APPLICATION & CLOUD SECURITY (Weeks 6–10)

---

## Week 6 — Identity & Access Management

> 📂 **Section:** [04-identity-and-access-management/README.md](04-identity-and-access-management/README.md)
>
> 🎯 **Goals:** Understand AuthN vs AuthZ, set up an IdP (Keycloak), walk through OAuth2/OIDC flows, decode JWTs, and design RBAC models.

### 🔧 Tool Setup

```bash
# Keycloak via Docker
docker run -d --name keycloak \
    -p 8080:8080 \
    -e KEYCLOAK_ADMIN=admin \
    -e KEYCLOAK_ADMIN_PASSWORD=admin \
    quay.io/keycloak/keycloak:latest start-dev

# JWT tools
pip install pyjwt
```

- [ ] Keycloak running at http://localhost:8080
- [ ] Admin console accessible at http://localhost:8080/admin (admin/admin)

**Configure Keycloak realm:**

1. Create realm "lab"
2. Create client "demo-app" (openid-connect, public)
3. Create roles: "admin", "viewer"
4. Create users: "alice" (password: alice123, role: admin), "bob" (password: bob123, role: viewer)

- [ ] Realm, client, roles, and users created

### 📅 Daily Plan

#### Day 1 — AuthN, AuthZ, MFA, SSO *(1.5 hours)*

- [ ] Read [04-identity-and-access-management/README.md](04-identity-and-access-management/README.md) from top through **MFA** and **SSO**
- [ ] Open [04-identity-and-access-management/examples/identity-flow-diagram.md](04-identity-and-access-management/examples/identity-flow-diagram.md) — study the authentication flows

#### Day 2 — OAuth2/OIDC Deep Dive *(1.5 hours)*

- [ ] Read the **OAuth2/OIDC** section of [04-identity-and-access-management/README.md](04-identity-and-access-management/README.md)
- [ ] Open [04-identity-and-access-management/examples/oauth-flow.md](04-identity-and-access-management/examples/oauth-flow.md) — walk through each flow type
- [ ] Get a token from Keycloak:
  ```bash
  curl -s -X POST http://localhost:8080/realms/lab/protocol/openid-connect/token \
      -d "client_id=demo-app" \
      -d "username=alice" \
      -d "password=alice123" \
      -d "grant_type=password" | jq .
  ```
- [ ] Token obtained successfully

#### Day 3 — JWT Decoding & RBAC *(2 hours)*

- [ ] Decode the access token:
  ```bash
  echo "<paste_token_here>" | cut -d'.' -f2 | base64 -d 2>/dev/null | jq .
  ```
- [ ] **Exercise 1:** In the decoded JWT, identify: `iss` (issuer), `sub` (subject), `exp` (expiry), `realm_access.roles`, `scope`. Write down what each field means.
- [ ] Open [04-identity-and-access-management/examples/rbac-policy.json](04-identity-and-access-management/examples/rbac-policy.json) — study the RBAC model
- [ ] **Exercise 2:** Design an RBAC model for a blog platform:
  - [ ] Define roles: reader, author, editor, admin
  - [ ] Define permissions: read_post, create_post, edit_any_post, delete_post, manage_users
  - [ ] Write a role-permission matrix

#### Day 4 — Hands-on OAuth2 Flows *(2 hours)*

- [ ] **Exercise 3:** Walk through the Authorization Code flow using a browser:
  1. Open: `http://localhost:8080/realms/lab/protocol/openid-connect/auth?client_id=demo-app&redirect_uri=http://localhost:3000&response_type=code&scope=openid`
  2. Log in as alice
  3. Copy the `code` parameter from the redirect URL
  4. Exchange the code for a token (curl POST to token endpoint)
  - [ ] Successfully completed the Authorization Code flow
- [ ] **Exercise 4:** Get a token as Bob (viewer role). Compare the JWT claims to Alice's token. What's different?

#### Day 5 — Privilege Escalation & Review *(1 hour)*

- [ ] Read the **Privilege Escalation** and **Kerberos** sections of the README
- [ ] **Exercise 5:** In your Keycloak setup, try to access something that requires admin role using Bob's viewer token. Document the result. Explain how RBAC enforcement works.

### ✅ Week 6 Completion Criteria

- [ ] I can explain the OAuth2 Authorization Code flow step by step
- [ ] I can decode a JWT and identify all security-relevant claims
- [ ] I can design an RBAC model for a given application
- [ ] I have a working Keycloak SSO setup
- [ ] I completed all 5 exercises
- [ ] **I've finished all of Section 04** ✔️

---

## Week 7 — Application Security: OWASP & Web Attacks

> 📂 **Section:** [05-application-security/README.md](05-application-security/README.md)
>
> 🎯 **Goals:** Understand the OWASP Top 10, exploit SQLi and XSS on vulnerable apps, and learn input validation patterns.

### 🔧 Tool Setup

```bash
# OWASP Juice Shop
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop

# DVWA
docker run -d --name dvwa -p 8081:80 vulnerables/web-dvwa

# Burp Suite Community — download from https://portswigger.net/burp/communitydownload
# Or on Kali: already installed

# Semgrep (SAST)
pip install semgrep
```

- [ ] Juice Shop running at http://localhost:3000
- [ ] DVWA running at http://localhost:8081 (admin/password)
- [ ] Burp Suite installed

**Set up Burp Suite proxy:**

1. Open Burp Suite → Proxy → Options → verify listener on 127.0.0.1:8080
2. Install FoxyProxy browser extension, configure proxy to 127.0.0.1:8080
3. Visit http://burpsuite → download CA cert → install in browser
4. Browse to Juice Shop → confirm requests appear in Burp

- [ ] Burp Suite intercepting traffic from browser

### 📅 Daily Plan

#### Day 1 — OWASP Top 10 & Secure SDLC *(1.5 hours)*

- [ ] Read [05-application-security/README.md](05-application-security/README.md) from top through **OWASP Top 10**
- [ ] For each of the Top 10: write a 1-sentence description and a real-world example
- [ ] Open [05-application-security/examples/vulnerable-app-analysis.md](05-application-security/examples/vulnerable-app-analysis.md) — study the vulnerability walkthrough

#### Day 2 — SQL Injection on DVWA *(2 hours)*

- [ ] Open DVWA, set security level to **Low**
- [ ] Navigate to the SQL Injection page
- [ ] **Exercise 1:** Exploit the SQLi vulnerability:
  - [ ] Confirm injection: enter `1' OR '1'='1` — observe all users returned
  - [ ] Extract database version: `1' UNION SELECT null, version()#`
  - [ ] Extract usernames and passwords: `1' UNION SELECT user, password FROM users#`
  - [ ] Document: payload used, data extracted, how the app should be fixed
- [ ] Set security level to **Medium** — try the same payloads. What changed? How would you bypass the new protection?

#### Day 3 — XSS on Juice Shop *(2 hours)*

- [ ] Open Juice Shop score board: http://localhost:3000/#/score-board
- [ ] **Exercise 2:** Find and exploit 3 XSS vulnerabilities:
  - [ ] XSS #1 — payload: _______________ location: _______________
  - [ ] XSS #2 — payload: _______________ location: _______________
  - [ ] XSS #3 — payload: _______________ location: _______________
  - [ ] For each: explain what type of XSS it is (reflected/stored/DOM) and how to fix it

#### Day 4 — Input Validation Patterns *(1.5 hours)*

- [ ] Open [05-application-security/examples/input-validation-patterns.md](05-application-security/examples/input-validation-patterns.md) — study each pattern
- [ ] Read the **Input Validation** and **Cryptography** sections of [05-application-security/README.md](05-application-security/README.md)
- [ ] **Exercise 3:** Using Burp Suite, intercept an API request in Juice Shop (e.g., add to basket). Modify the request (change user ID, modify price, etc.). Document: what you changed, whether the server validated it, and what the fix should be.

#### Day 5 — Juice Shop Challenges *(2 hours)*

- [ ] **Exercise 4:** Solve at least 10 challenges from ⭐ (1-star) difficulty:
  - [ ] Challenge 1: _______________
  - [ ] Challenge 2: _______________
  - [ ] Challenge 3: _______________
  - [ ] Challenge 4: _______________
  - [ ] Challenge 5: _______________
  - [ ] Challenge 6: _______________
  - [ ] Challenge 7: _______________
  - [ ] Challenge 8: _______________
  - [ ] Challenge 9: _______________
  - [ ] Challenge 10: ______________

### ✅ Week 7 Completion Criteria

- [ ] I can exploit SQL injection and explain the fix (parameterised queries)
- [ ] I can find and exploit XSS vulnerabilities
- [ ] I can use Burp Suite to intercept and modify requests
- [ ] I solved at least 10 Juice Shop challenges
- [ ] I completed all 4 exercises

---

## Week 8 — Application Security: SAST, DAST & Secure Development

> 📂 **Section:** [05-application-security/README.md](05-application-security/README.md) *(continued)*
>
> 🎯 **Goals:** Run static and dynamic analysis tools, understand secrets management, and cement secure coding patterns.

### 📅 Daily Plan

#### Day 1 — SAST with Semgrep *(1.5 hours)*

- [ ] Open [05-application-security/examples/secure-api-example.yaml](05-application-security/examples/secure-api-example.yaml) — study the secure API design
- [ ] Run Semgrep on any codebase you have:
  ```bash
  semgrep --config p/owasp-top-ten /path/to/your/project
  ```
- [ ] **Exercise 1:** Triage the results:
  - [ ] How many findings total?
  - [ ] How many are true positives?
  - [ ] How many are false positives?
  - [ ] Pick 2 true positives and write the fix

#### Day 2 — Secrets Hunting *(1 hour)*

- [ ] Read the **Secrets Management** section of [05-application-security/README.md](05-application-security/README.md)
- [ ] **Exercise 2:** Search a project for hardcoded secrets:
  ```bash
  grep -rn "password\|secret\|api_key\|token\|private_key" /path/to/project
  ```
  - [ ] List what you found
  - [ ] For each finding: is it a real secret or a variable name? How would you fix it?

#### Day 3 — More Juice Shop *(2 hours)*

- [ ] **Exercise 3:** Solve 5 challenges from ⭐⭐ (2-star) difficulty:
  - [ ] Challenge 1: _______________
  - [ ] Challenge 2: _______________
  - [ ] Challenge 3: _______________
  - [ ] Challenge 4: _______________
  - [ ] Challenge 5: _______________

#### Day 4 — DAST Scanning *(1.5 hours)*

- [ ] Run OWASP ZAP against Juice Shop:
  ```bash
  docker run --rm -t zaproxy/zap-stable zap-baseline.py -t http://host.docker.internal:3000
  ```
  *(Or use Burp Suite's scanner if you have Pro)*
- [ ] **Exercise 4:** Compare the automated DAST results to the vulnerabilities you found manually. Which did the scanner miss? Which did it find that you didn't?

#### Day 5 — Review & Secure Coding Summary *(1 hour)*

- [ ] Re-read [input-validation-patterns.md](05-application-security/examples/input-validation-patterns.md)
- [ ] **Exercise 5:** Write a "Secure Coding Checklist" from memory (10 items minimum). Compare against the OWASP Top 10. How many did you cover?

### ✅ Week 8 Completion Criteria

- [ ] I can run and interpret a SAST scan (Semgrep)
- [ ] I can explain OWASP Top 10 with a real example for each
- [ ] I can proxy traffic through Burp Suite
- [ ] I solved 15+ Juice Shop challenges total
- [ ] I completed all 5 exercises
- [ ] **I've finished all of Section 05** ✔️

---

## Week 9 — Cloud Security: IAM & Architecture

> 📂 **Section:** [06-cloud-security/README.md](06-cloud-security/README.md)
>
> 🎯 **Goals:** Understand the shared responsibility model, create and audit IAM policies, and configure cloud logging.

### 🔧 Tool Setup

```bash
# AWS CLI
curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip"
unzip awscliv2.zip && sudo ./aws/install

# Prowler
pip install prowler

# Checkov
pip install checkov
```

- [ ] AWS CLI installed — verify: `aws --version`
- [ ] Prowler installed — verify: `prowler -v`
- [ ] Checkov installed — verify: `checkov --version`

**Create AWS Free Tier account:**

1. Go to https://aws.amazon.com/free/
2. **CRITICAL: Enable MFA on root immediately**
3. Create IAM admin user (do NOT use root)
4. `aws configure` with access key

- [ ] AWS account created with MFA on root
- [ ] IAM admin user created
- [ ] CLI configured and working: `aws sts get-caller-identity`

### 📅 Daily Plan

#### Day 1 — Shared Responsibility & Cloud IAM *(1.5 hours)*

- [ ] Read [06-cloud-security/README.md](06-cloud-security/README.md) from top through **Cloud IAM**
- [ ] Open [06-cloud-security/examples/aws-iam-policy.json](06-cloud-security/examples/aws-iam-policy.json) — study each policy

#### Day 2 — Hands-on IAM *(2 hours)*

- [ ] **Exercise 1:** Create a least-privilege IAM policy for an S3-only reader:
  ```json
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": ["arn:aws:s3:::my-bucket", "arn:aws:s3:::my-bucket/*"]
    }]
  }
  ```
  - [ ] Create the policy in AWS
  - [ ] Create a test user with only this policy
  - [ ] Verify: can read S3 ✓, cannot access EC2 ✗

#### Day 3 — Cloud Logging *(1.5 hours)*

- [ ] Read the **Cloud Logging** section of [06-cloud-security/README.md](06-cloud-security/README.md)
- [ ] Open [06-cloud-security/examples/cloud-logging-architecture.md](06-cloud-security/examples/cloud-logging-architecture.md) — study the architecture
- [ ] Enable CloudTrail in your AWS account:
  ```bash
  aws cloudtrail create-trail --name lab-trail \
      --s3-bucket-name <your-unique-bucket> --is-multi-region-trail
  aws cloudtrail start-logging --name lab-trail
  ```
- [ ] CloudTrail logging enabled

#### Day 4 — CloudTrail Investigation *(2 hours)*

- [ ] Generate some API activity:
  ```bash
  aws iam create-user --user-name test-trail-user
  aws s3 ls
  aws ec2 describe-instances --region us-east-1
  aws iam delete-user --user-name test-trail-user
  ```
- [ ] **Exercise 2:** Search CloudTrail for these events:
  ```bash
  aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=CreateUser
  ```
  - [ ] Find the CreateUser event
  - [ ] Find the DeleteUser event
  - [ ] Write a 1-paragraph investigation summary: who, what, when, from where (source IP)

#### Day 5 — Misconfigurations *(1.5 hours)*

- [ ] Read the **Misconfigurations** section of [06-cloud-security/README.md](06-cloud-security/README.md)
- [ ] Open [06-cloud-security/examples/cloud-misconfig-audit.md](06-cloud-security/examples/cloud-misconfig-audit.md) — study the audit checklist
- [ ] **Exercise 3:** Intentionally create a misconfiguration (e.g., a public S3 bucket), then audit yourself:
  - [ ] Create a bucket with public access
  - [ ] Run: `prowler aws -c s3` — verify it detects the issue
  - [ ] Fix the bucket (Block Public Access)
  - [ ] Re-run Prowler — verify the finding is gone

### ✅ Week 9 Completion Criteria

- [ ] I can explain the shared responsibility model for IaaS vs PaaS vs SaaS
- [ ] I can write a least-privilege IAM policy
- [ ] I can enable and query CloudTrail logs
- [ ] I completed all 3 exercises

---

## Week 10 — Cloud Security: Auditing & Misconfigurations

> 📂 **Section:** [06-cloud-security/README.md](06-cloud-security/README.md) *(continued)*
>
> 🎯 **Goals:** Run comprehensive cloud security audits, scan IaC templates, and remediate findings.

### 📅 Daily Plan

#### Day 1 — Prowler Full Audit *(2 hours)*

- [ ] Run a full Prowler audit:
  ```bash
  prowler aws --severity critical high
  ```
- [ ] Review output: count findings by severity
- [ ] **Exercise 1:** Pick the top 5 critical/high findings. For each, document:
  - [ ] What the finding is
  - [ ] Why it matters
  - [ ] How to fix it

#### Day 2 — Remediation *(2 hours)*

- [ ] Fix all 5 findings from Exercise 1
  - [ ] Fix 1: _______________
  - [ ] Fix 2: _______________
  - [ ] Fix 3: _______________
  - [ ] Fix 4: _______________
  - [ ] Fix 5: _______________
- [ ] Re-run Prowler for those specific checks — verify findings resolved

#### Day 3 — IaC Scanning with Checkov *(1.5 hours)*

- [ ] **Exercise 2:** Write a Terraform file with intentional security issues:
  ```hcl
  resource "aws_security_group" "bad" {
    ingress {
      from_port   = 0
      to_port     = 65535
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
  ```
- [ ] Scan with Checkov: `checkov -f main.tf`
- [ ] Fix the Terraform — restrict the CIDR and ports
- [ ] Re-scan — verify the check passes

#### Day 4 — Multi-Cloud Audit Checklist *(1.5 hours)*

- [ ] Re-read [cloud-misconfig-audit.md](06-cloud-security/examples/cloud-misconfig-audit.md) thoroughly
- [ ] **Exercise 3:** Using the checklist as a guide, audit your AWS account against all applicable items. Create a scorecard: ✅ Pass / ❌ Fail / ⚠️ N/A for each check.

#### Day 5 — Review *(1 hour)*

- [ ] Review all 3 examples in [06-cloud-security/examples/](06-cloud-security/examples/)
- [ ] **Exercise 4:** Write a "Cloud Security Onboarding Checklist" — the first 10 things you'd configure in a new AWS account. Compare to the section materials.

### ✅ Week 10 Completion Criteria

- [ ] I can run a cloud security audit with Prowler and interpret results
- [ ] I can scan IaC with Checkov and fix findings
- [ ] I can remediate cloud misconfigurations
- [ ] I completed all 4 exercises
- [ ] **I've finished all of Section 06** ✔️

---

---

# PHASE 4 — CONTAINER & KUBERNETES SECURITY (Weeks 11–13)

---

## Week 11 — Container Security: Docker & Image Scanning

> 📂 **Section:** [07-container-and-kubernetes-security/README.md](07-container-and-kubernetes-security/README.md)
>
> 🎯 **Goals:** Understand container threat models, harden Dockerfiles, scan images with Trivy, and set up a local Kubernetes cluster.

### 🔧 Tool Setup

```bash
# Minikube
curl -LO https://storage.googleapis.com/minikube/releases/latest/minikube-linux-amd64
sudo install minikube-linux-amd64 /usr/local/bin/minikube

# kubectl
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
sudo install kubectl /usr/local/bin/kubectl

# Trivy
sudo apt install -y wget apt-transport-https gnupg lsb-release
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | \
    gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] \
    https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -sc) main" | \
    sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt update && sudo apt install -y trivy

# Helm
curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
```

- [ ] Minikube installed — verify: `minikube version`
- [ ] kubectl installed — verify: `kubectl version --client`
- [ ] Trivy installed — verify: `trivy --version`
- [ ] Helm installed — verify: `helm version`

**Start Minikube:**

```bash
minikube start --cpus=2 --memory=4096 --driver=docker
kubectl cluster-info
kubectl get nodes
```

- [ ] Minikube cluster running with 1 node in Ready state

### 📅 Daily Plan

#### Day 1 — Container Threat Model *(1.5 hours)*

- [ ] Read [07-container-and-kubernetes-security/README.md](07-container-and-kubernetes-security/README.md) from top through **Container Threat Model** and **Image Security**
- [ ] Study the Mermaid diagrams — understand the attack surface of containers

#### Day 2 — Image Scanning with Trivy *(2 hours)*

- [ ] Open [07-container-and-kubernetes-security/examples/image-scan-report.md](07-container-and-kubernetes-security/examples/image-scan-report.md) — study the report format
- [ ] Scan real images:
  ```bash
  trivy image nginx:latest
  trivy image python:3.11-slim
  trivy image node:20-alpine
  ```
- [ ] **Exercise 1:** For each image, document:
  - [ ] nginx — CRITICAL: ___ HIGH: ___ MEDIUM: ___
  - [ ] python — CRITICAL: ___ HIGH: ___ MEDIUM: ___
  - [ ] node — CRITICAL: ___ HIGH: ___ MEDIUM: ___
  - [ ] Which image has the smallest attack surface? Why?

#### Day 3 — Dockerfile Hardening *(2 hours)*

- [ ] **Exercise 2:** Take this insecure Dockerfile and harden it:
  ```dockerfile
  FROM ubuntu:latest
  RUN apt-get update && apt-get install -y python3 python3-pip
  COPY . /app
  WORKDIR /app
  RUN pip install -r requirements.txt
  EXPOSE 8080
  CMD ["python3", "app.py"]
  ```
  Rewrite to:
  - [ ] Use a minimal base image (alpine or distroless)
  - [ ] Use multi-stage build
  - [ ] Run as non-root user
  - [ ] Set read-only root filesystem
  - [ ] Pin dependency versions
  - [ ] Scan your hardened image with Trivy — compare to original

#### Day 4 — Image Scanning Pipeline *(1.5 hours)*

- [ ] **Exercise 3:** Write a shell script that simulates a CI gate:
  ```bash
  #!/bin/bash
  IMAGE=$1
  trivy image --severity CRITICAL --exit-code 1 "$IMAGE"
  if [ $? -ne 0 ]; then
      echo "❌ CRITICAL vulnerabilities found — blocking deployment"
      exit 1
  else
      echo "✅ No CRITICAL vulnerabilities — approved for deployment"
  fi
  ```
  - [ ] Test with a vulnerable image (should fail)
  - [ ] Test with a hardened image (should pass)

#### Day 5 — Kubernetes Architecture Security *(1.5 hours)*

- [ ] Read the **Kubernetes Architecture Security** and **RBAC** sections of [07-container-and-kubernetes-security/README.md](07-container-and-kubernetes-security/README.md)
- [ ] Explore your Minikube cluster:
  ```bash
  kubectl get namespaces
  kubectl get clusterroles | head -20
  kubectl get serviceaccounts --all-namespaces | head -20
  ```

### ✅ Week 11 Completion Criteria

- [ ] I can scan container images and interpret Trivy output
- [ ] I can write a hardened Dockerfile (multi-stage, non-root, minimal base)
- [ ] I can explain the container threat model
- [ ] My Minikube cluster is running
- [ ] I completed all 3 exercises

---

## Week 12 — Kubernetes Security: RBAC & Network Policies

> 📂 **Section:** [07-container-and-kubernetes-security/README.md](07-container-and-kubernetes-security/README.md) *(continued)*
>
> 🎯 **Goals:** Configure K8s RBAC for least privilege, deploy and test NetworkPolicies, and apply Pod Security Standards.

### 📅 Daily Plan

#### Day 1 — Kubernetes RBAC *(2 hours)*

- [ ] Read the **RBAC** section of [07-container-and-kubernetes-security/README.md](07-container-and-kubernetes-security/README.md)
- [ ] **Exercise 1:** Create a least-privilege ServiceAccount:
  ```bash
  kubectl create namespace dev
  kubectl create serviceaccount dev-reader -n dev
  ```
  Create a Role and RoleBinding that allows only `get` and `list` on pods:
  - [ ] Role created
  - [ ] RoleBinding created
  - [ ] Verify: can list pods ✓, cannot create pods ✗, cannot access other namespaces ✗

#### Day 2 — Network Policies *(2 hours)*

- [ ] Read the **Network Policies** section of the README
- [ ] Open [07-container-and-kubernetes-security/examples/k8s-network-policy.yaml](07-container-and-kubernetes-security/examples/k8s-network-policy.yaml) — study each policy
- [ ] **Exercise 2:** Deploy test pods and apply network policies:
  - [ ] Default deny applied — debug pod cannot reach backend
  - [ ] Allow rule applied — frontend can reach backend
  - [ ] Verify: debug pod still cannot reach backend

#### Day 3 — Pod Security Standards *(2 hours)*

- [ ] Read the **Pod Security Standards** section of the README
- [ ] Open [07-container-and-kubernetes-security/examples/pod-security-baseline.yaml](07-container-and-kubernetes-security/examples/pod-security-baseline.yaml) — study each manifest
- [ ] **Exercise 3:** Try to deploy a privileged pod:
  - [ ] Expected result: rejected by Pod Security admission
  - [ ] Modify the pod to comply with baseline — deploy successfully

#### Day 4 — Apply the Full Baseline *(1.5 hours)*

- [ ] Apply all manifests from [pod-security-baseline.yaml](07-container-and-kubernetes-security/examples/pod-security-baseline.yaml) to your cluster
- [ ] Verify everything is running: `kubectl get all -n dev`

#### Day 5 — Review Network Policies *(1.5 hours)*

- [ ] Apply all policies from [k8s-network-policy.yaml](07-container-and-kubernetes-security/examples/k8s-network-policy.yaml)
- [ ] **Exercise 4:** For each applied policy, test it:
  - [ ] Default deny works
  - [ ] DNS egress policy works
  - [ ] Application-specific rules work

### ✅ Week 12 Completion Criteria

- [ ] I can create K8s RBAC Roles and RoleBindings for least privilege
- [ ] I can deploy and test NetworkPolicies
- [ ] I can configure Pod Security Standards on a namespace
- [ ] I completed all 4 exercises

---

## Week 13 — Kubernetes Security: Admission Controllers & Runtime

> 📂 **Section:** [07-container-and-kubernetes-security/README.md](07-container-and-kubernetes-security/README.md) *(continued)*
>
> 🎯 **Goals:** Install and configure Kyverno admission controller, deploy Falco for runtime security, and understand supply chain security.

### 🔧 Tool Setup

**Install Kyverno:**

```bash
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo update
helm install kyverno kyverno/kyverno -n kyverno --create-namespace
```

- [ ] Kyverno installed and pods running

**Install Falco:**

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update
helm install falco falcosecurity/falco --namespace falco --create-namespace
```

- [ ] Falco installed and pods running

### 📅 Daily Plan

#### Day 1 — Kyverno Policies *(2 hours)*

- [ ] Read the **Admission Controllers** section of [07-container-and-kubernetes-security/README.md](07-container-and-kubernetes-security/README.md)
- [ ] **Exercise 1:** Write and deploy a Kyverno policy that blocks `:latest` tags
  - [ ] Policy deployed
  - [ ] Test: `kubectl run test --image=nginx:latest` → rejected
  - [ ] Test: `kubectl run test --image=nginx:1.25` → accepted

#### Day 2 — More Kyverno Policies *(1.5 hours)*

- [ ] **Exercise 2:** Write a policy requiring resource limits
- [ ] **Exercise 3:** Write a mutation policy adding default labels

#### Day 3 — Falco Runtime Security *(2 hours)*

- [ ] **Exercise 4:** Trigger and observe Falco alerts by exec-ing into a pod and reading `/etc/shadow`

#### Day 4 — Supply Chain Security *(1.5 hours)*

- [ ] **Exercise 5:** Generate an SBOM for an image using syft

#### Day 5 — Section Review *(1 hour)*

- [ ] Review all 3 examples in [07-container-and-kubernetes-security/examples/](07-container-and-kubernetes-security/examples/)
- [ ] **Exercise 6:** Write a "Container/K8s Security Checklist" from memory — 15 items minimum

### ✅ Week 13 Completion Criteria

- [ ] I can install and write Kyverno admission policies
- [ ] I can monitor runtime security with Falco and interpret alerts
- [ ] I can generate an SBOM for a container image
- [ ] I completed all 6 exercises
- [ ] **I've finished all of Section 07** ✔️

---

---

# PHASE 5 — SECURITY OPERATIONS & DETECTION (Weeks 14–18)

---

## Week 14 — SOC Operations: SIEM Setup & Log Collection

> 📂 **Section:** [08-security-operations-soc/README.md](08-security-operations-soc/README.md)
>
> 🎯 **Goals:** Understand SOC models and tiers, deploy a SIEM (ELK), ingest logs, and build your first dashboard.

### 🔧 Tool Setup

```bash
mkdir -p ~/lab/elk && cd ~/lab/elk
# Create docker-compose.yml with Elasticsearch + Kibana (see appendix/lab-setup.md)
docker compose up -d
```

- [ ] Elasticsearch running — verify: `curl -s localhost:9200 | jq .`
- [ ] Kibana running at http://localhost:5601

### 📅 Daily Plan

#### Day 1 — SOC Models & Tiers *(1 hour)*

- [ ] Read [08-security-operations-soc/README.md](08-security-operations-soc/README.md) from top through **SOC Models** and **Tiers/Roles**

#### Day 2 — Log Collection & SIEM Concepts *(1.5 hours)*

- [ ] Read the **Log Collection Architecture** and **SIEM** sections of the README
- [ ] Ingest sample auth logs into Elasticsearch
- [ ] Verify log count

#### Day 3 — Kibana Dashboard *(2 hours)*

- [ ] **Exercise 1:** Build a dashboard with: failed logins over time, top source IPs, top targeted users

#### Day 4 — Ingest More Log Types *(1.5 hours)*

- [ ] **Exercise 2:** Add firewall logs and extend the dashboard

#### Day 5 — SOC Runbook Study *(1.5 hours)*

- [ ] Open [08-security-operations-soc/examples/soc-runbook.md](08-security-operations-soc/examples/soc-runbook.md)
- [ ] **Exercise 3:** Simulate a brute force triage using the runbook

### ✅ Week 14 Completion Criteria

- [ ] I have a working ELK SIEM with logs ingested
- [ ] I built a Kibana dashboard with meaningful visualisations
- [ ] I can explain SOC tiers and escalation procedures
- [ ] I completed all 3 exercises

---

## Week 15 — SOC Operations: Correlation Rules & Triage

> 📂 **Section:** [08-security-operations-soc/README.md](08-security-operations-soc/README.md) *(continued)*
>
> 🎯 **Goals:** Write SIEM correlation rules, practise alert triage, and understand SOC metrics.

### 📅 Daily Plan

#### Day 1 — Correlation Rules Theory *(1.5 hours)*

- [ ] Open [08-security-operations-soc/examples/siem-correlation-rules.yaml](08-security-operations-soc/examples/siem-correlation-rules.yaml) — study every rule

#### Day 2 — Translate Rules to Elastic *(2 hours)*

- [ ] **Exercise 1:** Translate the brute force rule to a Kibana saved search

#### Day 3 — Write Your Own Rule *(2 hours)*

- [ ] **Exercise 2:** Write a credential stuffing correlation rule from scratch

#### Day 4 — SOC Metrics & Maturity *(1.5 hours)*

- [ ] **Exercise 3:** Define 5 KPIs for your lab SOC

#### Day 5 — Splunk BOTS Practice *(2 hours)*

- [ ] **Exercise 4:** Complete at least 15 questions from Splunk BOTS v1

### ✅ Week 15 Completion Criteria

- [ ] I can write and deploy SIEM correlation rules
- [ ] I can triage alerts following a structured runbook
- [ ] I completed all 4 exercises
- [ ] **I've finished all of Section 08** ✔️

---

## Week 16 — Detection Engineering: MITRE ATT&CK & Sigma

> 📂 **Section:** [09-detection-and-response/README.md](09-detection-and-response/README.md)
>
> 🎯 **Goals:** Navigate the ATT&CK matrix, write Sigma detection rules, and convert them to multiple SIEM formats.

### 🔧 Tool Setup

```bash
pip install sigma-cli pySigma-backend-elasticsearch pySigma-backend-splunk
git clone https://github.com/SigmaHQ/sigma.git ~/lab/sigma
git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git ~/lab/evtx-samples
```

- [ ] sigma-cli installed
- [ ] Sigma rules repo cloned
- [ ] EVTX samples cloned

### 📅 Daily Plan

#### Day 1 — MITRE ATT&CK & Detection Engineering *(1.5 hours)*

- [ ] Read [09-detection-and-response/README.md](09-detection-and-response/README.md) from top through **Detection Engineering**
- [ ] Browse https://attack.mitre.org/matrices/enterprise/

#### Day 2 — Study Sigma Rules *(2 hours)*

- [ ] Open [09-detection-and-response/examples/detection-rules-sigma.md](09-detection-and-response/examples/detection-rules-sigma.md) — study all rules and look up each ATT&CK technique

#### Day 3 — Convert Sigma Rules *(1.5 hours)*

- [ ] **Exercise 1:** Convert all rules from [detection-rules-sigma.md](09-detection-and-response/examples/detection-rules-sigma.md) to Elastic format

#### Day 4 — Write Your Own Sigma Rule *(2 hours)*

- [ ] **Exercise 2:** Write a Sigma rule for certutil file download (T1105), convert to Elastic and Splunk

#### Day 5 — Analyse EVTX Attack Samples *(2 hours)*

- [ ] **Exercise 3:** Run Chainsaw against samples, build an attack timeline, write a summary

### ✅ Week 16 Completion Criteria

- [ ] I can write Sigma rules from scratch
- [ ] I can convert Sigma rules to multiple SIEM formats
- [ ] I can analyse Windows event logs
- [ ] I completed all 3 exercises

---

## Week 17 — Incident Response: Playbooks & Forensics

> 📂 **Section:** [09-detection-and-response/README.md](09-detection-and-response/README.md) *(continued)*
>
> 🎯 **Goals:** Understand the IR lifecycle, walk through incident playbooks, and learn basic digital forensics concepts.

### 📅 Daily Plan

#### Day 1 — IR Lifecycle & EDR *(1.5 hours)*

- [ ] Read the **EDR** and **IR Lifecycle** sections of [09-detection-and-response/README.md](09-detection-and-response/README.md)

#### Day 2 — Ransomware Playbook *(2 hours)*

- [ ] Open [09-detection-and-response/examples/incident-response-playbook.md](09-detection-and-response/examples/incident-response-playbook.md)
- [ ] **Exercise 1:** Ransomware tabletop exercise — walk through every step of the playbook

#### Day 3 — BEC & Data Breach Playbooks *(1.5 hours)*

- [ ] **Exercise 2:** BEC tabletop — $85K wire transfer scenario

#### Day 4 — Forensics Basics *(1.5 hours)*

- [ ] **Exercise 3:** Write an evidence collection checklist following order of volatility

#### Day 5 — Post-Incident *(1 hour)*

- [ ] **Exercise 4:** Write a post-incident review document for the ransomware tabletop

### ✅ Week 17 Completion Criteria

- [ ] I can walk through IR playbooks for multiple incident types
- [ ] I know the order of volatility for evidence collection
- [ ] I completed all 4 exercises

---

## Week 18 — Detection & Response: Practice Challenges

> 📂 **Section:** [09-detection-and-response/README.md](09-detection-and-response/README.md) *(capstone week)*
>
> 🎯 **Goals:** Apply everything from Sections 08–09 in realistic challenges.

### 📅 Daily Plan

#### Day 1–2 — CyberDefenders Challenge *(4 hours total)*

- [ ] Complete one blue team challenge on https://cyberdefenders.org

#### Day 3 — Detection Rule Development *(2 hours)*

- [ ] **Exercise 1:** Write 3 new original Sigma rules

#### Day 4 — End-to-End Detection Lab *(2 hours)*

- [ ] **Exercise 2:** Full attack → detect → alert cycle in your lab

#### Day 5 — Section Review *(1 hour)*

- [ ] **Exercise 3:** Create an ATT&CK Detection Coverage Map (10 techniques)

### ✅ Week 18 Completion Criteria

- [ ] I completed a CyberDefenders challenge
- [ ] I wrote 3 original Sigma rules
- [ ] I completed all 3 exercises
- [ ] **I've finished all of Section 09** ✔️

---

---

# PHASE 6 — VULNERABILITY MANAGEMENT & GRC (Weeks 19–20)

---

## Week 19 — Vulnerability Management

> 📂 **Section:** [10-vulnerability-management/README.md](10-vulnerability-management/README.md)
>
> 🎯 **Goals:** Run vulnerability scans, score with CVSS/EPSS, create a prioritised remediation plan.

### 📅 Daily Plan

#### Day 1 — VM Lifecycle & Asset Inventory *(1.5 hours)*

- [ ] Read [10-vulnerability-management/README.md](10-vulnerability-management/README.md) from top through **Scanning**

#### Day 2 — CVSS & EPSS Scoring *(1.5 hours)*

- [ ] Open [10-vulnerability-management/examples/vulnerability-scan-report.md](10-vulnerability-management/examples/vulnerability-scan-report.md)
- [ ] **Exercise 1:** Look up 3 CVEs and calculate risk scores using CVSS + EPSS

#### Day 3 — Run a Scan *(2 hours)*

- [ ] **Exercise 2:** Scan your lab with Nuclei/Trivy and compile a report

#### Day 4 — Remediation Planning *(2 hours)*

- [ ] Open [10-vulnerability-management/examples/remediation-plan.md](10-vulnerability-management/examples/remediation-plan.md)
- [ ] **Exercise 3:** Create a risk-prioritised remediation plan for your top 5 findings

#### Day 5 — Patch and Verify *(1 hour)*

- [ ] **Exercise 4:** Patch 1 finding, rescan, verify resolution

### ✅ Week 19 Completion Criteria

- [ ] I can run vulnerability scans and interpret output
- [ ] I can create a risk-prioritised remediation plan
- [ ] I completed all 4 exercises
- [ ] **I've finished all of Section 10** ✔️

---

## Week 20 — Governance, Risk & Compliance

> 📂 **Section:** [11-governance-risk-and-compliance/README.md](11-governance-risk-and-compliance/README.md)
>
> 🎯 **Goals:** Understand compliance frameworks, create a security policy and risk register.

### 📅 Daily Plan

#### Day 1 — Security Governance & Risk Management *(1.5 hours)*

- [ ] Read [11-governance-risk-and-compliance/README.md](11-governance-risk-and-compliance/README.md) from top through **Risk Management**

#### Day 2 — Compliance Frameworks *(1.5 hours)*

- [ ] **Exercise 1:** Create a comparison table of ISO 27001, SOC 2, NIST CSF, PCI DSS

#### Day 3 — Security Policy *(2 hours)*

- [ ] Open [11-governance-risk-and-compliance/examples/security-policy-template.md](11-governance-risk-and-compliance/examples/security-policy-template.md)
- [ ] **Exercise 2:** Customise the template for a fictional 50-person fintech startup

#### Day 4 — Risk Register *(2 hours)*

- [ ] Open [11-governance-risk-and-compliance/examples/risk-register.md](11-governance-risk-and-compliance/examples/risk-register.md)
- [ ] **Exercise 3:** Create a risk register for your lab environment (5 risks with scoring)

#### Day 5 — GDPR & Audit Prep *(1.5 hours)*

- [ ] **Exercise 4:** Walk through a GDPR Subject Access Request scenario

### ✅ Week 20 Completion Criteria

- [ ] I can explain the difference between ISO 27001, SOC 2, and NIST CSF
- [ ] I can create a risk register with proper scoring
- [ ] I can write a security policy suitable for audit review
- [ ] I completed all 4 exercises
- [ ] **I've finished all of Section 11** ✔️

---

---

# PHASE 7 — ADVANCED TOPICS & CAPSTONE (Weeks 21–24)

---

## Week 21 — Offensive Security & Penetration Testing

> 📂 **Section:** [12-advanced-topics/README.md](12-advanced-topics/README.md)
>
> 🎯 **Goals:** Understand ethical hacking principles, run a basic exploit, and write a professional pentest finding.

### 📅 Daily Plan

#### Day 1 — Offensive Security Foundations *(1.5 hours)*

- [ ] Read [12-advanced-topics/README.md](12-advanced-topics/README.md) from top through **Penetration Testing Methodology**

#### Day 2 — Metasploit Basics *(2 hours)*

- [ ] **Exercise 1:** Exploit a vulnerability on Metasploitable, document the full chain

#### Day 3 — Pentest Report Template *(1.5 hours)*

- [ ] Open [12-advanced-topics/examples/pentest-report-template.md](12-advanced-topics/examples/pentest-report-template.md)
- [ ] **Exercise 2:** Write a professional finding using the template format

#### Day 4 — Red Team vs Pentest *(1.5 hours)*

- [ ] **Exercise 3:** Write an adversary emulation plan for 3 ATT&CK techniques

#### Day 5 — Reconnaissance Practice *(2 hours)*

- [ ] **Exercise 4:** Perform full recon on Metasploitable, write a summary

### ✅ Week 21 Completion Criteria

- [ ] I can run a basic exploit with Metasploit
- [ ] I can write a professional pentest finding
- [ ] I completed all 4 exercises

---

## Week 22 — Threat Hunting & Malware Analysis

> 📂 **Section:** [12-advanced-topics/README.md](12-advanced-topics/README.md) *(continued)*
>
> 🎯 **Goals:** Execute structured threat hunts and perform basic static malware analysis.

### 📅 Daily Plan

#### Day 1 — Threat Hunting Theory *(1.5 hours)*

- [ ] Read the **Threat Hunting** section of [12-advanced-topics/README.md](12-advanced-topics/README.md)

#### Day 2 — Execute Threat Hunts *(2 hours)*

- [ ] Open [12-advanced-topics/examples/threat-hunting-queries.md](12-advanced-topics/examples/threat-hunting-queries.md)
- [ ] **Exercise 1:** Execute Hunt 1 (Unusual Parent-Child Processes) with hypothesis
- [ ] **Exercise 2:** Execute Hunt 2 (DNS Beaconing) with hypothesis

#### Day 3 — More Hunts *(2 hours)*

- [ ] **Exercise 3:** Execute Hunt 4 (Lateral Movement)
- [ ] **Exercise 4:** Execute Hunt 6 (Persistence Mechanisms)

#### Day 4 — Malware Analysis Basics *(2 hours)*

- [ ] **Exercise 5:** Static analysis of a sample from MalwareBazaar (in isolated VM only)

#### Day 5 — YARA Rule Writing *(1.5 hours)*

- [ ] **Exercise 6:** Write a YARA rule and test it

### ✅ Week 22 Completion Criteria

- [ ] I can execute structured threat hunts
- [ ] I can perform basic static malware analysis
- [ ] I can write a YARA rule
- [ ] I completed all 6 exercises

---

## Week 23 — Purple Teaming & Adversary Emulation

> 📂 **Section:** [12-advanced-topics/README.md](12-advanced-topics/README.md) *(continued)*
>
> 🎯 **Goals:** Run full purple team cycles — attack, detect, improve, repeat.

### 📅 Daily Plan

#### Day 1 — CALDERA Setup *(2 hours)*

- [ ] **Exercise 1:** Set up CALDERA and run the Discovery adversary profile

#### Day 2 — Purple Team Cycle #1 *(2.5 hours)*

- [ ] **Exercise 2:** Port scan → detect → write rule → re-test

#### Day 3 — Purple Team Cycle #2 *(2.5 hours)*

- [ ] **Exercise 3:** Brute force → detect → tune → re-test

#### Day 4 — Purple Team Cycle #3 *(2.5 hours)*

- [ ] **Exercise 4:** Persistence → detect → write rule → re-test

#### Day 5 — Document Results *(1.5 hours)*

- [ ] **Exercise 5:** Write a Purple Team Report covering all 3 cycles

### ✅ Week 23 Completion Criteria

- [ ] I completed 3 full purple team cycles
- [ ] I wrote a purple team report
- [ ] I completed all 5 exercises

---

## Week 24 — AI Security, Supply Chain & Capstone

> 📂 **Section:** [12-advanced-topics/README.md](12-advanced-topics/README.md) *(final)*
>
> 🎯 **Goals:** Understand AI/ML security, supply chain security, zero trust, and complete a capstone project.

### 📅 Daily Plan

#### Day 1 — AI/ML Security *(1.5 hours)*

- [ ] **Exercise 1:** Write mitigations for the OWASP Top 10 for LLM Applications

#### Day 2 — Supply Chain Security *(1.5 hours)*

- [ ] **Exercise 2:** Audit the supply chain of one of your projects (dependencies, SBOM)

#### Day 3 — Zero Trust Architecture *(1.5 hours)*

- [ ] **Exercise 3:** Design a zero trust architecture for a 3-tier web application

#### Day 4–5 — Capstone Project *(4 hours total)*

- [ ] **CAPSTONE:** Mini security assessment of your lab:
  - [ ] Asset inventory (Section 10)
  - [ ] STRIDE threat model (Section 01)
  - [ ] Vulnerability scan with prioritised findings (Section 10)
  - [ ] Security controls audit (Sections 02–07)
  - [ ] Detection coverage map (Section 09)
  - [ ] Remediation plan — top 5 improvements (Section 10)
  - [ ] Risk register — 5 risks with scoring (Section 11)
  - [ ] Write a 2-page executive summary

### ✅ Week 24 Completion Criteria

- [ ] I can explain OWASP Top 10 for LLMs
- [ ] I can audit software supply chain security
- [ ] I can design a zero trust architecture
- [ ] I completed the capstone project
- [ ] **I've finished all of Section 12** ✔️
- [ ] **I've finished the entire guide** 🎉

---

---

# Final Checklist & Portfolio

## Overall Progress

| Week | Section | Status |
|:----:|---------|:------:|
| 0 | Lab Setup | ⬜ |
| 1 | [01 — Foundations](01-foundations/README.md) | ⬜ |
| 2–3 | [02 — Network Security](02-network-security/README.md) | ⬜ |
| 4–5 | [03 — OS Security](03-operating-system-security/README.md) | ⬜ |
| 6 | [04 — IAM](04-identity-and-access-management/README.md) | ⬜ |
| 7–8 | [05 — Application Security](05-application-security/README.md) | ⬜ |
| 9–10 | [06 — Cloud Security](06-cloud-security/README.md) | ⬜ |
| 11–13 | [07 — Container/K8s Security](07-container-and-kubernetes-security/README.md) | ⬜ |
| 14–15 | [08 — SOC Operations](08-security-operations-soc/README.md) | ⬜ |
| 16–18 | [09 — Detection & Response](09-detection-and-response/README.md) | ⬜ |
| 19 | [10 — Vulnerability Management](10-vulnerability-management/README.md) | ⬜ |
| 20 | [11 — GRC](11-governance-risk-and-compliance/README.md) | ⬜ |
| 21–24 | [12 — Advanced Topics + Capstone](12-advanced-topics/README.md) | ⬜ |

> Replace ⬜ with ✅ as you complete each section.

## Portfolio Artifacts

Save these as evidence of your learning — excellent for interviews and career development.

- [ ] STRIDE threat model document (Week 1)
- [ ] Firewall rule set with test evidence (Week 2)
- [ ] Wireshark packet analysis screenshots (Week 3)
- [ ] Lynis hardening before/after scores (Week 4)
- [ ] auditd investigation write-up (Week 5)
- [ ] Keycloak OAuth2 flow screenshots (Week 6)
- [ ] Juice Shop challenge solutions (Weeks 7–8)
- [ ] Semgrep SAST scan results and triage (Week 8)
- [ ] AWS Prowler audit report (Weeks 9–10)
- [ ] Hardened Dockerfile with Trivy scan comparison (Week 11)
- [ ] K8s NetworkPolicy test evidence (Week 12)
- [ ] Kyverno + Falco screenshots (Week 13)
- [ ] Kibana SIEM dashboard (Week 14)
- [ ] SIEM correlation rules (Week 15)
- [ ] Original Sigma rules (Week 16)
- [ ] IR tabletop write-up (Week 17)
- [ ] CyberDefenders challenge completion (Week 18)
- [ ] Vulnerability scan report + remediation plan (Week 19)
- [ ] Security policy + risk register (Week 20)
- [ ] Pentest finding write-up (Week 21)
- [ ] Threat hunt documentation (Week 22)
- [ ] Purple team report (Week 23)
- [ ] Capstone executive summary (Week 24)

---

---

# PHASE 8 — OSCP OFFENSIVE TRACK (Weeks 25–36)

> This 12-week track covers every offensive technique required for the OffSec
> Certified Professional (OSCP) exam. It builds on the defensive foundations
> from Phases 1–7. Each week includes daily exercises on Proving Grounds
> Practice (PG), HackTheBox (HTB), or TryHackMe (THM) machines.

---

## Week 25 — Shells & Post-Exploitation

> **Section:** [13-shells-and-post-exploitation](13-shells-and-post-exploitation/README.md)

### 🎯 Goals
- Generate and catch reverse shells in 5+ languages
- Stabilise shells (Python PTY, socat, rlwrap)
- Transfer files to/from targets using 4+ methods
- Enumerate post-exploitation information on Linux & Windows

### 📖 Reading
- [ ] Read [13-shells-and-post-exploitation/README.md](13-shells-and-post-exploitation/README.md) — all sections
- [ ] Study [reverse-shell-cheatsheet.md](13-shells-and-post-exploitation/examples/reverse-shell-cheatsheet.md)
- [ ] Study [file-transfer-methods.md](13-shells-and-post-exploitation/examples/file-transfer-methods.md)

### 🔧 Tool Setup
```bash
# Verify tools
which nc ncat socat rlwrap msfvenom
sudo apt install -y netcat-openbsd ncat socat rlwrap

# Test listener
nc -lvnp 4444
```
- [ ] All listener tools installed and verified

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | Reverse shell one-liners: Bash, Python, PHP, PowerShell | 2h |
| 2 | Shell stabilisation (PTY, socat, rlwrap) — practice on THM "What the Shell?" | 2h |
| 3 | File transfers: Linux methods (wget, curl, nc, base64) | 2h |
| 4 | File transfers: Windows methods (PowerShell, certutil, SMB) | 2h |
| 5 | Post-exploitation enumeration: Linux + Windows checklists | 2h |
| 6 | MSFvenom payload generation — all formats | 2h |
| 7 | Practice: Get shell on PG/HTB easy machine, stabilise, transfer tools | 3h |

### 🏋️ Exercises
- [ ] Catch reverse shells in Bash, Python, PHP, Perl, PowerShell
- [ ] Stabilise a netcat shell to full interactive TTY (Python method)
- [ ] Transfer a file from Kali→Linux target using 3 different methods
- [ ] Transfer a file from Kali→Windows target using PowerShell + certutil
- [ ] Set up `impacket-smbserver` and transfer file via SMB
- [ ] Generate stageless reverse shell EXE with msfvenom and catch with `nc`
- [ ] Root 1 PG Practice easy machine using shell techniques learned

### ✅ Completion Criteria
- [ ] Can catch shells without looking at cheatsheet
- [ ] Can stabilise any shell within 30 seconds
- [ ] Comfortable with file transfers in both directions

---

## Week 26 — Password Attacks

> **Section:** [14-password-attacks](14-password-attacks/README.md)

### 🎯 Goals
- Identify hash types and select correct cracking mode
- Crack hashes with Hashcat and John the Ripper
- Brute-force services with Hydra
- Extract credentials from Linux and Windows targets

### 📖 Reading
- [ ] Read [14-password-attacks/README.md](14-password-attacks/README.md)
- [ ] Study [hash-cracking-reference.md](14-password-attacks/examples/hash-cracking-reference.md)

### 🔧 Tool Setup
```bash
sudo apt install -y hashcat john hydra
# Verify GPU (if available)
hashcat -b
# Download rockyou wordlist
ls /usr/share/wordlists/rockyou.txt || sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```
- [ ] Hashcat, John, and Hydra installed
- [ ] rockyou.txt available

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | Hash identification: hashid, hash patterns, Hashcat modes | 2h |
| 2 | Hashcat: crack MD5, SHA, bcrypt, NTLM hashes | 2h |
| 3 | John the Ripper: ssh2john, zip2john, keepass2john pipelines | 2h |
| 4 | Hydra: brute-force SSH, FTP, HTTP login forms | 2h |
| 5 | Credential extraction: Linux (/etc/shadow, configs, history) | 2h |
| 6 | Credential extraction: Windows (SAM, Mimikatz, registry) | 2h |
| 7 | Practice: THM "Crack the Hash" + PG machine requiring cred attacks | 3h |

### 🏋️ Exercises
- [ ] Identify 10 different hash types by visual pattern
- [ ] Crack an MD5, SHA-512, bcrypt, and NTLM hash with Hashcat
- [ ] Use `john` + `ssh2john` to crack an SSH private key passphrase
- [ ] Use Hydra to brute-force an SSH login
- [ ] Use Hydra to brute-force an HTTP POST login form
- [ ] Extract hashes from a Linux `/etc/shadow` file and crack them
- [ ] Create a custom wordlist with CeWL from a target website

### ✅ Completion Criteria
- [ ] Can identify common hash types and choose correct Hashcat mode
- [ ] Can crack 5+ hash types with Hashcat and John
- [ ] Comfortable with Hydra for service brute-forcing

---

## Week 27 — Linux Privilege Escalation

> **Section:** [15-linux-privilege-escalation](15-linux-privilege-escalation/README.md)

### 🎯 Goals
- Run systematic privesc enumeration (manual + LinPEAS)
- Exploit sudo misconfigurations, SUID binaries, and cron jobs
- Understand capabilities, NFS, and kernel exploits
- Follow the privesc decision tree consistently

### 📖 Reading
- [ ] Read [15-linux-privilege-escalation/README.md](15-linux-privilege-escalation/README.md)
- [ ] Study [linux-privesc-checklist.md](15-linux-privilege-escalation/examples/linux-privesc-checklist.md)
- [ ] Bookmark [GTFOBins](https://gtfobins.github.io/)

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | Manual enumeration: `id`, `sudo -l`, SUID, cron, processes | 2h |
| 2 | Sudo abuse: GTFOBins exploitation for 10+ binaries | 2h |
| 3 | SUID/SGID, writable /etc/passwd, LD_PRELOAD | 2h |
| 4 | Cron job exploitation: PATH hijack, wildcard injection | 2h |
| 5 | Capabilities, NFS no_root_squash, Docker group | 2h |
| 6 | LinPEAS + linux-exploit-suggester + kernel exploits | 2h |
| 7 | Practice: THM "Linux PrivEsc" room + 2 PG machines | 3h |

### 🏋️ Exercises
- [ ] Run manual enumeration checklist on a practice target
- [ ] Escalate via `sudo` on 5 different binaries using GTFOBins
- [ ] Escalate via a SUID binary
- [ ] Escalate via a writable cron job script
- [ ] Escalate via wildcard injection in a tar cron job
- [ ] Escalate via NFS no_root_squash
- [ ] Run LinPEAS and interpret RED/YELLOW findings
- [ ] Root 2 PG Practice machines using Linux privesc techniques

### ✅ Completion Criteria
- [ ] Can run through privesc checklist without notes
- [ ] Successfully escalated via 5+ different technique categories
- [ ] Can interpret LinPEAS output and identify attack vectors

---

## Week 28 — Windows Privilege Escalation

> **Section:** [16-windows-privilege-escalation](16-windows-privilege-escalation/README.md)

### 🎯 Goals
- Enumerate Windows privilege escalation vectors systematically
- Exploit services (unquoted paths, weak permissions, DLL hijacking)
- Use token impersonation (PrintSpoofer, GodPotato)
- Exploit registry, scheduled tasks, and stored credentials

### 📖 Reading
- [ ] Read [16-windows-privilege-escalation/README.md](16-windows-privilege-escalation/README.md)
- [ ] Study [windows-privesc-checklist.md](16-windows-privilege-escalation/examples/windows-privesc-checklist.md)
- [ ] Bookmark [LOLBAS](https://lolbas-project.github.io/)

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | Manual enumeration: `whoami /priv`, services, `systeminfo` | 2h |
| 2 | Service exploits: unquoted paths, weak permissions | 2h |
| 3 | DLL hijacking & writable service binaries | 2h |
| 4 | Token impersonation: PrintSpoofer, GodPotato, JuicyPotato | 2h |
| 5 | Registry: AlwaysInstallElevated, AutoRuns, saved creds | 2h |
| 6 | WinPEAS, PowerUp — automated enumeration | 2h |
| 7 | Practice: THM "Windows PrivEsc" room + 2 PG machines | 3h |

### 🏋️ Exercises
- [ ] Run `whoami /priv` and identify exploitable privileges
- [ ] Exploit an unquoted service path
- [ ] Exploit weak service permissions with `sc config`
- [ ] Escalate using PrintSpoofer with SeImpersonatePrivilege
- [ ] Exploit AlwaysInstallElevated with msfvenom MSI payload
- [ ] Find and use saved credentials with `cmdkey /list` + `runas /savecred`
- [ ] Run WinPEAS and interpret results
- [ ] Root 2 PG Practice Windows machines

### ✅ Completion Criteria
- [ ] Can enumerate Windows privesc vectors manually and with tools
- [ ] Successfully escalated via services, tokens, and registry
- [ ] Know which Potato attack to use for each Windows version

---

## Week 29 — Active Directory Enumeration & Kerberos Attacks

> **Section:** [17-active-directory-attacks](17-active-directory-attacks/README.md) (first half)

### 🎯 Goals
- Enumerate AD with PowerView and BloodHound
- Perform Kerberoasting and AS-REP Roasting
- Understand the Kerberos authentication flow
- Map attack paths using BloodHound

### 📖 Reading
- [ ] Read [17-active-directory-attacks/README.md](17-active-directory-attacks/README.md) — Sections 17.1–17.3
- [ ] Study [ad-attack-cheatsheet.md](17-active-directory-attacks/examples/ad-attack-cheatsheet.md) — sections 1–3
- [ ] Study [bloodhound-guide.md](17-active-directory-attacks/examples/bloodhound-guide.md)

### 🔧 Tool Setup
```bash
sudo apt install -y neo4j bloodhound
pip3 install bloodhound
sudo apt install -y crackmapexec evil-winrm
# Start Neo4j: sudo neo4j console → change password → launch bloodhound
```
- [ ] Neo4j + BloodHound installed and running
- [ ] CrackMapExec and Evil-WinRM installed

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | AD fundamentals: domains, forests, Kerberos flow, NTLM | 2h |
| 2 | PowerView enumeration: users, groups, SPNs, ACLs | 2h |
| 3 | BloodHound: SharpHound collection, data import, key queries | 2h |
| 4 | Kerberoasting: Impacket + Rubeus + Hashcat cracking | 2h |
| 5 | AS-REP Roasting + targeted Kerberoasting with ACL abuse | 2h |
| 6 | CrackMapExec: enumeration, password spraying, share access | 2h |
| 7 | Practice: THM "Attacktive Directory" + HTB "Forest" or "Sauna" | 3h |

### 🏋️ Exercises
- [ ] Enumerate all domain users, groups, and computers with PowerView
- [ ] Collect BloodHound data with SharpHound (or bloodhound-python)
- [ ] Import data and run "Shortest Paths to DA" query
- [ ] Kerberoast a service account and crack the TGS hash
- [ ] AS-REP Roast an account with pre-auth disabled
- [ ] Password spray a domain with CrackMapExec
- [ ] Find local admin access with `crackmapexec smb <subnet>`

### ✅ Completion Criteria
- [ ] Can enumerate AD from both Linux and Windows
- [ ] Can navigate BloodHound and interpret attack paths
- [ ] Successfully performed Kerberoasting and AS-REP Roasting

---

## Week 30 — Active Directory Lateral Movement & Persistence

> **Section:** [17-active-directory-attacks](17-active-directory-attacks/README.md) (second half)

### 🎯 Goals
- Perform Pass-the-Hash, Pass-the-Ticket, and Overpass-the-Hash
- Move laterally with PsExec, WMI, WinRM
- Extract credentials with Mimikatz and secretsdump
- Create Golden and Silver Tickets
- Execute DCSync attack

### 📖 Reading
- [ ] Read [17-active-directory-attacks/README.md](17-active-directory-attacks/README.md) — Sections 17.4–17.10
- [ ] Study [ad-attack-cheatsheet.md](17-active-directory-attacks/examples/ad-attack-cheatsheet.md) — sections 4–7

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | Pass-the-Hash: impacket-psexec, wmiexec, evil-winrm | 2h |
| 2 | Pass-the-Ticket + Overpass-the-Hash (Rubeus, Impacket) | 2h |
| 3 | Mimikatz: sekurlsa::logonpasswords, lsadump::sam, dcsync | 2h |
| 4 | Lateral movement tools comparison: PsExec vs WMI vs WinRM | 2h |
| 5 | DCSync attack with secretsdump | 2h |
| 6 | Golden Ticket + Silver Ticket creation | 2h |
| 7 | Practice: HTB "Cascade" or "Resolute" + full AD chain walkthrough | 3h |

### 🏋️ Exercises
- [ ] PtH with impacket-psexec using an NTLM hash
- [ ] PtH with evil-winrm
- [ ] Overpass-the-Hash: get TGT from NTLM hash, use for Kerberos auth
- [ ] Dump credentials with Mimikatz (sekurlsa::logonpasswords)
- [ ] Perform DCSync with impacket-secretsdump
- [ ] Create a Golden Ticket and access the Domain Controller
- [ ] Complete a full AD attack chain: Kerberoast → lateral move → DCSync

### ✅ Completion Criteria
- [ ] Can perform PtH, PtT, and OPTH from both Linux and Windows
- [ ] Can extract credentials with Mimikatz and secretsdump
- [ ] Completed at least one full AD attack chain end-to-end

---

## Week 31 — Pivoting & Tunneling

> **Section:** [18-pivoting-and-tunneling](18-pivoting-and-tunneling/README.md)

### 🎯 Goals
- Set up SSH port forwards (local, remote, dynamic)
- Use Chisel for SOCKS proxying
- Use Ligolo-ng for seamless pivoting
- Route tools through proxychains
- Perform multi-hop pivoting

### 📖 Reading
- [ ] Read [18-pivoting-and-tunneling/README.md](18-pivoting-and-tunneling/README.md)
- [ ] Study [pivoting-cheatsheet.md](18-pivoting-and-tunneling/examples/pivoting-cheatsheet.md)

### 🔧 Tool Setup
```bash
sudo apt install -y proxychains4 sshuttle socat
# Download Chisel: https://github.com/jpillora/chisel/releases
# Download Ligolo-ng: https://github.com/nicocha30/ligolo-ng/releases
```
- [ ] Chisel, Ligolo-ng, sshuttle, socat, proxychains installed

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | SSH local + remote port forwarding | 2h |
| 2 | SSH dynamic port forwarding + proxychains | 2h |
| 3 | Chisel: reverse SOCKS proxy + specific port forwarding | 2h |
| 4 | Ligolo-ng: agent/proxy setup, TUN interface routing | 2h |
| 5 | sshuttle + socat + Windows netsh portproxy | 2h |
| 6 | Multi-hop pivoting: double-hop with Chisel or Ligolo | 2h |
| 7 | Practice: THM "Wreath" network or PG multi-network machine | 3h |

### 🏋️ Exercises
- [ ] SSH local forward: access internal web server through pivot
- [ ] SSH dynamic forward + proxychains: nmap scan internal subnet
- [ ] Chisel reverse SOCKS: route crackmapexec through pivot
- [ ] Ligolo-ng: access internal subnet directly without proxychains
- [ ] sshuttle: VPN-like access to internal network
- [ ] Set up a Ligolo listener for reverse shells through the pivot
- [ ] Complete a multi-hop pivot scenario (2+ networks)

### ✅ Completion Criteria
- [ ] Can choose the right pivoting tool for each scenario
- [ ] Can set up pivots without looking at notes
- [ ] Completed at least one multi-network engagement

---

## Week 32 — Client-Side Attacks & AV Evasion

> **Section:** [19-client-side-and-evasion](19-client-side-and-evasion/README.md)

### 🎯 Goals
- Create VBA macro payloads for Office documents
- Build HTA payloads
- Write custom shellcode runners in C and C#
- Understand and bypass basic AV detection

### 📖 Reading
- [ ] Read [19-client-side-and-evasion/README.md](19-client-side-and-evasion/README.md)
- [ ] Study [payload-generation-guide.md](19-client-side-and-evasion/examples/payload-generation-guide.md)

### 🔧 Tool Setup
```bash
sudo apt install -y mingw-w64 mono-complete
which msfvenom   # should already be installed
```
- [ ] MinGW cross-compiler and Mono installed

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | VBA macros: AutoOpen, reverse shell, string splitting | 2h |
| 2 | HTA payloads + Windows Library files | 2h |
| 3 | MSFvenom: all payload formats, staged vs stageless | 2h |
| 4 | Custom shellcode runner in C (cross-compile with MinGW) | 2h |
| 5 | Custom shellcode runner in C# (compile with Mono) | 2h |
| 6 | AV evasion: AMSI bypass, sleep evasion, sandbox detection | 2h |
| 7 | Practice: Test payloads against Windows Defender on a VM | 3h |

### 🏋️ Exercises
- [ ] Create a Word macro that pops a reverse shell
- [ ] Create an HTA file that executes a PowerShell payload
- [ ] Generate 5 different payload formats with MSFvenom
- [ ] Write and cross-compile a C shellcode runner
- [ ] Write and compile a C# shellcode runner
- [ ] Test each payload against Windows Defender — note which bypass
- [ ] Implement a basic AMSI bypass before running PowerShell payload

### ✅ Completion Criteria
- [ ] Can create client-side payloads in 3+ formats
- [ ] Can write a custom shellcode runner that evades basic AV
- [ ] Understand staged vs stageless and when to use each

---

## Week 33 — Public Exploit Research & Modification

> **Section:** [20-exploit-development](20-exploit-development/README.md)

### 🎯 Goals
- Find exploits with searchsploit and GitHub
- Read and understand public exploit code
- Modify exploits: change IPs, replace shellcode, fix Python 2→3
- Cross-compile C exploits for target platforms

### 📖 Reading
- [ ] Read [20-exploit-development/README.md](20-exploit-development/README.md)
- [ ] Study [exploit-modification-checklist.md](20-exploit-development/examples/exploit-modification-checklist.md)

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | searchsploit: search, mirror, examine exploits | 2h |
| 2 | Reading exploits: identify IPs, shellcode, offsets, payloads | 2h |
| 3 | Modification: change IPs, replace shellcode, fix paths | 2h |
| 4 | Python 2→3 conversion: print, bytes, urllib | 2h |
| 5 | Cross-compilation: gcc, MinGW, Mono for different targets | 2h |
| 6 | Fixing dependencies: pip install, gems, missing headers | 2h |
| 7 | Practice: Find and modify exploit for 2 PG Practice machines | 3h |

### 🏋️ Exercises
- [ ] Use searchsploit to find exploits for 5 different services
- [ ] Copy an exploit, read it fully, annotate what each section does
- [ ] Modify IP address, port, and shellcode in a Python exploit
- [ ] Convert a Python 2 exploit to Python 3
- [ ] Cross-compile a C exploit for Windows using MinGW
- [ ] Fix missing dependencies in a Ruby/Python exploit
- [ ] Successfully exploit 2 machines using modified public exploits

### ✅ Completion Criteria
- [ ] Can find, read, and modify exploits independently
- [ ] Can convert Python 2→3 and cross-compile C exploits
- [ ] Follow the exploit modification checklist consistently

---

## Week 34 — Offensive Web Attacks (OSCP Depth)

> **Section:** [05-application-security](05-application-security/README.md) (Section 5.6) + [web-attack-techniques.md](05-application-security/examples/web-attack-techniques.md)

### 🎯 Goals
- Exploit LFI/RFI for RCE (log poisoning, PHP wrappers)
- Exploit SQL injection manually (UNION, blind, SQLi-to-RCE)
- Exploit file upload vulnerabilities (bypass all filters)
- Exploit command injection, SSTI, and SSRF

### 📖 Reading
- [ ] Read [05-application-security/README.md](05-application-security/README.md) — Section 5.6
- [ ] Study [web-attack-techniques.md](05-application-security/examples/web-attack-techniques.md)

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | LFI: path traversal, PHP wrappers, log poisoning → RCE | 2h |
| 2 | SQL injection: UNION-based, error-based manual exploitation | 2h |
| 3 | Blind SQLi: boolean + time-based + SQLi-to-RCE via INTO OUTFILE | 2h |
| 4 | File upload: extension, content-type, magic bytes bypass | 2h |
| 5 | Command injection: operators, blind detection, filter bypass | 2h |
| 6 | SSTI + SSRF: detection probes, exploitation for Jinja2/Twig | 2h |
| 7 | Practice: DVWA, Juice Shop, or PG web machines (2+) | 3h |

### 🏋️ Exercises
- [ ] Exploit LFI to read `/etc/passwd` using path traversal
- [ ] Escalate LFI to RCE via log poisoning
- [ ] Exploit UNION-based SQLi to extract database contents
- [ ] Exploit blind boolean-based SQLi (manual + SQLMap)
- [ ] Upload a web shell bypassing file extension + content-type filters
- [ ] Exploit OS command injection to get a reverse shell
- [ ] Detect and exploit SSTI in a Jinja2 template
- [ ] Root 2 PG Practice web-focused machines

### ✅ Completion Criteria
- [ ] Can exploit LFI, SQLi, file upload, and command injection manually
- [ ] Can escalate each web vuln to RCE (reverse shell)
- [ ] Know when to use SQLMap vs manual injection

---

## Week 35 — OSCP Simulation Lab 1 (Standalone Machines)

> Practice exam-like conditions: 3 standalone machines in one session.

### 🎯 Goals
- Complete 3 standalone machines (easy, medium, hard) in under 12 hours
- Practice the full methodology: recon → exploit → privesc → proof
- Write clean exam-style documentation

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | Machine 1 (Easy): Full methodology from nmap to root | 3h |
| 2 | Machine 2 (Medium): Focus on web exploitation + privesc chain | 3h |
| 3 | Machine 3 (Hard): Multi-step attack, service exploitation | 3h |
| 4 | Review all 3 machines: note where you got stuck | 2h |
| 5 | Machine 4 (Medium): Time yourself — complete under 3 hours | 3h |
| 6 | Machine 5 (Easy-Medium): Speed run, focus on efficiency | 2h |
| 7 | Documentation: write exam-quality notes for all machines | 3h |

### 🏋️ Exercises
- [ ] Root 5 standalone machines this week (mix of Linux + Windows)
- [ ] Each machine documented with: nmap scan, exploitation steps, privesc, proof
- [ ] At least 2 machines completed under 3 hours each
- [ ] All screenshots captured (ipconfig/ifconfig + whoami + proof.txt)

### ✅ Completion Criteria
- [ ] Completed 5 standalone machines
- [ ] Documentation is exam-quality (someone else could reproduce)
- [ ] Comfortable with the full attack methodology

### 📌 Recommended Machines
**Proving Grounds Practice:** Astronaut, Banzai, ClamAV, Exfiltrated, Nibbles
**HackTheBox:** Lame, Blue, Optimum, Bastard, Jeeves

---

## Week 36 — OSCP Simulation Lab 2 (AD Set)

> Practice a full Active Directory attack chain under exam conditions.

### 🎯 Goals
- Complete a 3-machine AD chain in under 12 hours
- Chain together: initial access → AD enum → lateral movement → DA
- Practice pivoting between AD machines

### 📅 Daily Plan
| Day | Focus | Time |
|-----|-------|------|
| 1 | Machine 1: Initial foothold on domain-joined machine | 3h |
| 2 | AD Enumeration: BloodHound, PowerView, CrackMapExec | 3h |
| 3 | Kerberoast / Credential attacks → lateral movement | 3h |
| 4 | Machine 2: Pivot + escalate + dump more creds | 3h |
| 5 | Machine 3 (DC): DCSync → Domain Admin | 3h |
| 6 | Full AD chain speed run (start to finish, timed) | 4h |
| 7 | Documentation: complete AD chain write-up | 3h |

### 🏋️ Exercises
- [ ] Complete a full AD chain: foothold → enum → Kerberoast → lateral → DC
- [ ] Use at least 3 different lateral movement methods during the chain
- [ ] Perform DCSync and extract all domain hashes
- [ ] Document the entire chain with screenshots and commands
- [ ] Speed run: complete the chain in under 6 hours

### ✅ Completion Criteria
- [ ] Completed at least one full AD chain end-to-end
- [ ] Can perform AD attacks from both Linux and Windows
- [ ] Documentation covers every step with proof screenshots

### 📌 Recommended Practice
**Proving Grounds Practice:** OSCP-style AD sets
**HackTheBox:** Tracks: "Active Directory 101", machines: Forest, Sauna, Cascade
**TryHackMe:** "Wreath" network, "Holo" network

---

---

## OSCP Track — Final Checklist & Portfolio

> Complete all of these before scheduling your OSCP exam.

### ✅ Technique Mastery Checklist

**Shells & Transfers**
- [ ] Can generate and catch reverse shells in 5+ languages
- [ ] Can stabilise shells and transfer files reliably

**Password Attacks**
- [ ] Can crack common hash types with Hashcat and John
- [ ] Can brute-force services with Hydra

**Linux Privilege Escalation**
- [ ] Escalated via sudo, SUID, cron, capabilities, kernel
- [ ] Can interpret LinPEAS output

**Windows Privilege Escalation**
- [ ] Escalated via services, tokens, registry, stored credentials
- [ ] Can interpret WinPEAS output

**Active Directory**
- [ ] Can enumerate with PowerView + BloodHound
- [ ] Can Kerberoast, AS-REP Roast, PtH, PtT, OPTH
- [ ] Can DCSync and create Golden Tickets
- [ ] Completed 2+ full AD chains

**Pivoting**
- [ ] Can use SSH forwards, Chisel, Ligolo-ng, sshuttle
- [ ] Completed multi-hop pivot scenario

**Client-Side & Evasion**
- [ ] Can create VBA macro + HTA payloads
- [ ] Can write custom shellcode runner that evades basic AV

**Exploit Research**
- [ ] Can find, modify, and run public exploits
- [ ] Can cross-compile and fix dependencies

**Web Attacks**
- [ ] Can exploit LFI, SQLi, file upload, command injection to RCE
- [ ] Can use SQLMap and manual techniques

### 📁 Portfolio Artifacts (OSCP Track)
- [ ] Reverse shell cheatsheet (personal notes)
- [ ] Hash cracking reference card
- [ ] Linux privesc write-up (2+ machines)
- [ ] Windows privesc write-up (2+ machines)
- [ ] Full AD chain documentation
- [ ] Pivoting lab write-up
- [ ] 10+ rooted machines documentation
- [ ] Exam-style report template tested

### 📊 Machine Count Target

| Difficulty | Linux | Windows | AD Sets |
|-----------|:-----:|:-------:|:-------:|
| Easy | 5+ | 5+ | — |
| Medium | 5+ | 5+ | — |
| Hard | 2+ | 2+ | — |
| AD Chain | — | — | 2+ |
| **Total** | **12+** | **12+** | **2+** |

> After completing this 24-week guide you will have hands-on experience that maps directly to the exam objectives of several industry-recognised certifications. Below is a curated list grouped by career stage, with details on which weeks of this course prepare you for each cert, the recognition level, and practical advice.

---

## How to Read This Guide

| Column | Meaning |
|--------|---------|
| **Recognition** | 🟢 Globally recognised & often required · 🟡 Widely respected & recommended · 🔵 Vendor-specific but highly valued |
| **Difficulty** | ⭐ Entry · ⭐⭐ Intermediate · ⭐⭐⭐ Advanced · ⭐⭐⭐⭐ Expert |
| **Weeks Covered** | Which weeks of this learning plan map to the exam domains |
| **Exam Format** | MCQ = Multiple choice · PBQ = Performance-based questions · Practical = Hands-on lab exam |

---

## Tier 1 — Entry-Level (0–1 Year Experience)

Start here. These certifications validate the foundational knowledge you built in Weeks 0–5.

### CompTIA Security+ (SY0-701)

| Detail | Info |
|--------|------|
| **Issuing Body** | CompTIA |
| **Recognition** | 🟢 Globally recognised — US DoD 8570 baseline, most requested entry cert worldwide |
| **Difficulty** | ⭐⭐ |
| **Exam Format** | 90 mins · max 90 questions · MCQ + PBQ · passing 750/900 |
| **Cost** | ~$404 USD |
| **Renewal** | Every 3 years (50 CEUs) |
| **Weeks Covered** | 0–6, 19–20 cover ~85% of exam domains |
| **Domains** | General Security Concepts · Threats, Vulnerabilities & Mitigations · Security Architecture · Security Operations · Security Program Management & Oversight |
| **Why This Course Prepares You** | CIA triad, threat modeling, network security, firewalls, IAM, vulnerability management, GRC — all practised hands-on |
| **Study Gap** | Add CompTIA-specific practice exams (Professor Messer, Jason Dion on Udemy) for question format familiarity |

### CompTIA Network+ (N10-009)

| Detail | Info |
|--------|------|
| **Issuing Body** | CompTIA |
| **Recognition** | 🟢 Globally recognised — foundational networking cert |
| **Difficulty** | ⭐⭐ |
| **Exam Format** | 90 mins · max 90 questions · MCQ + PBQ · passing 720/900 |
| **Cost** | ~$369 USD |
| **Renewal** | Every 3 years (30 CEUs) |
| **Weeks Covered** | 2–3 cover ~40% of exam content |
| **Why Consider** | If networking is a weak area, this cert fills the gap before Security+ |
| **Study Gap** | Subnetting, routing protocols, and wireless — not deeply covered in this guide |

### ISC2 Certified in Cybersecurity (CC)

| Detail | Info |
|--------|------|
| **Issuing Body** | ISC2 |
| **Recognition** | 🟢 Globally recognised — from the same body as CISSP |
| **Difficulty** | ⭐ |
| **Exam Format** | 120 mins · 100 questions · MCQ · passing 700/1000 |
| **Cost** | **Free exam + free certification** (ISC2 "One Million Certified in Cybersecurity" programme) |
| **Renewal** | Every 3 years (45 CPEs) — ISC2 annual membership $50 |
| **Weeks Covered** | 1, 4–6, 19–20 |
| **Why Consider** | Zero cost, good resume signal, and a stepping stone to CISSP |

---

## Tier 2 — Intermediate (1–3 Years Experience)

These certifications validate deeper technical skills. Pursue them after completing the full 24-week plan.

### CompTIA CySA+ (CS0-003)

| Detail | Info |
|--------|------|
| **Issuing Body** | CompTIA |
| **Recognition** | 🟢 Globally recognised — US DoD 8570 approved for CSSP Analyst |
| **Difficulty** | ⭐⭐ |
| **Exam Format** | 165 mins · max 85 questions · MCQ + PBQ · passing 750/900 |
| **Cost** | ~$404 USD |
| **Renewal** | Every 3 years (60 CEUs) |
| **Weeks Covered** | 14–19 cover ~75% of exam domains |
| **Domains** | Security Operations · Vulnerability Management · Incident Response & Management · Reporting & Communication |
| **Why This Course Prepares You** | SIEM, Sigma rules, threat hunting, IR playbooks, vulnerability scanning — all hands-on |
| **Study Gap** | Practice with CySA+-specific labs (TryHackMe CySA+ path) |

### CompTIA PenTest+ (PT0-003)

| Detail | Info |
|--------|------|
| **Issuing Body** | CompTIA |
| **Recognition** | 🟢 Globally recognised — US DoD 8570 approved |
| **Difficulty** | ⭐⭐ |
| **Exam Format** | 165 mins · max 85 questions · MCQ + PBQ · passing 750/900 |
| **Cost** | ~$404 USD |
| **Renewal** | Every 3 years (60 CEUs) |
| **Weeks Covered** | 7–8, 21 cover ~60% of exam domains |
| **Domains** | Planning & Scoping · Information Gathering · Attacks & Exploits · Reporting & Communication · Tools & Code Analysis |
| **Study Gap** | Needs more Active Directory exploitation and web app manual testing beyond Juice Shop |

### GIAC Security Essentials (GSEC)

| Detail | Info |
|--------|------|
| **Issuing Body** | GIAC (SANS) |
| **Recognition** | 🟢 Globally recognised — considered gold-standard technical cert |
| **Difficulty** | ⭐⭐ |
| **Exam Format** | 300 mins · 106–180 questions · MCQ · passing 73% |
| **Cost** | ~$979 USD (exam only) · ~$8,500+ with SANS course (SEC401) |
| **Renewal** | Every 4 years (36 CPEs) |
| **Weeks Covered** | 1–6, 14–15, 19–20 |
| **Why Consider** | If your employer funds SANS training, this is the premier technical generalist cert |

### Certified Ethical Hacker (CEH) — EC-Council

| Detail | Info |
|--------|------|
| **Issuing Body** | EC-Council |
| **Recognition** | 🟡 Widely respected — popular in Asia, Middle East, and government roles |
| **Difficulty** | ⭐⭐ |
| **Exam Format** | 240 mins · 125 questions · MCQ · passing 60–85% (variable) |
| **Cost** | ~$1,199 USD (exam voucher) |
| **Renewal** | Every 3 years (120 ECE credits) |
| **Weeks Covered** | 2–3, 7–8, 21 |
| **Study Gap** | CEH is more breadth-focused — review EC-Council's exam blueprint for enumeration, session hijacking, and cloud attack specifics |

### Microsoft SC-200: Security Operations Analyst

| Detail | Info |
|--------|------|
| **Issuing Body** | Microsoft |
| **Recognition** | 🔵 Vendor-specific — highly valued in Microsoft/Azure environments |
| **Difficulty** | ⭐⭐ |
| **Exam Format** | 120 mins · 40–60 questions · MCQ + case studies |
| **Cost** | ~$165 USD |
| **Renewal** | Annual free renewal assessment on Microsoft Learn |
| **Weeks Covered** | 14–18 (SOC, detection, IR concepts transfer well) |
| **Why Consider** | If your target environment is Azure/Microsoft 365 — maps to Sentinel, Defender XDR |

### AWS Certified Security — Specialty (SCS-C02)

| Detail | Info |
|--------|------|
| **Issuing Body** | AWS |
| **Recognition** | 🔵 Vendor-specific — the top AWS security cert, highly valued in cloud-first orgs |
| **Difficulty** | ⭐⭐⭐ |
| **Exam Format** | 170 mins · 65 questions · MCQ + multiple response · passing 750/1000 |
| **Cost** | ~$300 USD |
| **Renewal** | Every 3 years |
| **Weeks Covered** | 9–10 cover ~40% of exam domains |
| **Study Gap** | Needs deep AWS service knowledge (GuardDuty, Macie, Security Hub, KMS, WAF, Shield) — supplement with AWS Skill Builder labs |

### Certified Kubernetes Security Specialist (CKS)

| Detail | Info |
|--------|------|
| **Issuing Body** | CNCF / Linux Foundation |
| **Recognition** | 🔵 Vendor-neutral but niche — the gold standard for K8s security |
| **Difficulty** | ⭐⭐⭐ |
| **Exam Format** | 120 mins · 100% hands-on practical (live cluster) · passing 67% |
| **Cost** | ~$395 USD (includes 2 attempts + killer.sh simulator) |
| **Renewal** | Every 2 years |
| **Weeks Covered** | 11–13 cover ~70% of exam domains |
| **Prerequisite** | Must hold CKA (Certified Kubernetes Administrator) first |
| **Why This Course Prepares You** | Trivy, Kyverno, Falco, NetworkPolicies, RBAC, Pod Security — all practised hands-on |
| **Study Gap** | Supply chain signing (cosign/Notary), runtime sandboxing (gVisor), and CIS benchmarks for K8s |

---

## Tier 3 — Advanced / Specialist (3–5+ Years Experience)

These are career-defining certifications. The 24-week plan gives you the foundation; dedicated study is required.

### CISSP — Certified Information Systems Security Professional

| Detail | Info |
|--------|------|
| **Issuing Body** | ISC2 |
| **Recognition** | 🟢 **The most recognised cybersecurity certification globally** — often a hard requirement for senior/management roles |
| **Difficulty** | ⭐⭐⭐ |
| **Exam Format** | CAT format · 125–175 questions · 240 mins · passing 700/1000 |
| **Cost** | ~$749 USD + ISC2 annual membership $125 |
| **Renewal** | Every 3 years (120 CPEs — 40/year) |
| **Experience Req.** | 5 years in 2+ of 8 domains (1 year waived with relevant degree) |
| **Weeks Covered** | All 24 weeks touch on CISSP domains |
| **Domains** | Security & Risk Management · Asset Security · Security Architecture · Communication & Network Security · IAM · Security Assessment · Security Operations · Software Development Security |
| **Study Gap** | CISSP is "a mile wide and an inch deep" — needs structured study of all 8 domains with a focus on managerial perspective, not just technical |
| **Recommended Study** | Official ISC2 Study Guide (Sybex) + Destination Certification MindMap videos |

### OSCP — Offensive Security Certified Professional

| Detail | Info |
|--------|------|
| **Issuing Body** | OffSec (formerly Offensive Security) |
| **Recognition** | 🟢 **The gold standard for penetration testers** — universally respected, highly practical |
| **Difficulty** | ⭐⭐⭐⭐ |
| **Exam Format** | 23 hrs 45 mins + 24 hrs report writing · 100% practical (hack machines + write report) · passing 70/100 |
| **Cost** | ~$1,749 USD (Learn One — includes PEN-200 course + 90 days lab + 1 exam attempt) |
| **Renewal** | Does not expire |
| **Weeks Covered** | 2–3, 7–8, 21 provide the foundation |
| **Why This Course Prepares You** | nmap, Burp Suite, Metasploit, report writing — all introduced |
| **Study Gap** | Significant — OSCP requires deep exploitation skills: buffer overflows, privilege escalation, Active Directory attacks, pivoting. Budget 3–6 months of dedicated HackTheBox/TryHackMe prep |

### GIAC Certified Incident Handler (GCIH)

| Detail | Info |
|--------|------|
| **Issuing Body** | GIAC (SANS) |
| **Recognition** | 🟢 Globally recognised — premier incident handling cert |
| **Difficulty** | ⭐⭐⭐ |
| **Exam Format** | 240 mins · 106 questions · MCQ · passing 70% |
| **Cost** | ~$979 USD (exam only) · ~$8,500+ with SANS course (SEC504) |
| **Renewal** | Every 4 years (36 CPEs) |
| **Weeks Covered** | 14–18, 21–23 |
| **Why Consider** | If you're targeting SOC/IR career paths and your employer funds SANS |

### GIAC Certified Enterprise Defender (GCED)

| Detail | Info |
|--------|------|
| **Issuing Body** | GIAC (SANS) |
| **Recognition** | 🟢 Globally recognised — deep defensive security |
| **Difficulty** | ⭐⭐⭐ |
| **Exam Format** | 300 mins · 115 questions · MCQ · passing 69% |
| **Cost** | ~$979 USD (exam only) |
| **Weeks Covered** | 2–5, 14–18 |

### CISM — Certified Information Security Manager

| Detail | Info |
|--------|------|
| **Issuing Body** | ISACA |
| **Recognition** | 🟢 Globally recognised — **the top cert for security management/leadership roles** |
| **Difficulty** | ⭐⭐⭐ |
| **Exam Format** | 240 mins · 150 questions · MCQ · passing 450/800 |
| **Cost** | ~$575 USD (ISACA member) / ~$760 (non-member) |
| **Experience Req.** | 5 years in infosec management (waivers available) |
| **Renewal** | Every 3 years (120 CPEs — 20/year) + annual maintenance fee |
| **Weeks Covered** | 1, 14–15, 19–20 provide the foundation |
| **Domains** | Information Security Governance · Information Risk Management · Information Security Program · Incident Management |
| **Study Gap** | Heavy on governance, policy, and programme management — needs dedicated management-perspective study |

### CCSP — Certified Cloud Security Professional

| Detail | Info |
|--------|------|
| **Issuing Body** | ISC2 |
| **Recognition** | 🟢 Globally recognised — the leading cloud security cert |
| **Difficulty** | ⭐⭐⭐ |
| **Exam Format** | 180 mins · 150 questions · MCQ · passing 700/1000 |
| **Cost** | ~$599 USD + ISC2 annual membership $125 |
| **Experience Req.** | 5 years IT (3 in infosec, 1 in cloud) |
| **Weeks Covered** | 9–10, 11–13 |
| **Why Consider** | Cloud-first roles, pairs well with CISSP for senior positions |

---

## Tier 4 — Expert / Niche (5+ Years Experience)

These are the pinnacle certifications for specialists.

### OSEP — OffSec Experienced Penetration Tester

| Detail | Info |
|--------|------|
| **Issuing Body** | OffSec |
| **Recognition** | 🟢 Elite-level offensive cert |
| **Difficulty** | ⭐⭐⭐⭐ |
| **Exam Format** | 47 hrs 45 mins · practical · hack a multi-network environment |
| **Cost** | ~$1,749+ USD |
| **Prerequisite** | OSCP recommended |

### GIAC Security Expert (GSE)

| Detail | Info |
|--------|------|
| **Issuing Body** | GIAC (SANS) |
| **Recognition** | 🟢 **The most prestigious GIAC certification** — fewer than 300 holders worldwide |
| **Difficulty** | ⭐⭐⭐⭐ |
| **Exam Format** | Written exam + 2-day hands-on lab |
| **Cost** | ~$3,108 USD |
| **Prerequisite** | Must hold GSEC + GCIH + GCIA |

### CISA — Certified Information Systems Auditor

| Detail | Info |
|--------|------|
| **Issuing Body** | ISACA |
| **Recognition** | 🟢 Globally recognised — **the standard for IT audit professionals** |
| **Difficulty** | ⭐⭐⭐ |
| **Exam Format** | 240 mins · 150 questions · MCQ · passing 450/800 |
| **Cost** | ~$575 USD (ISACA member) / ~$760 (non-member) |
| **Experience Req.** | 5 years in IS audit, control, or security (waivers available) |
| **Weeks Covered** | 19–20 |
| **Why Consider** | If you're moving into audit, compliance, or GRC leadership |

### CRISC — Certified in Risk and Information Systems Control

| Detail | Info |
|--------|------|
| **Issuing Body** | ISACA |
| **Recognition** | 🟢 Globally recognised — **the top cert for IT risk management** |
| **Difficulty** | ⭐⭐⭐ |
| **Exam Format** | 240 mins · 150 questions · MCQ · passing 450/800 |
| **Cost** | ~$575 USD (ISACA member) / ~$760 (non-member) |
| **Experience Req.** | 3 years in IT risk management and IS control |
| **Weeks Covered** | 1, 19–20 |

---

## Recommended Certification Paths

Choose the path that matches your career goal:

### 🛡️ Path A — SOC Analyst / Blue Team

```
ISC2 CC (free) → CompTIA Security+ → CySA+ → GIAC GCIH → CISSP
          ↓
   Weeks: 0-6        All 24          14-19      14-23       All
```

### ⚔️ Path B — Penetration Tester / Red Team

```
CompTIA Security+ → PenTest+ → OSCP → OSEP
          ↓
    Weeks: 0-6        7-8,21    + 3-6 months HTB    + advanced
```

### ☁️ Path C — Cloud Security Engineer

```
CompTIA Security+ → AWS Security Specialty → CKS → CCSP
          ↓
    Weeks: 0-6          9-10 + AWS labs      11-13    9-13 + study
```

### 📋 Path D — GRC / Security Management

```
ISC2 CC → CompTIA Security+ → CISM → CISSP → CISA/CRISC
    ↓
Weeks: 0-6      All 24         19-20   All      Audit focus
```

### 🔍 Path E — Detection Engineer / Threat Hunter

```
CompTIA Security+ → CySA+ → GIAC GCIH → GIAC GCED → GSE
          ↓
    Weeks: 0-6       14-19     14-23       2-5,14-18    All
```

---

## Certification Comparison Matrix

| Certification | Issuer | Recognition | Difficulty | Hands-On Exam | Cost (Exam) | Validity | This Course Coverage |
|:-------------|:------:|:-----------:|:----------:|:-------------:|:-----------:|:--------:|:--------------------:|
| ISC2 CC | ISC2 | 🟢 | ⭐ | No | **Free** | 3 yrs | ██████░░░░ 60% |
| Security+ | CompTIA | 🟢 | ⭐⭐ | PBQ | $404 | 3 yrs | ████████░░ 85% |
| Network+ | CompTIA | 🟢 | ⭐⭐ | PBQ | $369 | 3 yrs | ████░░░░░░ 40% |
| CySA+ | CompTIA | 🟢 | ⭐⭐ | PBQ | $404 | 3 yrs | ███████░░░ 75% |
| PenTest+ | CompTIA | 🟢 | ⭐⭐ | PBQ | $404 | 3 yrs | ██████░░░░ 60% |
| CEH | EC-Council | 🟡 | ⭐⭐ | No | $1,199 | 3 yrs | █████░░░░░ 50% |
| SC-200 | Microsoft | 🔵 | ⭐⭐ | No | $165 | 1 yr | █████░░░░░ 50% |
| AWS Security | AWS | 🔵 | ⭐⭐⭐ | No | $300 | 3 yrs | ████░░░░░░ 40% |
| CKS | CNCF | 🔵 | ⭐⭐⭐ | **Practical** | $395 | 2 yrs | ███████░░░ 70% |
| GSEC | GIAC | 🟢 | ⭐⭐ | No | $979 | 4 yrs | ██████░░░░ 60% |
| GCIH | GIAC | 🟢 | ⭐⭐⭐ | No | $979 | 4 yrs | ██████░░░░ 60% |
| CISSP | ISC2 | 🟢 | ⭐⭐⭐ | No | $749 | 3 yrs | █████░░░░░ 50% |
| OSCP | OffSec | 🟢 | ⭐⭐⭐⭐ | **Practical** | $1,749 | Never | ████░░░░░░ 35% |
| CISM | ISACA | 🟢 | ⭐⭐⭐ | No | $575 | 3 yrs | ███░░░░░░░ 30% |
| CCSP | ISC2 | 🟢 | ⭐⭐⭐ | No | $599 | 3 yrs | ████░░░░░░ 40% |
| CISA | ISACA | 🟢 | ⭐⭐⭐ | No | $575 | 3 yrs | ██░░░░░░░░ 20% |
| CRISC | ISACA | 🟢 | ⭐⭐⭐ | No | $575 | 3 yrs | ██░░░░░░░░ 20% |
| OSEP | OffSec | 🟢 | ⭐⭐⭐⭐ | **Practical** | $1,749 | Never | ██░░░░░░░░ 15% |
| GSE | GIAC | 🟢 | ⭐⭐⭐⭐ | **Practical** | $3,108 | 4 yrs | ████░░░░░░ 40% |

---

## My Certification Plan

> Use this section to plan your personal certification journey. Fill in dates as you go.

| Priority | Certification | Target Date | Study Start | Exam Booked | Result |
|:--------:|:-------------|:-----------:|:-----------:|:-----------:|:------:|
| 1 | _________________ | ____/____ | ____/____ | ☐ | ☐ Pass ☐ Retry |
| 2 | _________________ | ____/____ | ____/____ | ☐ | ☐ Pass ☐ Retry |
| 3 | _________________ | ____/____ | ____/____ | ☐ | ☐ Pass ☐ Retry |
| 4 | _________________ | ____/____ | ____/____ | ☐ | ☐ Pass ☐ Retry |
| 5 | _________________ | ____/____ | ____/____ | ☐ | ☐ Pass ☐ Retry |

---

## Tips for Success


1. **Type every command.** Don't copy-paste. Muscle memory matters.
2. **Break things.** Misconfigure a firewall, deploy a vulnerable pod, skip authentication. See what happens. Then fix it.
3. **Take notes.** After each week, write a 1-paragraph summary in your own words.
4. **Save portfolio artifacts.** Screenshot dashboards, save scan results, document findings. This is interview material.
5. **Join a community.** TryHackMe, HackTheBox, and CyberDefenders Discord servers for support.
6. **Revisit earlier sections.** After Week 16, go back to Week 3 (IDS rules) — you'll understand them much deeper.
7. **Timebox.** Stuck on tool setup > 1 hour? Skip it, move on, come back later.
8. **Update this file.** Check boxes as you go. Seeing progress is motivating.

---

## Quick Links

| Resource | Link |
|----------|------|
| Main README | [README.md](README.md) |
| Lab Setup | [appendix/lab-setup.md](appendix/lab-setup.md) |
| Tools Reference | [appendix/tools-reference.md](appendix/tools-reference.md) |
| Glossary | [appendix/glossary.md](appendix/glossary.md) |
| Section 01 | [01-foundations/README.md](01-foundations/README.md) |
| Section 02 | [02-network-security/README.md](02-network-security/README.md) |
| Section 03 | [03-operating-system-security/README.md](03-operating-system-security/README.md) |
| Section 04 | [04-identity-and-access-management/README.md](04-identity-and-access-management/README.md) |
| Section 05 | [05-application-security/README.md](05-application-security/README.md) |
| Section 06 | [06-cloud-security/README.md](06-cloud-security/README.md) |
| Section 07 | [07-container-and-kubernetes-security/README.md](07-container-and-kubernetes-security/README.md) |
| Section 08 | [08-security-operations-soc/README.md](08-security-operations-soc/README.md) |
| Section 09 | [09-detection-and-response/README.md](09-detection-and-response/README.md) |
| Section 10 | [10-vulnerability-management/README.md](10-vulnerability-management/README.md) |
| Section 11 | [11-governance-risk-and-compliance/README.md](11-governance-risk-and-compliance/README.md) |
| Section 12 | [12-advanced-topics/README.md](12-advanced-topics/README.md) |
| **OSCP Track** | |
| Section 13 | [13-shells-and-post-exploitation/README.md](13-shells-and-post-exploitation/README.md) |
| Section 14 | [14-password-attacks/README.md](14-password-attacks/README.md) |
| Section 15 | [15-linux-privilege-escalation/README.md](15-linux-privilege-escalation/README.md) |
| Section 16 | [16-windows-privilege-escalation/README.md](16-windows-privilege-escalation/README.md) |
| Section 17 | [17-active-directory-attacks/README.md](17-active-directory-attacks/README.md) |
| Section 18 | [18-pivoting-and-tunneling/README.md](18-pivoting-and-tunneling/README.md) |
| Section 19 | [19-client-side-and-evasion/README.md](19-client-side-and-evasion/README.md) |
| Section 20 | [20-exploit-development/README.md](20-exploit-development/README.md) |
