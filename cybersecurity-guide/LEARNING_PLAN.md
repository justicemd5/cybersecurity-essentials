# Cybersecurity Essentials — Complete Learning Plan

> A week-by-week, hands-on learning plan that walks you through every section of this guide. Each section includes what to read, which tools to install, how to set them up, specific exercises to complete, and how to verify you've learned the material.

---

## Before You Start

### Time Commitment

| Track | Pace | Total Duration |
|-------|------|:--------------:|
| **Full-time learner** | ~4 hrs/day | 12–14 weeks |
| **Part-time (evenings/weekends)** | ~1.5 hrs/day | 24–28 weeks |
| **Weekend only** | ~5 hrs/weekend | 30–36 weeks |

### Baseline Setup (Do This First — Day 0)

You need a working lab environment before touching any section. Budget **3–4 hours** for this.

#### 1. Host Machine Prep

```bash
# Check virtualisation support (required)
# Linux:
egrep -c '(vmx|svm)' /proc/cpuinfo    # Should be > 0

# macOS:
sysctl -a | grep machdep.cpu.features | grep VMX
```

#### 2. Install VirtualBox + Vagrant

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install -y virtualbox virtualbox-ext-pack vagrant

# macOS
brew install --cask virtualbox vagrant

# Verify
VBoxManage --version && vagrant --version
```

#### 3. Install Docker & Docker Compose

```bash
# Ubuntu
sudo apt install -y docker.io docker-compose-v2
sudo usermod -aG docker $USER
newgrp docker

# macOS
brew install --cask docker   # Docker Desktop

# Verify
docker run hello-world
```

#### 4. Install Core CLI Tools

```bash
# Ubuntu/Debian
sudo apt install -y \
    git curl wget jq yq \
    nmap wireshark-cli tcpdump \
    net-tools dnsutils whois \
    python3 python3-pip python3-venv

# Create a Python venv for security tools
python3 -m venv ~/security-venv
source ~/security-venv/bin/activate
pip install scapy pefile yara-python requests
```

#### 5. Clone This Repository

```bash
cd ~
git clone <repo-url> cybersecurity-essentials
cd cybersecurity-essentials/cybersecurity-guide
```

#### 6. Download Kali Linux VM (for Sections 02, 05, 12)

```bash
mkdir -p ~/lab/kali && cd ~/lab/kali
vagrant init kalilinux/rolling
# Edit Vagrantfile: set memory to 4096, CPUs to 2
vagrant up
vagrant ssh
```

> **Checkpoint:** You should have Docker running, VirtualBox with a Kali VM, and the repo cloned. Everything below assumes this baseline.

---

## Section 01 — Foundations (Week 1)

### What You'll Learn
CIA triad, defense in depth, zero trust model, STRIDE threat modeling, attack surfaces, the Cyber Kill Chain.

### Tools to Install
**None** — this section is conceptual. You only need a Markdown viewer (VS Code, GitHub, or any browser with a Mermaid plugin).

```bash
# If using VS Code, install Mermaid preview
code --install-extension bierner.markdown-mermaid
```

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read the README through "Defense in Depth" | 1 hr |
| 2 | Read "Zero Trust" through "Cyber Kill Chain" | 1 hr |
| 3 | Work through `cia-triad-analysis.md` — apply CIA to a system you know | 1 hr |
| 4 | Work through `threat-model-stride.md` — do STRIDE on a personal project or side project | 1.5 hr |
| 5 | Work through `attack-surface-audit.md` + `defense-in-depth-architecture.md` | 1.5 hr |

### Exercises

1. **CIA analysis on your own app:** Pick any app you've built or use daily. Write out 3 Confidentiality risks, 3 Integrity risks, 3 Availability risks.
2. **STRIDE threat model:** Draw a data flow diagram (pen & paper is fine) for a login flow. Apply STRIDE to each trust boundary.
3. **Attack surface audit:** List every entry point for a service you maintain — APIs, admin panels, SSH, dependencies. Classify each as Low/Medium/High exposure.

### How You Know You're Done
- [ ] Can explain CIA triad with a real-world example for each pillar
- [ ] Can apply STRIDE to a simple data flow diagram
- [ ] Can draw a defense-in-depth diagram for a web application
- [ ] Can explain the difference between zero trust and perimeter security

---

## Section 02 — Network Security (Weeks 2–3)

### What You'll Learn
TCP/IP security, network segmentation, firewall rules, IDS/IPS (Snort), VPN concepts, DNS security.

### Tools to Install

```bash
# On your host or Ubuntu VM
sudo apt install -y \
    nmap \
    wireshark \
    tcpdump \
    snort \
    dnsutils \
    bind9-utils \
    iptables \
    traceroute

# If Snort isn't in repos, install from source or use Docker
docker pull linton/docker-snort
```

### Setup Steps

**1. Set up a two-VM network for testing:**

```bash
# Create an isolated internal network in VirtualBox
VBoxManage natnetwork add --netname "LabNet" --network "10.10.0.0/24" --enable

# Attach your Kali VM and an Ubuntu Server VM to this network
# Kali = 10.10.0.5 (attacker), Ubuntu = 10.10.0.10 (target)
```

**2. Install a simple web server on the target (Ubuntu VM):**

```bash
sudo apt install -y apache2
sudo systemctl start apache2
# Verify: curl http://localhost → should return HTML
```

**3. Configure Wireshark for non-root capture:**

```bash
sudo dpkg-reconfigure wireshark-common   # Select "Yes" for non-root
sudo usermod -aG wireshark $USER
newgrp wireshark
```

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read README through "Network Segmentation" | 1 hr |
| 2 | Read "Firewalls" through "DNS Security" | 1.5 hr |
| 3 | Work through `firewall-rules.conf` — apply iptables rules to your Ubuntu VM | 1.5 hr |
| 4 | Work through `network-segmentation.md` | 1 hr |
| 5 | Work through `ids-snort-rules.conf` — set up Snort on your Ubuntu VM | 2 hr |
| 6 | Work through `dns-security-config.md` | 1 hr |
| 7 | Work through `network-traffic-analysis.md` — capture and analyse traffic | 2 hr |

### Exercises

1. **Port scan your target:** From Kali, run `nmap -sV -sC 10.10.0.10` and interpret every line of output.
2. **Write firewall rules:** Using iptables, write rules to: allow SSH (22) only from 10.10.0.5, allow HTTP/HTTPS from any, drop everything else. Test with `nmap`.
3. **Capture and analyse:** Start `tcpdump -i eth0 -w capture.pcap` on the target, then browse to Apache from Kali. Open the pcap in Wireshark and trace the full TCP handshake + HTTP request.
4. **Snort detection:** Configure Snort with the rules from `ids-snort-rules.conf`. Run an nmap scan and verify Snort generates an alert.
5. **DNS query analysis:** Use `dig` and `nslookup` to query DNS. Capture with Wireshark and identify the DNS query/response packets.

### How You Know You're Done
- [ ] Can write iptables rules from scratch and test them
- [ ] Can capture traffic with tcpdump/Wireshark and explain the TCP handshake
- [ ] Can configure basic Snort rules and trigger them
- [ ] Can explain why network segmentation reduces blast radius

---

## Section 03 — Operating System Security (Weeks 4–5)

### What You'll Learn
Linux/Windows security models, user/permission management, process isolation, system hardening, audit logging.

### Tools to Install

```bash
# On Ubuntu VM
sudo apt install -y \
    auditd \
    audispd-plugins \
    apparmor-utils \
    aide \
    lynis \
    rkhunter \
    fail2ban \
    libpam-pwquality
```

For Windows exercises, you'll need a **Windows Server 2022 Evaluation VM:**
1. Download ISO from https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2022
2. Create a VM in VirtualBox (2 CPU, 4 GB RAM, 60 GB disk)
3. Install and join to the LabNet network

### Setup Steps

**1. Configure auditd:**

```bash
# The example file has a full config — apply it
sudo cp /path/to/repo/03-operating-system-security/examples/auditd-config.conf \
    /etc/audit/rules.d/custom.rules
sudo systemctl restart auditd
sudo auditctl -l   # Verify rules loaded
```

**2. Run Lynis baseline scan:**

```bash
sudo lynis audit system
# Review the output — this gives you a hardening score and suggestions
# Save output: sudo lynis audit system > ~/lynis-baseline.txt
```

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read README: Linux security model, file permissions, sudo | 1.5 hr |
| 2 | Read README: Logging, SELinux/AppArmor, Windows security model | 1.5 hr |
| 3 | Run `linux-hardening.sh` line by line (do NOT run as a script — understand each command) | 2 hr |
| 4 | Apply `auditd-config.conf` and generate + review audit events | 1.5 hr |
| 5 | Work through `windows-security-baseline.md` on your Windows VM | 2 hr |
| 6 | Run Lynis, fix the top 10 findings, re-run to see improvement | 1.5 hr |

### Exercises

1. **Permission audit:** On your Ubuntu VM, find all SUID binaries (`find / -perm -4000 2>/dev/null`). Research which are expected and which are risky.
2. **Create a restricted user:** Create a user that can only access one directory and run one command. Verify with `su - restricteduser`.
3. **auditd investigation:** Modify a watched file and then use `ausearch` and `aureport` to find the audit trail. Can you determine who, when, and what?
4. **Fail2ban setup:** Configure fail2ban for SSH. From Kali, intentionally fail 5 SSH logins and verify the ban kicks in (`sudo fail2ban-client status sshd`).
5. **Lynis hardening loop:** Run Lynis → pick 5 suggestions → apply them → re-run Lynis → verify score improved.

### How You Know You're Done
- [ ] Can explain the Linux permission model (owner/group/other, SUID/SGID/sticky)
- [ ] Can configure auditd rules and query the audit log
- [ ] Can harden a Linux box following CIS benchmark concepts
- [ ] Can explain what AppArmor/SELinux does and when to use each

---

## Section 04 — Identity & Access Management (Week 6)

### What You'll Learn
Authentication vs. authorization, MFA, SSO, OAuth2/OIDC flows, RBAC/ABAC, privilege escalation, Kerberos basics.

### Tools to Install

```bash
# Keycloak (open-source IdP) via Docker
docker run -d --name keycloak \
    -p 8080:8080 \
    -e KEYCLOAK_ADMIN=admin \
    -e KEYCLOAK_ADMIN_PASSWORD=admin \
    quay.io/keycloak/keycloak:latest start-dev

# Access at http://localhost:8080
# Admin console: http://localhost:8080/admin (admin/admin)

# JWT debugging
pip install pyjwt
# Or use https://jwt.io in browser
```

### Setup Steps

**1. Configure Keycloak realm for practice:**

1. Open http://localhost:8080/admin → login as admin/admin
2. Create a new realm called "lab"
3. Create a client called "demo-app" (Client Protocol: openid-connect, Access Type: public)
4. Create two users: "alice" (role: admin) and "bob" (role: viewer)
5. Create two roles: "admin", "viewer"
6. Assign roles to users

**2. Test the OAuth2 flow:**

```bash
# Get a token using Resource Owner Password Grant (for learning only)
curl -X POST http://localhost:8080/realms/lab/protocol/openid-connect/token \
    -d "client_id=demo-app" \
    -d "username=alice" \
    -d "password=alice123" \
    -d "grant_type=password"

# Decode the JWT
echo "<access_token>" | python3 -c "
import sys, json, base64
token = sys.stdin.read().strip().split('.')[1]
token += '=' * (4 - len(token) % 4)
print(json.dumps(json.loads(base64.urlsafe_b64decode(token)), indent=2))
"
```

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read README: AuthN/AuthZ, MFA, SSO concepts | 1 hr |
| 2 | Read README: OAuth2/OIDC flows, token types | 1.5 hr |
| 3 | Set up Keycloak, create realm/users/roles, walk through `oauth-flow.md` | 2 hr |
| 4 | Work through `rbac-policy.json` and `identity-flow-diagram.md` | 1.5 hr |
| 5 | Build a minimal OAuth2 client (Python/Node) that authenticates against Keycloak | 2 hr |

### Exercises

1. **Decode a JWT:** Get a token from Keycloak, decode it on jwt.io, and identify: issuer, audience, expiry, roles, scopes.
2. **RBAC design:** Design an RBAC model for a blog platform (roles: reader, author, editor, admin). Write out which permissions each role gets.
3. **OAuth2 flows:** Use Keycloak to walk through the Authorization Code flow with a browser (not just password grant). Observe the redirect, the code exchange, and the token.
4. **Broken access control:** In your Keycloak setup, try to access an admin endpoint with Bob's viewer token. Verify it's denied.

### How You Know You're Done
- [ ] Can explain OAuth2 Authorization Code flow step by step
- [ ] Can decode a JWT and identify all security-relevant claims
- [ ] Can design an RBAC model for a given application
- [ ] Can set up Keycloak and create a working SSO configuration

---

## Section 05 — Application Security (Weeks 7–8)

### What You'll Learn
Secure SDLC, OWASP Top 10, input validation, XSS/SQLi/SSRF, cryptography basics, secrets management, SAST/DAST.

### Tools to Install

```bash
# OWASP Juice Shop (vulnerable web app for practice)
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop

# DVWA (Damn Vulnerable Web Application)
docker run -d --name dvwa -p 8081:80 vulnerables/web-dvwa

# Burp Suite Community (DAST)
# Download from: https://portswigger.net/burp/communitydownload
# Or on Kali: already installed

# Semgrep (SAST)
pip install semgrep

# OWASP ZAP (alternative to Burp)
docker run -d --name zap -p 8082:8080 zaproxy/zap-stable zap.sh -daemon \
    -host 0.0.0.0 -port 8080
```

### Setup Steps

**1. Set up Burp Suite as a proxy:**

1. Open Burp Suite → Proxy → Options → Confirm listener on 127.0.0.1:8080
2. Configure your browser to use proxy 127.0.0.1:8080 (use FoxyProxy extension)
3. Visit http://burpsuite to download the CA cert → Install in browser trust store
4. Browse to Juice Shop → Watch requests flow through Burp

**2. Set up Juice Shop:**

```bash
# Verify Juice Shop is running
curl http://localhost:3000
# Open in browser: http://localhost:3000
# Register an account to start solving challenges
# Access the score board: http://localhost:3000/#/score-board
```

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read README: Secure SDLC, OWASP Top 10 overview | 1.5 hr |
| 2 | Read README: Input validation, cryptography, secrets | 1.5 hr |
| 3 | Work through `vulnerable-app-analysis.md` — follow along with Juice Shop | 2 hr |
| 4 | Work through `input-validation-patterns.md` — test payloads against DVWA | 2 hr |
| 5 | Work through `secure-api-example.yaml` | 1 hr |
| 6 | Run Semgrep on a project: `semgrep --config auto /path/to/your/project` | 1 hr |
| 7 | Juice Shop challenges: solve at least 10 from ⭐ and 5 from ⭐⭐ | 3 hr |

### Exercises

1. **SQL injection on DVWA:** Set DVWA security to Low. Exploit the SQLi page to extract all usernames and passwords. Then set to Medium and try again.
2. **XSS on Juice Shop:** Find and exploit 3 different XSS vulnerabilities. Document the payload, where it executes, and how to fix it.
3. **SAST scan:** Run `semgrep --config p/owasp-top-ten /path/to/any/project` on any codebase you have. Triage the results — which are true positives?
4. **Secrets audit:** Search a project for hardcoded secrets: `grep -rn "password\|secret\|api_key\|token" /path/to/project`. How would you fix each finding?
5. **API security:** Using Burp Suite, intercept an API call in Juice Shop. Modify the request (change user ID, modify price, etc.) and see if the server validates it.

### How You Know You're Done
- [ ] Can exploit SQLi and XSS on a vulnerable app and explain the fix
- [ ] Can configure and interpret a SAST scan
- [ ] Can explain OWASP Top 10 with a real example for each
- [ ] Can proxy traffic through Burp Suite and modify requests

---

## Section 06 — Cloud Security (Weeks 9–10)

### What You'll Learn
Shared responsibility model, cloud IAM, misconfigurations, cloud logging (CloudTrail, VPC Flow Logs), GuardDuty.

### Tools to Install

```bash
# AWS CLI
curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip"
unzip awscliv2.zip && sudo ./aws/install
aws --version

# Prowler (cloud security scanner)
pip install prowler

# Or via Docker
docker run -ti --rm \
    -v ~/.aws:/root/.aws \
    toniblyx/prowler

# ScoutSuite (multi-cloud auditor)
pip install scoutsuite

# Checkov (IaC scanner)
pip install checkov

# Terraform (for IaC exercises)
# Download from: https://developer.hashicorp.com/terraform/downloads
```

### Setup Steps

**1. Create an AWS Free Tier account:**

1. Go to https://aws.amazon.com/free/
2. Create account (requires credit card but won't be charged for free-tier usage)
3. **CRITICAL: Enable MFA on the root account immediately**
4. Create an IAM admin user (do NOT use root for daily work)
5. Configure CLI: `aws configure` (enter access key ID, secret key, region)

**2. Enable CloudTrail:**

```bash
# Create a trail (free for management events)
aws cloudtrail create-trail \
    --name my-lab-trail \
    --s3-bucket-name my-cloudtrail-bucket-unique-name \
    --is-multi-region-trail

aws cloudtrail start-logging --name my-lab-trail
```

**3. Run a security audit:**

```bash
# Prowler quick scan
prowler aws --severity critical high

# Checkov on Terraform files
checkov -d /path/to/terraform/files
```

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read README: Shared responsibility, cloud IAM | 1.5 hr |
| 2 | Read README: Misconfigurations, cloud logging | 1.5 hr |
| 3 | Set up AWS account, enable MFA, create IAM users, work through `aws-iam-policy.json` | 2 hr |
| 4 | Enable CloudTrail, work through `cloud-logging-architecture.md` | 1.5 hr |
| 5 | Work through `cloud-misconfig-audit.md` — run Prowler against your account | 2 hr |
| 6 | Fix the top 5 Prowler findings, re-scan to verify | 1.5 hr |

### Exercises

1. **IAM policy audit:** Create a policy that follows least privilege for an S3-only reader. Test it by trying to access EC2 with that user.
2. **Public S3 bucket:** Create a bucket, intentionally make it public, scan with Prowler, see the finding, then fix it. Understand the Block Public Access settings.
3. **CloudTrail analysis:** Make several API calls (create user, launch instance, etc.). Then search CloudTrail for those events. Can you reconstruct who did what?
4. **IaC scanning:** Write a simple Terraform file with a security group open to 0.0.0.0/0. Scan with `checkov`. Fix the finding.

### How You Know You're Done
- [ ] Can explain the shared responsibility model for IaaS vs PaaS vs SaaS
- [ ] Can write a least-privilege IAM policy
- [ ] Can run a cloud security audit and remediate findings
- [ ] Can query CloudTrail logs to investigate API activity

---

## Section 07 — Container & Kubernetes Security (Weeks 11–13)

### What You'll Learn
Container threats, image security, Dockerfile hardening, K8s RBAC, network policies, pod security standards, admission controllers, runtime security.

### Tools to Install

```bash
# Docker (already installed from Day 0)

# Minikube (local Kubernetes)
curl -LO https://storage.googleapis.com/minikube/releases/latest/minikube-linux-amd64
sudo install minikube-linux-amd64 /usr/local/bin/minikube

# kubectl
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
sudo install kubectl /usr/local/bin/kubectl

# Trivy (image scanner)
sudo apt install -y wget apt-transport-https gnupg lsb-release
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | \
    gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] \
    https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -sc) main" | \
    sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt update && sudo apt install -y trivy

# Helm (for installing Kyverno, Falco)
curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

# kube-bench (CIS Kubernetes benchmark)
docker run --rm -v /etc:/etc:ro -v /var:/var:ro \
    aquasec/kube-bench:latest run
```

### Setup Steps

**1. Start Minikube cluster:**

```bash
minikube start --cpus=2 --memory=4096 --driver=docker
kubectl cluster-info
kubectl get nodes   # Should show one node in Ready state
```

**2. Install Kyverno (admission controller):**

```bash
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo update
helm install kyverno kyverno/kyverno -n kyverno --create-namespace
kubectl get pods -n kyverno   # Wait until all pods are Running
```

**3. Install Falco (runtime security):**

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update
helm install falco falcosecurity/falco \
    --namespace falco --create-namespace \
    --set falcosidekick.enabled=true
kubectl get pods -n falco   # Wait for Running
```

**4. Scan a container image:**

```bash
# Scan a popular image
trivy image nginx:latest
trivy image python:3.11-slim
# Review: How many HIGH/CRITICAL? Which CVEs?
```

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read README: Container threat model, image security | 1.5 hr |
| 2 | Read README: K8s architecture, RBAC | 1.5 hr |
| 3 | Read README: Network policies, pod security, admission controllers | 1.5 hr |
| 4 | Set up Minikube + Trivy, scan images, work through `image-scan-report.md` | 2 hr |
| 5 | Apply `k8s-network-policy.yaml` to Minikube, test connectivity between pods | 2 hr |
| 6 | Apply `pod-security-baseline.yaml`, try to deploy a privileged pod (should be blocked) | 2 hr |
| 7 | Install Kyverno, write a policy that blocks `:latest` tags, test it | 1.5 hr |
| 8 | Install Falco, exec into a container, observe the Falco alert | 1.5 hr |

### Exercises

1. **Harden a Dockerfile:** Take a Dockerfile that runs as root with a fat base image. Rewrite it to: use a minimal base (distroless/alpine), run as non-root, use multi-stage build, set read-only filesystem.
2. **Network policy lab:** Deploy nginx, curl, and a backend. Write a NetworkPolicy that only allows nginx → backend on port 8080. Verify curl cannot reach backend directly.
3. **RBAC exercise:** Create a ServiceAccount "dev-reader" that can only list/get pods in the "dev" namespace. Verify it cannot create pods or access other namespaces.
4. **Image scanning pipeline:** Write a shell script that: pulls an image → scans with Trivy → fails if any CRITICAL CVEs found. This simulates a CI gate.
5. **Runtime detection:** With Falco running, `kubectl exec` into a pod and run `cat /etc/shadow`. Check Falco logs for the alert.

### How You Know You're Done
- [ ] Can write a hardened Dockerfile with multi-stage build and non-root user
- [ ] Can deploy and test Kubernetes NetworkPolicies
- [ ] Can configure K8s RBAC for least-privilege service accounts
- [ ] Can scan images with Trivy and interpret results
- [ ] Can explain Pod Security Standards (Privileged/Baseline/Restricted)

---

## Section 08 — Security Operations / SOC (Weeks 14–15)

### What You'll Learn
SOC models, tiers, log collection, SIEM concepts, alert triage, correlation rules, threat intelligence, SOC metrics.

### Tools to Install

```bash
# ELK Stack via Docker Compose (lightweight SIEM)
mkdir -p ~/lab/elk && cd ~/lab/elk
cat > docker-compose.yml << 'YAML'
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
volumes:
  esdata:
YAML

docker compose up -d
# Wait ~60s, then: http://localhost:5601
```

**Alternative: Wazuh (all-in-one — preferred if you have 8+ GB RAM free):**

```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.7.0
cd wazuh-docker/single-node
docker compose up -d
# Access: https://localhost:443 (admin / SecretPassword)
```

### Setup Steps

**1. Ingest sample logs into Elasticsearch:**

```bash
# Generate sample auth logs
for i in $(seq 1 50); do
    echo "{\"timestamp\":\"$(date -Iseconds)\",\"event\":\"login_failed\",\
\"src_ip\":\"192.168.1.$((RANDOM % 254 + 1))\",\
\"user\":\"admin\",\"service\":\"ssh\"}" | \
    curl -s -X POST "localhost:9200/auth-logs/_doc" \
        -H 'Content-Type: application/json' -d @-
done

# Verify
curl -s "localhost:9200/auth-logs/_count" | jq
```

**2. Create a Kibana index pattern and dashboard:**

1. Open http://localhost:5601 → Management → Stack Management → Index Patterns
2. Create pattern: `auth-logs*`
3. Go to Discover → explore the logs
4. Go to Dashboard → create a visualization for login failures by src_ip

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read README: SOC models, tiers, roles | 1 hr |
| 2 | Read README: Log collection, SIEM concepts, alert triage | 1.5 hr |
| 3 | Set up ELK stack, ingest sample logs, create dashboard | 2 hr |
| 4 | Work through `siem-correlation-rules.yaml` — translate rules to Elastic queries | 2 hr |
| 5 | Work through `soc-runbook.md` — simulate a triage walk-through | 1.5 hr |
| 6 | Practise on Splunk BOTS (https://bots.splunk.com) — Boss of the SOC v1 | 2 hr |

### Exercises

1. **Build a dashboard:** In Kibana, create a dashboard showing: failed logins over time, top source IPs, top targeted users.
2. **Write a correlation rule:** In Kibana, write a query to detect "5+ failed logins from the same IP within 5 minutes" (use date histogram aggregation).
3. **Triage simulation:** Given a SIEM alert "Brute force detected — 10 failed SSH logins from 45.33.32.156," walk through the SOC runbook: check threat intel, verify user, check if source IP is known, determine true/false positive, document decision.
4. **Log analysis challenge:** Try Splunk BOTS v1 (free) — complete at least the first 20 questions.

### How You Know You're Done
- [ ] Can deploy and configure a SIEM (ELK or Wazuh)
- [ ] Can write and tune correlation rules
- [ ] Can triage an alert following a documented runbook
- [ ] Can build a Kibana/Grafana dashboard for security monitoring

---

## Section 09 — Detection & Response (Weeks 16–18)

### What You'll Learn
MITRE ATT&CK framework, detection engineering, Sigma rules, EDR concepts, incident response lifecycle, digital forensics basics.

### Tools to Install

```bash
# Sigma CLI (convert detection rules between SIEM formats)
pip install sigma-cli
pip install pySigma-backend-elasticsearch
pip install pySigma-backend-splunk

# Chainsaw (Windows event log analysis)
# Download from https://github.com/WithSecureLabs/chainsaw/releases
wget https://github.com/WithSecureLabs/chainsaw/releases/latest/download/chainsaw_x86_64-unknown-linux-gnu.tar.gz
tar xzf chainsaw_x86_64-unknown-linux-gnu.tar.gz

# Velociraptor (DFIR)
wget https://github.com/Velocidex/velociraptor/releases/latest/download/velociraptor-v0.72.4-linux-amd64
chmod +x velociraptor-*
sudo mv velociraptor-* /usr/local/bin/velociraptor

# YARA
pip install yara-python
# Or: sudo apt install -y yara

# Volatility 3 (memory forensics)
pip install volatility3
```

### Setup Steps

**1. Download sample Sigma rules and convert them:**

```bash
# Clone the Sigma rules repository
git clone https://github.com/SigmaHQ/sigma.git ~/lab/sigma

# Convert a rule to Elastic format
sigma convert -t elasticsearch \
    ~/lab/sigma/rules/windows/process_creation/proc_creation_win_susp_powershell_enc_cmd.yml

# Convert to Splunk format
sigma convert -t splunk \
    ~/lab/sigma/rules/windows/process_creation/proc_creation_win_susp_powershell_enc_cmd.yml
```

**2. Download sample Windows event logs for practice:**

```bash
# From EVTX-ATTACK-SAMPLES (realistic attack logs)
git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git ~/lab/evtx-samples

# Analyse with Chainsaw
./chainsaw hunt ~/lab/evtx-samples/ -s ~/lab/sigma/rules/ --mapping chainsaw/mappings/sigma-event-logs-all.yml
```

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read README: MITRE ATT&CK matrix, detection engineering concepts | 1.5 hr |
| 2 | Read README: Detection-as-code, Pyramid of Pain, rule development | 1.5 hr |
| 3 | Read README: EDR, incident response lifecycle, forensics | 1.5 hr |
| 4 | Work through `detection-rules-sigma.md` — convert each Sigma rule to your SIEM format | 2 hr |
| 5 | Download EVTX samples, analyse with Chainsaw, correlate findings with ATT&CK | 2 hr |
| 6 | Work through `incident-response-playbook.md` — simulate the ransomware playbook | 2 hr |
| 7 | CyberDefenders challenge: complete one blue team challenge | 2 hr |

### Exercises

1. **ATT&CK mapping:** Pick 5 detections from the Sigma rules repo. Map each to an ATT&CK technique. Look up each technique on attack.mitre.org and read the detection guidance.
2. **Write a Sigma rule:** Write a Sigma rule to detect `certutil.exe` downloading a file (T1105). Convert it to Elastic and Splunk format.
3. **Log analysis:** Run Chainsaw on the EVTX samples. Identify: which ATT&CK techniques were used, what was the attack timeline, what evidence remains.
4. **IR tabletop:** Walk through the ransomware playbook from `incident-response-playbook.md` as if it's happening right now. At each decision point, write down what you'd actually do.
5. **CyberDefenders:** Complete "Hammered" or "AfricanFalls" challenges on https://cyberdefenders.org.

### How You Know You're Done
- [ ] Can navigate the ATT&CK matrix and map detections to techniques
- [ ] Can write, convert, and deploy Sigma detection rules
- [ ] Can walk through an IR playbook for a ransomware incident
- [ ] Can analyse Windows event logs with Chainsaw and identify attack activity

---

## Section 10 — Vulnerability Management (Week 19)

### What You'll Learn
VM lifecycle, asset inventory, CVSS scoring, EPSS, risk-based prioritisation, patch management, remediation tracking.

### Tools to Install

```bash
# OpenVAS (open-source vulnerability scanner) via Docker
docker run -d --name openvas -p 443:443 \
    -e PASSWORD="admin" \
    mikesplain/openvas

# Wait 5-10 minutes for the feed sync, then access:
# https://localhost (admin / admin)

# Alternative: Nessus Essentials (free for 16 IPs)
# Download from: https://www.tenable.com/products/nessus/nessus-essentials

# Nuclei (fast template-based scanner)
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
# Or download binary from: https://github.com/projectdiscovery/nuclei/releases

# CVSS Calculator
# Use: https://www.first.org/cvss/calculator/3.1
# Or: pip install cvss
```

### Setup Steps

**1. Run a vulnerability scan against your lab:**

```bash
# Nuclei scan against Juice Shop
nuclei -u http://localhost:3000 -severity critical,high

# Trivy scan on a running container
trivy image bkimminich/juice-shop

# If you set up OpenVAS: create a scan target pointing to your Ubuntu VM (10.10.0.10)
```

**2. Look up real CVEs:**

```bash
# Use NIST NVD API
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-6387" | jq '.vulnerabilities[0].cve.descriptions[0].value'

# Check EPSS score
curl -s "https://api.first.org/data/v1/epss?cve=CVE-2024-6387" | jq
```

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read README: VM lifecycle, asset inventory, scanning types | 1.5 hr |
| 2 | Read README: CVSS, EPSS, risk-based prioritisation, patch management | 1.5 hr |
| 3 | Run a vulnerability scan (Nuclei or OpenVAS) against your lab, review results | 2 hr |
| 4 | Work through `vulnerability-scan-report.md` — learn to interpret and prioritise | 1.5 hr |
| 5 | Work through `remediation-plan.md` — create a remediation plan for your scan results | 1.5 hr |

### Exercises

1. **CVSS scoring:** Take 3 CVEs from the scan results. Calculate the CVSS score manually using first.org/cvss/calculator. Compare to the NVD score.
2. **Risk-based prioritisation:** Given your scan results, rank findings by: CVSS × EPSS × Asset Criticality. Which top 5 would you fix first and why?
3. **Remediation plan:** For your top 5 findings, write a remediation plan with: owner, SLA, action needed, rollback plan, verification method.
4. **Patch testing:** Pick a finding on your Ubuntu VM. Research the fix. Apply it. Rescan to verify the finding is gone.

### How You Know You're Done
- [ ] Can run a vulnerability scan and interpret the output
- [ ] Can calculate and explain a CVSS score
- [ ] Can explain why EPSS + CVSS is better than CVSS alone
- [ ] Can create a risk-prioritised remediation plan

---

## Section 11 — Governance, Risk & Compliance (Week 20)

### What You'll Learn
Security governance, risk management, compliance frameworks (ISO 27001, SOC 2, NIST CSF, PCI DSS), security policies, audit prep, GDPR.

### Tools to Install

**None required** — this section is primarily conceptual and document-based. You'll create policies and risk registers rather than run tools.

```bash
# Optional: Eramba (open-source GRC platform)
# If you want a hands-on GRC tool:
docker run -d --name eramba -p 8443:443 eraborern/eramba-community
# Access: https://localhost:8443
```

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read README: Security governance, risk management lifecycle | 1.5 hr |
| 2 | Read README: Compliance frameworks comparison (ISO 27001, SOC 2, NIST CSF) | 1.5 hr |
| 3 | Read README: Policy development, audit prep, GDPR, third-party risk | 1.5 hr |
| 4 | Work through `security-policy-template.md` — customise it for a fictional company | 2 hr |
| 5 | Work through `risk-register.md` — create a risk register for your lab environment | 2 hr |

### Exercises

1. **Policy writing:** Using the template, write an Acceptable Use Policy for a 50-person startup. Include: purpose, scope, requirements, enforcement, exceptions.
2. **Risk assessment:** Identify 5 risks to your lab environment. For each: rate likelihood (1–5), impact (1–5), calculate inherent risk, list existing controls, calculate residual risk.
3. **Framework mapping:** Pick 5 controls from CIS Controls v8. Map each to the equivalent requirement in NIST CSF and ISO 27001 Annex A. Are there gaps?
4. **GDPR exercise:** A user requests data deletion. Walk through the process: verify identity, identify all data stores, execute deletion, verify, respond within 30 days.

### How You Know You're Done
- [ ] Can explain the difference between ISO 27001, SOC 2, and NIST CSF
- [ ] Can create a risk register with proper scoring
- [ ] Can write a security policy that would pass an audit review
- [ ] Can explain GDPR data subject rights

---

## Section 12 — Advanced Topics (Weeks 21–24)

### What You'll Learn
Offensive security, penetration testing, red/purple teaming, threat hunting, malware analysis, AI security, supply chain security, zero trust.

### Tools to Install

```bash
# Metasploit Framework
sudo apt install -y metasploit-framework    # Kali
# Or: curl https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb > msfinstall && chmod 755 msfinstall && ./msfinstall

# BloodHound + neo4j (AD attack path analysis)
sudo apt install -y bloodhound neo4j
# Start neo4j: sudo neo4j start
# Open BloodHound: bloodhound
# Default neo4j creds: neo4j/neo4j (change on first login)

# Ghidra (reverse engineering)
# Download from: https://ghidra-sre.org/
wget https://github.com/NationalSecurityAgency/ghidra/releases/latest/download/ghidra_11.0_PUBLIC_20231222.zip
unzip ghidra_*.zip

# Caldera (automated adversary emulation — MITRE)
git clone https://github.com/mitre/caldera.git --recursive ~/lab/caldera
cd ~/lab/caldera
pip install -r requirements.txt
python server.py --insecure --build
# Access: http://localhost:8888 (red/admin)

# Atomic Red Team (ATT&CK test library)
# On Windows (PowerShell):
# IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
# Install-AtomicRedTeam -getAtomics

# On Linux (for Linux-specific tests):
git clone https://github.com/redcanaryco/atomic-red-team.git ~/lab/atomic-red-team
```

### Setup Steps

**1. Metasploitable target (vulnerable VM):**

```bash
# Using Vagrant
mkdir -p ~/lab/metasploitable && cd ~/lab/metasploitable
vagrant init rapid7/metasploitable3-ub1404
vagrant up
# IP will be assigned — check with: vagrant ssh -c "ip addr"
```

**2. Purple team lab setup:**

```bash
# Architecture:
# Kali (attacker)  → Metasploitable (target)  → Wazuh/ELK (monitor)
#
# Run attack on Kali → check if SIEM detects it → if not, write a rule
# This is the purple team loop
```

**3. Threat hunting environment:**

```bash
# Use your existing ELK/Wazuh from Section 08
# Import sample data for hunting:
git clone https://github.com/OTRF/Security-Datasets.git ~/lab/security-datasets
# These contain realistic attack logs from simulated environments
```

### Study Plan

| Day | Activity | Time |
|:---:|----------|:----:|
| 1 | Read README: Offensive security foundations, ethical hacking principles | 1 hr |
| 2 | Read README: Pentest methodology, red team vs pentest | 1.5 hr |
| 3 | Read README: Threat hunting, malware analysis | 1.5 hr |
| 4 | Read README: AI security, supply chain security, zero trust | 1.5 hr |
| 5 | Set up Metasploit + Metasploitable, run a basic exploit | 2 hr |
| 6 | Work through `pentest-report-template.md` — understand report structure | 1.5 hr |
| 7 | Work through `threat-hunting-queries.md` — run hunts against sample data | 2 hr |
| 8 | Set up CALDERA, run an automated adversary emulation | 2 hr |
| 9 | Purple team exercise: attack → detect → improve → repeat | 3 hr |
| 10 | Static malware analysis: download a sample from MalwareBazaar, analyse in sandbox | 2 hr |
| 11 | HackTheBox or TryHackMe: complete 2 easy machines | 4 hr |

### Exercises

1. **Basic exploit:** Use Metasploit to exploit a known vulnerability on Metasploitable. Document: vulnerability, exploit used, access gained, evidence, remediation.
2. **Threat hunt:** Using the queries from `threat-hunting-queries.md`, run Hunt 1 (unusual parent-child processes) against sample data. Document your hypothesis, data examined, and findings.
3. **Purple team cycle:** From Kali, run a Kerberoasting attack. Check your SIEM — was it detected? If not, write a Sigma rule to detect it. Deploy the rule. Re-run the attack. Verify detection.
4. **Pentest report:** After your exploit exercise, write a proper finding using the format from the report template (severity, evidence, MITRE mapping, remediation).
5. **Static analysis:** Download a malware sample from https://bazaar.abuse.ch. In an isolated VM: run `file`, `strings`, compute hash, check VirusTotal. Do NOT execute it outside a sandbox.

### How You Know You're Done
- [ ] Can run a basic penetration test and write a professional report
- [ ] Can execute a threat hunt with a hypothesis and structured queries
- [ ] Can set up and run a purple team exercise
- [ ] Can perform basic static malware analysis safely
- [ ] Can explain OWASP Top 10 for LLM applications

---

## Summary Checklist

| Week | Section | Key Deliverable |
|:----:|---------|----------------|
| 1 | 01 Foundations | STRIDE threat model of a personal project |
| 2–3 | 02 Network Security | Working Snort IDS detecting port scans |
| 4–5 | 03 OS Security | Hardened Linux VM passing Lynis audit |
| 6 | 04 IAM | Keycloak with working OAuth2 flow |
| 7–8 | 05 AppSec | 15+ Juice Shop challenges solved |
| 9–10 | 06 Cloud Security | AWS account passing Prowler audit |
| 11–13 | 07 Container/K8s | Hardened K8s cluster with Trivy + Kyverno + Falco |
| 14–15 | 08 SOC Operations | Working SIEM with dashboards and correlation rules |
| 16–18 | 09 Detection & Response | 5 Sigma rules deployed and validated |
| 19 | 10 Vuln Management | Vulnerability scan with prioritised remediation plan |
| 20 | 11 GRC | Customised security policy + risk register |
| 21–24 | 12 Advanced Topics | Purple team report: attack → detect → remediate |

---

## Tips for Success

1. **Don't just read — type every command.** Muscle memory matters. Copy-pasting teaches you nothing.
2. **Break things intentionally.** Misconfigure a firewall, deploy a vulnerable pod, skip authentication. See what happens. Then fix it.
3. **Take notes.** Maintain a personal security journal. After each section, write a 1-paragraph summary in your own words.
4. **Build a portfolio.** Screenshot your work: Kibana dashboards, Trivy scan results, hardened Dockerfiles, pentest findings. This is interview material.
5. **Join a community.** Discord servers for TryHackMe, HackTheBox, and CyberDefenders are great for asking questions and getting feedback.
6. **Revisit earlier sections.** After completing Section 09 (Detection), go back to Section 02 (Network) — you'll understand the IDS rules at a much deeper level.
7. **Timebox, don't rabbit-hole.** If you're stuck on a tool setup for > 1 hour, skip it, move on, and come back later. Progress beats perfection.
