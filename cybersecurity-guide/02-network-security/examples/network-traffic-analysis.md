# Example: Network Traffic Analysis — Suspicious Activity Investigation

## Purpose

Walk through a realistic network traffic analysis exercise using tcpdump and Wireshark, demonstrating how to identify and investigate suspicious network activity from captured packets.

## Explanation

Network traffic analysis is a core skill for SOC analysts and incident responders. This example presents three scenarios of suspicious traffic, shows the commands to capture and filter relevant packets, and explains how to interpret the findings.

---

## Scenario 1: Detecting a Port Scan

### Situation

Your IDS alerted on "possible port scan" from IP `192.168.1.50`. You need to confirm and characterize the scan.

### Capture and Analysis

```bash
# Capture traffic from the suspicious source
tcpdump -i eth0 -nn src host 192.168.1.50 -w /tmp/portscan.pcap -c 10000

# Analyze: Count unique destination ports
tshark -r /tmp/portscan.pcap -T fields -e tcp.dstport | \
    sort -un | wc -l
# Result: 1024 unique ports → confirms port scan

# Determine scan type by examining TCP flags
tshark -r /tmp/portscan.pcap -T fields \
    -e ip.src -e ip.dst -e tcp.dstport -e tcp.flags.str | head -20

# SYN scan (nmap -sS): You'll see only SYN flags [S]
# Connect scan (nmap -sT): You'll see full handshake [S], [S,A], [A]
# FIN scan (nmap -sF): You'll see only FIN flags [F]

# Find which ports responded as open (SYN-ACK)
tshark -r /tmp/portscan.pcap -T fields -e tcp.srcport \
    -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src != 192.168.1.50" | \
    sort -un
# Result: 22, 80, 443, 3306
# Finding: MySQL (3306) is open — this should not be exposed
```

### Findings

```
INCIDENT FINDING: Port Scan Detected
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Source IP:       192.168.1.50 (DHCP lease → John's workstation)
Scan Type:       TCP SYN scan (half-open)
Ports Scanned:   1-1024
Duration:        ~45 seconds
Open Ports Found: 22 (SSH), 80 (HTTP), 443 (HTTPS), 3306 (MySQL)

ASSESSMENT: 
- Internal reconnaissance activity
- MySQL port exposure is a misconfiguration requiring immediate remediation
- Investigate whether 192.168.1.50 is compromised or if user is running
  unauthorized security tools

RECOMMENDED ACTIONS:
1. Block 192.168.1.50 → 3306 immediately
2. Investigate host 192.168.1.50 for compromise indicators
3. Close MySQL port from network exposure
4. Review firewall rules for the database server
```

---

## Scenario 2: Identifying Data Exfiltration via DNS

### Situation

Your DNS logs show unusually high query volume to a single domain: `data.x7k2m.example.com`. You suspect DNS tunneling.

### Capture and Analysis

```bash
# Capture DNS traffic
tcpdump -i eth0 -nn port 53 -w /tmp/dns_exfil.pcap -c 50000

# Filter for queries to the suspicious domain
tshark -r /tmp/dns_exfil.pcap -Y "dns.qry.name contains x7k2m" \
    -T fields -e frame.time -e ip.src -e dns.qry.name | head -20

# Expected output showing encoded data in subdomains:
# 2026-02-07 10:15:01  10.0.1.50  aGVsbG8gd29ybGQ.x7k2m.example.com
# 2026-02-07 10:15:01  10.0.1.50  dGhpcyBpcyBleGZp.x7k2m.example.com
# 2026-02-07 10:15:02  10.0.1.50  bHRyYXRlZCBkYXRh.x7k2m.example.com

# The subdomain labels are base64-encoded data!
# Decode a sample:
echo "aGVsbG8gd29ybGQ" | base64 -d
# Result: "hello world"

# Count query volume (queries per minute)
tshark -r /tmp/dns_exfil.pcap -Y "dns.qry.name contains x7k2m" \
    -T fields -e frame.time | \
    awk '{print $1, $2}' | cut -d. -f1 | uniq -c
# Result: 200-500 queries per second → far exceeds normal DNS patterns

# Calculate data volume being exfiltrated
tshark -r /tmp/dns_exfil.pcap -Y "dns.qry.name contains x7k2m" \
    -T fields -e dns.qry.name | \
    awk -F. '{total += length($1)} END {print total/1024 " KB exfiltrated"}'
# Result: ~450 KB exfiltrated via DNS queries

# Identify the source host
tshark -r /tmp/dns_exfil.pcap -Y "dns.qry.name contains x7k2m" \
    -T fields -e ip.src | sort | uniq -c
# Result: All queries from 10.0.1.50
```

### Findings

```
INCIDENT FINDING: DNS Data Exfiltration
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Source Host:     10.0.1.50 (app-server-03)
Destination:     x7k2m.example.com (registered 2 days ago — suspicious)
Method:          Base64-encoded data in DNS subdomain queries
Data Volume:     ~450 KB over 15 minutes
Query Rate:      200-500 queries/second (normal: ~5-10/second)

ASSESSMENT:
- Confirmed DNS tunneling / data exfiltration
- The destination domain was registered recently (2 days ago) — 
  likely attacker-controlled
- Host 10.0.1.50 is likely compromised
- Data content needs forensic analysis after decoding

RECOMMENDED ACTIONS:
1. IMMEDIATE: Block DNS queries to x7k2m.example.com at resolver (RPZ)
2. IMMEDIATE: Isolate host 10.0.1.50 from network
3. Preserve DNS logs and PCAP for forensic analysis
4. Decode all exfiltrated data to determine what was stolen
5. Investigate initial compromise vector on 10.0.1.50
6. Check for similar patterns to other domains
```

---

## Scenario 3: Lateral Movement via SMB

### Situation

An EDR alert flagged suspicious PowerShell execution on a workstation. You want to check for lateral movement to other hosts.

### Capture and Analysis

```bash
# Capture SMB traffic from the suspected compromised host
tcpdump -i eth0 -nn src host 10.0.1.25 and dst port 445 \
    -w /tmp/lateral.pcap -c 5000

# List all hosts the compromised machine connected to via SMB
tshark -r /tmp/lateral.pcap -T fields -e ip.dst | sort -u
# Result:
# 10.0.1.10  (file-server)
# 10.0.1.11  (domain-controller)
# 10.0.1.30  (hr-workstation)
# 10.0.1.31  (finance-workstation)
# 10.0.1.32  (exec-workstation)

# Check for administrative share access (C$, ADMIN$)
tshark -r /tmp/lateral.pcap -Y "smb2.tree contains C$ or smb2.tree contains ADMIN$" \
    -T fields -e frame.time -e ip.dst -e smb2.tree
# Result:
# 10:22:15  10.0.1.30  \\10.0.1.30\C$
# 10:22:18  10.0.1.31  \\10.0.1.31\ADMIN$
# 10:22:20  10.0.1.32  \\10.0.1.32\C$

# Check for file operations (look for dropped executables or scripts)
tshark -r /tmp/lateral.pcap -Y "smb2.cmd == 5" \
    -T fields -e frame.time -e ip.dst -e smb2.filename | head -20
# smb2.cmd == 5 is CREATE (file open/create)
# Result:
# 10:22:16  10.0.1.30  Windows\Temp\update.exe
# 10:22:19  10.0.1.31  Windows\Temp\svchost.exe
# 10:22:21  10.0.1.32  Windows\Temp\update.exe

# Timeline the activity
tshark -r /tmp/lateral.pcap -T fields \
    -e frame.time -e ip.src -e ip.dst -e smb2.cmd -e smb2.filename | \
    sort -k1
```

### Findings

```
INCIDENT FINDING: Active Lateral Movement
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Source Host:     10.0.1.25 (compromised workstation)
Targets:         10.0.1.30, 10.0.1.31, 10.0.1.32 (HR, Finance, Executive)
Method:          SMB administrative share access (C$, ADMIN$)
Dropped Files:   update.exe, svchost.exe in Windows\Temp
Timeline:        All activity within 6 minutes (10:22 - 10:28)

ASSESSMENT:
- Active attacker performing lateral movement
- Using stolen domain admin credentials (admin share access requires admin rights)
- Targeting high-value hosts (HR, Finance, Executive = likely after PII/financial data)
- Dropped executables are likely malware — filenames mimic legitimate Windows processes
- This is a critical severity incident

RECOMMENDED ACTIONS:
1. IMMEDIATE: Isolate ALL affected hosts (10.0.1.25, .30, .31, .32)
2. IMMEDIATE: Reset domain admin credentials
3. IMMEDIATE: Block SMB lateral movement at firewall (workstation-to-workstation)
4. Collect memory dumps and disk images from all affected hosts
5. Hash dropped executables and check against threat intelligence
6. Determine initial access vector for 10.0.1.25
7. Check for persistence mechanisms on all affected hosts
8. Activate incident response plan — this is an active compromise
```

---

## Useful tcpdump and tshark Reference

```bash
# Capture all traffic on an interface
tcpdump -i eth0 -w capture.pcap

# Filter by host
tcpdump -i eth0 host 10.0.1.50 -w host.pcap

# Filter by port
tcpdump -i eth0 port 443 -w https.pcap

# Capture only packet headers (first 96 bytes)
tcpdump -i eth0 -s 96 -w headers.pcap

# Read pcap with tshark — show conversation statistics
tshark -r capture.pcap -q -z conv,tcp

# Show HTTP requests
tshark -r capture.pcap -Y http.request -T fields \
    -e ip.src -e http.host -e http.request.uri

# Follow a TCP stream
tshark -r capture.pcap -q -z follow,tcp,ascii,0

# Export HTTP objects (files transferred)
tshark -r capture.pcap --export-objects http,/tmp/exported_files/
```

---

## Expected Outcome

After working through these scenarios, you should be able to:

1. Capture targeted network traffic using tcpdump with appropriate filters
2. Analyze PCAP files using tshark to identify attack patterns
3. Distinguish between port scans, data exfiltration, and lateral movement
4. Write clear incident findings with actionable recommendations
5. Correlate network evidence with other data sources (DNS logs, EDR alerts)

## Key Takeaway

Network traffic doesn't lie. While attackers can delete logs and modify timestamps, network captures provide ground truth about what actually traversed the wire. The ability to read and interpret network traffic is one of the most valuable skills in cybersecurity.
