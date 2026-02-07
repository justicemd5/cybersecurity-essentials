# Threat Hunting Queries

> Structured threat hunts with hypotheses, data sources, queries (Splunk SPL, Elastic KQL, Microsoft Sentinel KQL), and analysis guidance.

---

## Hunt 1 — Unusual Parent-Child Process Relationships

### Hypothesis

Attackers use LOLBins (Living Off The Land Binaries) to execute malicious commands. Legitimate Windows processes have expected parent-child relationships (e.g., `explorer.exe` → `cmd.exe`). Anomalous parent-child pairs may indicate an attacker using process injection, macro execution, or exploit-based code execution.

**MITRE ATT&CK:** T1059 (Command and Scripting Interpreter), T1055 (Process Injection)

### Data Source

- Sysmon Event ID 1 (Process Creation)
- EDR telemetry

### Queries

**Splunk SPL:**

```spl
index=sysmon EventCode=1
| eval parent_child=ParentImage."→".Image
| stats count by parent_child, ParentImage, Image
| where count < 5
| lookup known_parent_child_pairs parent_child OUTPUT expected
| where isnull(expected)
| sort count
| head 50
```

**Elastic KQL:**

```kql
event.code: "1" and
(
  (process.parent.name: "winword.exe" and process.name: ("cmd.exe" or "powershell.exe" or "mshta.exe" or "wscript.exe")) or
  (process.parent.name: "excel.exe" and process.name: ("cmd.exe" or "powershell.exe")) or
  (process.parent.name: "outlook.exe" and process.name: ("powershell.exe" or "cmd.exe")) or
  (process.parent.name: "svchost.exe" and process.name: ("whoami.exe" or "net.exe" or "net1.exe")) or
  (process.parent.name: "wmiprvse.exe" and process.name: ("powershell.exe" or "cmd.exe"))
)
```

**Microsoft Sentinel KQL:**

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| extend ParentChild = strcat(InitiatingProcessFileName, " → ", FileName)
| summarize Count = count() by ParentChild, InitiatingProcessFileName, FileName
| where Count < 5
| join kind=anti (
    datatable(ParentChild: string) [
        "explorer.exe → cmd.exe",
        "explorer.exe → powershell.exe",
        "services.exe → svchost.exe",
        "svchost.exe → WerFault.exe"
    ]
) on ParentChild
| sort by Count asc
```

### Analysis Guidance

1. Investigate all Office applications spawning command-line interpreters
2. Check `svchost.exe` spawning reconnaissance tools (`whoami`, `net.exe`, `nltest`)
3. Validate `wmiprvse.exe` → `powershell.exe` chains (may indicate WMI lateral movement)
4. Cross-reference with user logon events — was the user active at the time?
5. Check command-line arguments for encoded/obfuscated content

---

## Hunt 2 — DNS Beaconing Detection

### Hypothesis

Malware C2 channels often communicate over DNS, either through DNS tunnelling or periodic beacon callbacks. These communications show statistical regularity: consistent interval between queries, low-entropy or algorithmically-generated domain names, or high volumes of DNS queries to a single domain.

**MITRE ATT&CK:** T1071.004 (Application Layer Protocol: DNS), T1568.002 (Dynamic Resolution: Domain Generation Algorithms)

### Data Source

- DNS query logs (Passive DNS, DNS server logs)
- Network connection logs (Zeek `dns.log`)

### Queries

**Splunk SPL — Beacon Interval Detection:**

```spl
index=dns sourcetype=stream:dns
| sort 0 _time
| streamstats current=f last(_time) as prev_time by src_ip, query
| eval interval=_time - prev_time
| stats count, avg(interval) as avg_interval, stdev(interval) as std_interval, 
        min(interval) as min_int, max(interval) as max_int by src_ip, query
| where count > 50 AND std_interval < 5 AND avg_interval > 10 AND avg_interval < 3600
| eval jitter_pct=round((std_interval/avg_interval)*100, 2)
| where jitter_pct < 15
| sort -count
| table src_ip, query, count, avg_interval, std_interval, jitter_pct
```

**Splunk SPL — High-entropy subdomain detection (DGA):**

```spl
index=dns sourcetype=stream:dns
| rex field=query "^(?<subdomain>[^.]+)\.(?<domain>[^.]+\.[^.]+)$"
| eval subdomain_len=len(subdomain)
| eval char_counts=mvmap(split(subdomain,""), 1)
| stats count by src_ip, domain, subdomain_len
| where subdomain_len > 20
| stats sum(count) as total_queries, dc(subdomain_len) as unique_lengths by src_ip, domain
| where total_queries > 100
| sort -total_queries
```

**Microsoft Sentinel KQL:**

```kql
DnsEvents
| where TimeGenerated > ago(24h)
| extend Domain = tostring(split(Name, ".")[-2]) 
| summarize 
    QueryCount = count(),
    UniqueSubdomains = dcount(Name),
    AvgQueryLength = avg(strlen(Name)),
    Clients = dcount(ClientIP)
    by Domain, bin(TimeGenerated, 1h)
| where QueryCount > 100 and UniqueSubdomains > 50 and AvgQueryLength > 30
| sort by QueryCount desc
```

### Analysis Guidance

1. True beacons show very low jitter (< 15%) in query intervals
2. DGA domains have high character entropy and long subdomain lengths
3. Check for TXT or NULL query types — common for DNS tunnelling
4. Compare flagged domains against threat intelligence feeds
5. Calculate data transfer volume: subdomain length × query count = approximate bytes tunnelled
6. Legitimate CDNs and cloud services may false-positive — maintain allowlist

---

## Hunt 3 — Credential Dumping Activity

### Hypothesis

Attackers who gain initial access frequently target credentials for lateral movement. Common techniques include LSASS memory access, SAM database extraction, NTDS.dit copying, and Kerberos ticket manipulation. These activities leave detectable artifacts in process monitoring and Windows Security logs.

**MITRE ATT&CK:** T1003.001 (LSASS Memory), T1003.002 (SAM), T1003.003 (NTDS), T1558.003 (Kerberoasting)

### Data Source

- Sysmon Event ID 10 (ProcessAccess), Event ID 1 (ProcessCreate)
- Windows Security Event 4688 (Process Creation), 4672 (Special Privileges)
- EDR telemetry

### Queries

**Splunk SPL — LSASS Access:**

```spl
index=sysmon EventCode=10 TargetImage="C:\\Windows\\System32\\lsass.exe"
| eval GrantedAccessHex=printf("%08x", GrantedAccess)
| where GrantedAccess IN ("0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff")
| stats count by SourceImage, SourceProcessGUID, GrantedAccessHex, Computer
| where NOT match(SourceImage, "(?i)(csrss|lsm|wmiprvse|svchost|MsMpEng|CrowdStrike|SentinelAgent)")
| sort -count
```

**Splunk SPL — NTDS.dit Shadow Copy:**

```spl
index=sysmon (EventCode=1)
  (CommandLine="*ntdsutil*" OR CommandLine="*vssadmin*shadow*" OR 
   CommandLine="*wmic*shadowcopy*" OR CommandLine="*ntds.dit*" OR
   CommandLine="*esentutl*")
| table _time, Computer, User, ParentImage, Image, CommandLine
| sort _time
```

**Elastic KQL — Kerberoasting:**

```kql
event.code: "4769" and 
winlog.event_data.TicketEncryptionType: ("0x17" or "0x18") and
winlog.event_data.ServiceName: (*$ == false) and
winlog.event_data.TicketOptions: "0x40810000"
```

**Microsoft Sentinel KQL — Credential Dumping Composite:**

```kql
// Multi-signal credential access detection
let lsass_access = DeviceProcessEvents
| where Timestamp > ago(24h)
| where FileName in~ ("procdump.exe", "procdump64.exe", "sqldumper.exe", "comsvcs.dll")
      or ProcessCommandLine has_any ("lsass", "sekurlsa", "MiniDump")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, ActionType;

let shadow_copy = DeviceProcessEvents
| where Timestamp > ago(24h)
| where ProcessCommandLine has_all ("vssadmin", "create", "shadow")
      or ProcessCommandLine has_all ("wmic", "shadowcopy", "create")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, ActionType;

let reg_dump = DeviceProcessEvents
| where Timestamp > ago(24h)
| where ProcessCommandLine has_all ("reg", "save") 
      and ProcessCommandLine has_any ("sam", "security", "system")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, ActionType;

union lsass_access, shadow_copy, reg_dump
| sort by Timestamp desc
```

### Analysis Guidance

1. Legitimate LSASS access: AV/EDR agents, WerFault.exe, Windows internal processes
2. Suspicious: procdump, comsvcs.dll, MiniDump, unknown executables accessing LSASS
3. NTDS.dit theft typically combines `vssadmin` + `copy` commands in sequence
4. Kerberoasting: look for RC4 ticket requests (encryption type 0x17) for non-machine accounts
5. Correlate with authentication logs — same user authenticating to many systems after credential dumping

---

## Hunt 4 — Lateral Movement via Remote Services

### Hypothesis

After obtaining credentials, attackers move laterally using legitimate remote management protocols: RDP, WinRM, SMB, PsExec, WMI. Detecting these requires identifying unusual patterns: first-time source-destination pairs, usage outside business hours, or anomalous account usage.

**MITRE ATT&CK:** T1021.001 (RDP), T1021.002 (SMB/Windows Admin Shares), T1021.006 (WinRM), T1047 (WMI)

### Data Source

- Windows Security Event 4624 (Logon), 4648 (Explicit Credentials)
- Sysmon Event 3 (Network Connection), Event 1 (Process Create)
- Network flow data

### Queries

**Splunk SPL — First-time RDP connections:**

```spl
index=wineventlog EventCode=4624 Logon_Type=10
| stats earliest(_time) as first_seen, latest(_time) as last_seen, 
        count by src_ip, dest, Account_Name
| where first_seen > relative_time(now(), "-24h@h")
| lookup rdp_baseline src_ip, dest OUTPUT known
| where isnull(known)
| eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S")
| sort first_seen
| table first_seen, src_ip, dest, Account_Name, count
```

**Splunk SPL — PsExec / Remote Service Installation:**

```spl
index=sysmon EventCode=1 
| where (Image LIKE "%PSEXESVC.exe" OR Image LIKE "%psexec.exe" 
         OR ParentImage LIKE "%services.exe")
| where NOT match(Image, "(?i)(svchost|spoolsv|SearchIndexer|wuauserv)")
| eval risk_score = case(
    match(Image, "PSEXESVC"), 80,
    match(CommandLine, "\\\\\\\\.*\\\\"), 70,
    1=1, 50)
| sort -risk_score
| table _time, Computer, User, ParentImage, Image, CommandLine, risk_score
```

**Microsoft Sentinel KQL — WinRM Lateral Movement:**

```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemotePort in (5985, 5986) and ActionType == "ConnectionSuccess"
| summarize 
    ConnectionCount = count(),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    UniqueDestinations = dcount(RemoteIP)
    by DeviceName, InitiatingProcessAccountName
| where UniqueDestinations > 3
| sort by UniqueDestinations desc
```

### Analysis Guidance

1. Build baselines of normal remote access patterns (who connects to what, when)
2. Flag first-time source→destination pairs for admin protocols
3. PsExec creates PSEXESVC.exe service on target — look for service installation events
4. WMI lateral movement: `wmiprvse.exe` spawning processes on remote hosts
5. Correlate with preceding credential access detections (Hunt 3)
6. Time correlation: credential dump at 02:15 → lateral movement at 02:17 = high-confidence chain

---

## Hunt 5 — Data Staging and Exfiltration

### Hypothesis

Before exfiltrating data, attackers typically stage it: compressing files, collecting documents to a central directory, or encoding data for transfer. Detecting the staging phase gives defenders an opportunity to intervene before data leaves the network.

**MITRE ATT&CK:** T1560.001 (Archive via Utility), T1074.001 (Local Data Staging), T1567 (Exfiltration Over Web Service)

### Data Source

- Sysmon Event 1 (Process Creation), Event 11 (File Create)
- Proxy/web gateway logs
- DLP alerts

### Queries

**Splunk SPL — Archive creation with sensitive paths:**

```spl
index=sysmon EventCode=1 
  (Image="*7z*" OR Image="*rar*" OR Image="*zip*" OR 
   Image="*tar*" OR Image="*WinRAR*" OR
   CommandLine="*Compress-Archive*" OR CommandLine="*makecab*")
| where match(CommandLine, "(?i)(finance|hr|confidential|secret|password|backup|database|\.pst|\.ost|\.sql|\.csv)")
| eval risk_score = case(
    match(CommandLine, "(?i)(password|secret|confidential)"), 90,
    match(CommandLine, "(?i)(\.pst|\.ost|\.sql)"), 80,
    match(CommandLine, "(?i)(finance|hr|database)"), 70,
    1=1, 50)
| table _time, Computer, User, Image, CommandLine, risk_score
| sort -risk_score
```

**Elastic KQL — Large file uploads to cloud storage:**

```kql
event.category: "web" and 
url.domain: ("drive.google.com" or "dropbox.com" or "*.sharepoint.com" or 
             "mega.nz" or "onedrive.live.com" or "file.io" or "transfer.sh") and
http.request.method: ("POST" or "PUT") and
http.request.bytes > 10000000
```

**Microsoft Sentinel KQL — Anomalous file compression activity:**

```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where FileName in~ ("7z.exe", "rar.exe", "WinRAR.exe", "zip.exe", "tar.exe")
        or ProcessCommandLine has "Compress-Archive"
        or ProcessCommandLine has "makecab"
| summarize 
    CompressionEvents = count(),
    UniqueTargetPaths = dcount(ProcessCommandLine),
    Machines = dcount(DeviceName)
    by AccountName, bin(Timestamp, 1h)
| where CompressionEvents > 5
| sort by CompressionEvents desc
```

### Analysis Guidance

1. Normal: developers archiving code, backup processes, IT admin operations
2. Suspicious: archives created from `C:\Users\*\Documents`, mail stores (`.pst`), DB dumps
3. Track file sizes of created archives and correlate with subsequent network uploads
4. Check for renamed archive tools (e.g., `7z.exe` renamed to `svchost.exe`)
5. Correlate with cloud service upload logs and proxy data
6. Staging often happens in `C:\Temp`, `C:\ProgramData`, or user profile directories

---

## Hunt 6 — Persistence Mechanisms

### Hypothesis

Attackers establish persistence to maintain access after reboots or credential changes. Common persistence mechanisms include scheduled tasks, services, registry run keys, startup folders, and WMI subscriptions. Hunting for new or modified persistence entries can reveal compromised systems.

**MITRE ATT&CK:** T1053.005 (Scheduled Task), T1543.003 (Windows Service), T1547.001 (Registry Run Keys), T1546.003 (WMI Event Subscription)

### Data Source

- Sysmon Event 12/13 (Registry), Event 1 (Process Create), Event 19/20/21 (WMI)
- Windows Security Event 4698 (Scheduled Task Created)

### Queries

**Splunk SPL — New scheduled tasks:**

```spl
index=wineventlog EventCode=4698
| spath output=TaskName input=TaskContent path=Task.RegistrationInfo.URI
| spath output=TaskAction input=TaskContent path=Task.Actions.Exec.Command
| spath output=TaskArgs input=TaskContent path=Task.Actions.Exec.Arguments
| eval full_command=TaskAction." ".TaskArgs
| where NOT match(TaskName, "(?i)(Microsoft|Google Chrome|Adobe|Windows)")
| where match(full_command, "(?i)(powershell|cmd|wscript|cscript|mshta|rundll32|regsvr32|http)")
| table _time, Computer, SubjectUserName, TaskName, full_command
| sort _time
```

**Elastic KQL — Registry Run Key modifications:**

```kql
event.code: ("12" or "13") and
registry.path: (
  "*\\CurrentVersion\\Run\\*" or
  "*\\CurrentVersion\\RunOnce\\*" or
  "*\\CurrentVersion\\RunServices\\*" or
  "*\\Winlogon\\Shell*" or
  "*\\Winlogon\\Userinit*" or
  "*\\Explorer\\Shell Folders*"
) and
not process.executable: ("C:\\Windows\\System32\\*" or "C:\\Windows\\SysWOW64\\*" or "C:\\Program Files\\*")
```

**Microsoft Sentinel KQL — WMI Event Subscriptions:**

```kql
DeviceEvents
| where Timestamp > ago(7d)
| where ActionType in ("WmiBindEventFilterToConsumer", 
                         "WmiCreateEventFilter", 
                         "WmiCreateEventConsumer")
| project Timestamp, DeviceName, ActionType, 
          AdditionalFields = parse_json(AdditionalFields)
| extend ConsumerName = tostring(AdditionalFields.Name),
         ConsumerType = tostring(AdditionalFields.Type),
         Query = tostring(AdditionalFields.Query)
| where ConsumerType == "CommandLineEventConsumer" 
        or ConsumerType == "ActiveScriptEventConsumer"
| sort by Timestamp desc
```

### Analysis Guidance

1. New scheduled tasks running PowerShell, cmd, or script engines = high priority
2. Registry Run key values pointing to temp directories, user profiles, or ProgramData = suspicious
3. WMI Event Subscriptions with `CommandLineEventConsumer` or `ActiveScriptEventConsumer` = red flag
4. Compare against known baseline of legitimate scheduled tasks and services per system role
5. Look for task or service names that mimic legitimate Windows names (typo-squatting)
6. Check the user context: SYSTEM-level persistence is more impactful than user-level
