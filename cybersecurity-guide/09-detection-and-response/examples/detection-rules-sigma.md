# Sigma Detection Rules — High-Priority ATT&CK Techniques

## About Sigma

Sigma is a generic and open signature format for SIEM systems. Rules written in Sigma can be converted to Splunk SPL, Elastic EQL/KQL, Microsoft Sentinel KQL, and many other platforms using the `sigma-cli` converter.

```bash
# Install sigma-cli
pip install sigma-cli pySigma-backend-splunk pySigma-backend-elasticsearch

# Convert to Splunk
sigma convert -t splunk -p sysmon rule.yml

# Convert to Elastic
sigma convert -t elasticsearch -p ecs_windows rule.yml
```

---

## Rule 1: LSASS Memory Access — Credential Dumping (T1003.001)

```yaml
title: LSASS Memory Access by Non-System Process
id: det-2024-001
status: production
description: >
  Detects processes accessing LSASS memory, indicating credential dumping
  tools like Mimikatz, procdump, or custom dumpers.
references:
  - https://attack.mitre.org/techniques/T1003/001/
author: Detection Engineering Team
date: 2024/11/15
modified: 2024/11/15
tags:
  - attack.credential_access
  - attack.t1003.001
logsource:
  category: process_access
  product: windows
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|contains:
      - '0x1010'    # PROCESS_QUERY_LIMITED_INFORMATION + PROCESS_VM_READ
      - '0x1410'    # + PROCESS_QUERY_INFORMATION
      - '0x1438'    # + PROCESS_VM_READ + PROCESS_VM_WRITE + PROCESS_QUERY_INFORMATION
      - '0x1fffff'  # PROCESS_ALL_ACCESS
  filter_legitimate:
    SourceImage|endswith:
      - '\MsMpEng.exe'         # Windows Defender
      - '\csrss.exe'           # Client Server Runtime
      - '\wininit.exe'         # Windows Init
      - '\vmtoolsd.exe'        # VMware Tools
      - '\svchost.exe'         # Service Host
      - '\lsass.exe'           # Self-access
    SourceImage|startswith:
      - 'C:\Program Files\CrowdStrike\'
      - 'C:\Program Files\SentinelOne\'
      - 'C:\Program Files\Carbon Black\'
  condition: selection and not filter_legitimate
level: critical
falsepositives:
  - EDR/AV not in filter list (add to filter)
  - Task Manager process inspection (rare, verify)
  - Legitimate debugging (should be pre-approved)
```

---

## Rule 2: Suspicious PowerShell Execution (T1059.001)

```yaml
title: PowerShell Suspicious Command Patterns
id: det-2024-002
status: production
description: >
  Detects PowerShell commands commonly used for download cradles,
  encoded commands, AMSI bypass, and other attack patterns.
references:
  - https://attack.mitre.org/techniques/T1059/001/
author: Detection Engineering Team
date: 2024/11/15
tags:
  - attack.execution
  - attack.t1059.001
  - attack.defense_evasion
  - attack.t1027
logsource:
  category: process_creation
  product: windows
detection:
  selection_process:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  
  # Pattern 1: Encoded commands (often used to hide malicious content)
  selection_encoded:
    CommandLine|contains:
      - '-enc '
      - '-EncodedCommand'
      - '-e JAB'      # Base64-encoded variable assignment
      - '-e SQBF'     # Base64-encoded IEX
      - 'FromBase64String'
  
  # Pattern 2: Download cradles
  selection_download:
    CommandLine|contains:
      - 'Net.WebClient'
      - 'DownloadString'
      - 'DownloadFile'
      - 'Invoke-WebRequest'
      - 'iwr '
      - 'wget '
      - 'curl '
      - 'Start-BitsTransfer'
      - 'Invoke-RestMethod'
  
  # Pattern 3: AMSI / logging bypass
  selection_bypass:
    CommandLine|contains:
      - 'AmsiUtils'
      - 'amsiInitFailed'
      - 'SetValue.*DisableScriptBlockLogging'
      - 'Reflection.Assembly'
      - 'System.Management.Automation.AmsiUtils'
  
  # Pattern 4: Suspicious execution patterns
  selection_execution:
    CommandLine|contains:
      - 'Invoke-Expression'
      - 'IEX('
      - 'iex '
      - '-nop -w hidden'
      - '-WindowStyle Hidden'
      - '-ExecutionPolicy Bypass'
      - '-ep bypass'
  
  filter_legitimate:
    ParentImage|endswith:
      - '\explorer.exe'
    CommandLine|contains:
      - 'WindowsUpdate'
      - 'Microsoft\Configuration Manager'
  
  condition: selection_process and (selection_encoded or selection_download or selection_bypass or selection_execution) and not filter_legitimate
level: high
falsepositives:
  - IT admin scripts (whitelist by parent process or script hash)
  - SCCM/Intune deployment scripts
  - Chocolatey/Winget package installations
```

---

## Rule 3: Scheduled Task Creation for Persistence (T1053.005)

```yaml
title: Suspicious Scheduled Task Created
id: det-2024-003
status: production
description: >
  Detects creation of scheduled tasks via schtasks.exe or PowerShell,
  commonly used for persistence. Focuses on tasks running from
  suspicious locations or at user logon/startup.
references:
  - https://attack.mitre.org/techniques/T1053/005/
author: Detection Engineering Team
date: 2024/11/15
tags:
  - attack.persistence
  - attack.t1053.005
  - attack.privilege_escalation
logsource:
  category: process_creation
  product: windows
detection:
  # schtasks.exe creating tasks
  selection_schtasks:
    Image|endswith: '\schtasks.exe'
    CommandLine|contains: '/create'
  
  # Suspicious trigger types
  suspicious_trigger:
    CommandLine|contains:
      - '/sc onlogon'
      - '/sc onstart'
      - '/sc onidle'
      - 'ONLOGON'
      - 'ONSTART'
  
  # Suspicious execution paths
  suspicious_path:
    CommandLine|contains:
      - '\AppData\Local\Temp'
      - '\Users\Public'
      - '\ProgramData'
      - '%TEMP%'
      - '%APPDATA%'
      - 'C:\Windows\Temp'
  
  # Running scripts or encoded commands
  suspicious_action:
    CommandLine|contains:
      - 'powershell'
      - 'cmd /c'
      - 'wscript'
      - 'cscript'
      - 'mshta'
      - 'regsvr32'
      - 'rundll32'
      - '.vbs'
      - '.bat'
      - '.ps1'
  
  filter_system:
    User|contains:
      - 'SYSTEM'
      - 'NT AUTHORITY'
    ParentImage|endswith:
      - '\svchost.exe'
      - '\taskeng.exe'
  
  condition: selection_schtasks and (suspicious_trigger or suspicious_path or suspicious_action) and not filter_system
level: high
falsepositives:
  - Legitimate software installations creating scheduled tasks
  - IT automation scripts (verify and whitelist)
```

---

## Rule 4: DCSync Attack — Domain Replication Request (T1003.006)

```yaml
title: DCSync Replication Request from Non-DC
id: det-2024-004
status: production
description: >
  Detects directory replication requests (GetNCChanges) originating
  from non-Domain Controller machines, indicating a DCSync attack
  used to extract password hashes from Active Directory.
references:
  - https://attack.mitre.org/techniques/T1003/006/
author: Detection Engineering Team
date: 2024/11/15
tags:
  - attack.credential_access
  - attack.t1003.006
logsource:
  product: windows
  service: security
  definition: Requires audit policy for Directory Service Access (EventID 4662)
detection:
  selection:
    EventID: 4662
    AccessMask: '0x100'
    Properties|contains:
      - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'  # DS-Replication-Get-Changes
      - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'  # DS-Replication-Get-Changes-All
      - '89e95b76-444d-4c62-991a-0facbeda640c'  # DS-Replication-Get-Changes-In-Filtered-Set
  filter_dc:
    SubjectUserName|endswith: '$'
    # Filter known domain controllers by their computer account names
    SubjectUserName|contains:
      - 'DC01$'
      - 'DC02$'
      - 'DC03$'
  condition: selection and not filter_dc
level: critical
falsepositives:
  - Azure AD Connect sync (whitelist the specific service account)
  - Legitimate directory replication tools (rare)
```

---

## Rule 5: Living-off-the-Land Binary Execution (T1218)

```yaml
title: LOLBin Execution — Suspicious Use of Signed Binaries
id: det-2024-005
status: production
description: >
  Detects abuse of legitimate Windows binaries (LOLBins) for
  execution, download, or defense evasion. These binaries are
  signed by Microsoft and rarely flagged by antivirus.
references:
  - https://attack.mitre.org/techniques/T1218/
  - https://lolbas-project.github.io/
author: Detection Engineering Team
date: 2024/11/15
tags:
  - attack.defense_evasion
  - attack.t1218
  - attack.execution
logsource:
  category: process_creation
  product: windows
detection:
  # mshta.exe executing remote content
  selection_mshta:
    Image|endswith: '\mshta.exe'
    CommandLine|contains:
      - 'http'
      - 'javascript:'
      - 'vbscript:'
      - '.hta'
  
  # regsvr32.exe executing remote scriptlets
  selection_regsvr32:
    Image|endswith: '\regsvr32.exe'
    CommandLine|contains:
      - '/s /n /u /i:http'
      - 'scrobj.dll'
  
  # certutil.exe downloading files
  selection_certutil:
    Image|endswith: '\certutil.exe'
    CommandLine|contains:
      - '-urlcache'
      - '-verifyctl'
      - '-encode'
      - '-decode'
      - '-decodehex'
  
  # rundll32.exe with suspicious arguments
  selection_rundll32:
    Image|endswith: '\rundll32.exe'
    CommandLine|contains:
      - 'javascript:'
      - 'http'
      - ',DllRegisterServer'
      - 'shell32.dll,Control_RunDLL'
      - 'advpack.dll,LaunchINFSection'
  
  # msiexec.exe installing from URL
  selection_msiexec:
    Image|endswith: '\msiexec.exe'
    CommandLine|contains:
      - '/q'
      - 'http'
  
  condition: selection_mshta or selection_regsvr32 or selection_certutil or selection_rundll32 or selection_msiexec
level: high
falsepositives:
  - Legitimate use of certutil for certificate management
  - Legitimate MSI installations from network shares
  - Some enterprise software uses regsvr32 legitimately
```

---

## Rule 6: Kerberoasting — Service Ticket Request (T1558.003)

```yaml
title: Kerberoasting — Anomalous Service Ticket Requests
id: det-2024-006
status: production
description: >
  Detects potential Kerberoasting attacks where a user requests
  an unusually high number of Kerberos service tickets (TGS) for
  different service accounts, likely to crack them offline.
references:
  - https://attack.mitre.org/techniques/T1558/003/
author: Detection Engineering Team
date: 2024/11/15
tags:
  - attack.credential_access
  - attack.t1558.003
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType:
      - '0x17'  # RC4-HMAC (weak, preferred by attackers)
      - '0x18'  # RC4-HMAC-EXP
    Status: '0x0'  # Success
  filter_machine_accounts:
    ServiceName|endswith: '$'
  filter_known_services:
    ServiceName:
      - 'krbtgt'
      - 'kadmin/changepw'
  condition: selection and not filter_machine_accounts and not filter_known_services
  # Aggregate: alert if > 5 unique service tickets from same user in 10 min
  # (platform-specific aggregation needed)
level: high
falsepositives:
  - Vulnerability scanners that enumerate SPNs
  - Legitimate applications requesting multiple service tickets
  - Domain Admins using admin tools across many servers
```
