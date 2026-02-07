# Example: Windows Server Security Baseline

## Purpose

Define a security baseline configuration for Windows Server 2022, covering account policies, audit policies, service hardening, and Group Policy settings aligned with CIS Benchmarks and Microsoft security guidance.

## Explanation

A security baseline is a minimum set of security configurations that every server must meet before deployment. This baseline covers the most critical settings. In enterprise environments, these would be applied via Group Policy Objects (GPOs) in Active Directory.

---

## Account Policies

### Password Policy (GPO Path: Computer Configuration → Policies → Windows Settings → Security Settings → Account Policies → Password Policy)

| Setting | Value | Rationale |
|---------|-------|-----------|
| Enforce password history | 24 passwords | Prevents password reuse cycles |
| Maximum password age | 90 days | Forces periodic rotation |
| Minimum password age | 1 day | Prevents immediate cycling through history |
| Minimum password length | 14 characters | Resists brute force and dictionary attacks |
| Password must meet complexity | Enabled | Requires uppercase, lowercase, digit, special char |
| Store passwords using reversible encryption | Disabled | Reversible encryption is equivalent to plaintext |

### Account Lockout Policy

| Setting | Value | Rationale |
|---------|-------|-----------|
| Account lockout threshold | 5 invalid attempts | Mitigates brute force |
| Account lockout duration | 30 minutes | Auto-unlock after cooldown |
| Reset account lockout counter after | 30 minutes | Window for counting failed attempts |

---

## Audit Policy Configuration

### PowerShell Commands to Enable Auditing

```powershell
# Purpose: Configure Windows audit policies for security monitoring
# These events are essential for detecting attacks and supporting forensics

# Account Logon Events
# Why: Detect brute force, credential stuffing, and unauthorized access
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable

# Logon/Logoff Events
# Why: Track who logged in, from where, and when
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Logoff" /success:enable
auditpol /set /subcategory:"Special Logon" /success:enable
auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable

# Object Access
# Why: Detect unauthorized file/registry access
auditpol /set /subcategory:"File System" /success:enable /failure:enable
auditpol /set /subcategory:"Registry" /success:enable /failure:enable
auditpol /set /subcategory:"SAM" /success:enable /failure:enable

# Privilege Use
# Why: Detect privilege escalation and abuse of admin rights
auditpol /set /subcategory:"Sensitive Privilege Use" /success:enable /failure:enable

# Process Tracking
# Why: Track process creation — essential for detecting malware and lateral movement
auditpol /set /subcategory:"Process Creation" /success:enable
auditpol /set /subcategory:"Process Termination" /success:enable

# Policy Change
# Why: Detect unauthorized changes to security settings
auditpol /set /subcategory:"Audit Policy Change" /success:enable /failure:enable
auditpol /set /subcategory:"Authentication Policy Change" /success:enable

# System Events
# Why: Track system-level security events
auditpol /set /subcategory:"Security State Change" /success:enable /failure:enable
auditpol /set /subcategory:"Security System Extension" /success:enable /failure:enable

# Enable command-line logging in process creation events
# Why: See what commands attackers run — critical for incident response
# Event ID 4688 will include the full command line
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
    /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# Enable PowerShell Script Block Logging
# Why: Log the actual PowerShell code executed — detects obfuscated attacks
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" `
    /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f

# Enable PowerShell Module Logging
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" `
    /v EnableModuleLogging /t REG_DWORD /d 1 /f
```

### Critical Windows Event IDs to Monitor

| Event ID | Source | Description | Security Relevance |
|:--------:|--------|------------|-------------------|
| 4624 | Security | Successful logon | Baseline for access tracking |
| 4625 | Security | Failed logon | Brute force detection |
| 4648 | Security | Logon with explicit credentials | Pass-the-hash, runas |
| 4672 | Security | Special privileges assigned | Admin logon detection |
| 4688 | Security | Process created (with cmd line) | Malware, lateral movement |
| 4697 | Security | Service installed | Persistence mechanism |
| 4720 | Security | User account created | Unauthorized account creation |
| 4732 | Security | Member added to security group | Privilege escalation |
| 7045 | System | Service installed | Persistence (PsExec, etc.) |
| 1102 | Security | Audit log cleared | Anti-forensics indicator |

---

## Service Hardening

### Disable Unnecessary Services

```powershell
# Purpose: Disable services that increase attack surface on servers
# Only disable services you've confirmed are not needed in your environment

# Remote Desktop Services (if not needed)
# Why: RDP is a primary lateral movement vector
# Set-Service -Name TermService -StartupType Disabled

# Print Spooler
# Why: PrintNightmare (CVE-2021-34527) and related vulnerabilities
Stop-Service -Name Spooler -Force
Set-Service -Name Spooler -StartupType Disabled

# Windows Remote Management (if not using WinRM/Ansible)
# Why: Used for lateral movement via PowerShell remoting
# Set-Service -Name WinRM -StartupType Disabled

# Xbox Services (should not be on servers)
Get-Service -Name Xbox* | Stop-Service -Force -PassThru | Set-Service -StartupType Disabled

# Bluetooth (should not be on servers)
Get-Service -Name bthserv -ErrorAction SilentlyContinue | 
    Stop-Service -Force -PassThru | Set-Service -StartupType Disabled

# Server Message Block v1 (SMBv1)
# Why: EternalBlue (WannaCry, NotPetya) exploits SMBv1
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart
```

---

## Network Hardening

```powershell
# Purpose: Harden Windows network stack

# Disable NetBIOS over TCP/IP (legacy, used in attacks)
# Why: NetBIOS name resolution enables LLMNR/NBT-NS poisoning attacks
$adapters = Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True"
foreach ($adapter in $adapters) {
    $adapter.SetTcpipNetbios(2)  # 2 = Disable
}

# Disable LLMNR (Link-Local Multicast Name Resolution)
# Why: LLMNR poisoning is a common credential theft technique (Responder tool)
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" `
    -Name EnableMulticast -Value 0

# Disable WPAD (Web Proxy Auto-Discovery)
# Why: WPAD poisoning enables MITM attacks
New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc" -Force
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc" `
    -Name Start -Value 4

# Enable Windows Firewall on all profiles
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True

# Configure Windows Firewall logging
Set-NetFirewallProfile -Profile Domain,Public,Private `
    -LogAllowed True -LogBlocked True `
    -LogFileName "%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log" `
    -LogMaxSizeKilobytes 16384

# Configure SMB signing (prevent MITM on SMB)
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
Set-SmbServerConfiguration -EnableSecuritySignature $true -Force

# Disable SMB null sessions
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" `
    -Name RestrictNullSessAccess -Value 1
```

---

## Windows Defender Configuration

```powershell
# Purpose: Configure Windows Defender for maximum protection

# Enable real-time protection
Set-MpPreference -DisableRealtimeMonitoring $false

# Enable cloud-delivered protection
Set-MpPreference -MAPSReporting Advanced

# Enable automatic sample submission
Set-MpPreference -SubmitSamplesConsent SendAllSamples

# Enable behavior monitoring
Set-MpPreference -DisableBehaviorMonitoring $false

# Enable PUA (Potentially Unwanted Application) protection
Set-MpPreference -PUAProtection Enabled

# Enable Attack Surface Reduction rules
# Block Office apps from creating executable content
Add-MpPreference -AttackSurfaceReductionRules_Ids D4F940AB-401B-4EFC-AADC-AD5F3C50688A `
    -AttackSurfaceReductionRules_Actions Enabled

# Block credential stealing from LSASS
Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 `
    -AttackSurfaceReductionRules_Actions Enabled

# Block process creation from PsExec and WMI commands
Add-MpPreference -AttackSurfaceReductionRules_Ids d1e49aac-8f56-4280-b9ba-993a6d77406c `
    -AttackSurfaceReductionRules_Actions Enabled

# Configure scan schedule (weekly full scan)
Set-MpPreference -ScanScheduleDay 1 -ScanScheduleTime 02:00:00

# Enable Controlled Folder Access (ransomware protection)
Set-MpPreference -EnableControlledFolderAccess Enabled
```

---

## Credential Protection

```powershell
# Purpose: Protect credentials from theft (Mimikatz, LSASS dumps)

# Enable Credential Guard (requires UEFI, Secure Boot)
# Why: Isolates LSASS credentials in a virtualization-based security container
# Mimikatz cannot read credentials from a Credential Guard-protected system
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" `
    /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
    /v LsaCfgFlags /t REG_DWORD /d 1 /f

# Disable WDigest authentication (stores plaintext passwords in memory)
# Why: WDigest keeps passwords in memory for legacy SSO — Mimikatz reads them
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" `
    /v UseLogonCredential /t REG_DWORD /d 0 /f

# Enable LSA protection (RunAsPPL)
# Why: Prevents non-protected processes from accessing LSASS memory
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
    /v RunAsPPL /t REG_DWORD /d 1 /f

# Restrict anonymous enumeration of SAM accounts and shares
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
    /v RestrictAnonymousSAM /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
    /v RestrictAnonymous /t REG_DWORD /d 1 /f
```

---

## Expected Outcome

After applying this baseline:

1. **Authentication hardened** — Strong password policy, lockout protection, no reversible encryption
2. **Comprehensive auditing** — All security-relevant events logged with command-line visibility
3. **Attack surface reduced** — Unnecessary services disabled, legacy protocols blocked
4. **Credential theft mitigated** — Credential Guard, LSA protection, WDigest disabled
5. **Network hardened** — LLMNR/NBT-NS disabled, SMB signing required, firewall enabled
6. **Endpoint protection active** — Defender configured with ASR rules and ransomware protection

## Common Pitfalls

- **Applying without testing** — Always test in a staging environment that mirrors production
- **Disabling services blindly** — Verify each service is truly unused before disabling
- **Ignoring event log size** — Default log sizes are too small. Increase Security log to 1GB minimum
- **No log forwarding** — Local logs can be cleared by attackers. Forward to a SIEM immediately
- **Credential Guard prerequisites** — Requires UEFI Secure Boot, TPM 2.0, and 64-bit OS
