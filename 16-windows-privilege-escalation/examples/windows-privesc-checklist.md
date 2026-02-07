# Windows Privilege Escalation Checklist

> Run through this checklist on every Windows target after getting initial access.

---

## Phase 1: Quick Wins (< 5 minutes)

- [ ] `whoami /priv` — SeImpersonate → PrintSpoofer/GodPotato
- [ ] `whoami /priv` — SeBackup → dump SAM/SYSTEM
- [ ] `cmdkey /list` — saved credentials → `runas /savecred`
- [ ] `reg query HKLM\...\Installer /v AlwaysInstallElevated` — both HKLM + HKCU set? → msi payload
- [ ] `net localgroup Administrators` — are we already admin?

## Phase 2: Services (5–10 minutes)

- [ ] `wmic service get name,pathname,startmode` — unquoted service paths?
- [ ] `accesschk.exe -uwcqv "Authenticated Users" *` — weak service permissions?
- [ ] `icacls "C:\Path\To\service.exe"` — writable service binaries?
- [ ] Check for DLL hijacking (missing DLLs in writable paths)

## Phase 3: Registry & Tasks (5 minutes)

- [ ] Check AutoRun entries — writable binary paths?
- [ ] `schtasks /query /fo LIST /v` — writable scheduled task scripts?
- [ ] Check for Unattend/Sysprep files with passwords
- [ ] `findstr /si "password" *.xml *.ini *.txt *.cfg` in key directories

## Phase 4: Credential Hunting (10 minutes)

- [ ] Check PowerShell history: `type %APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`
- [ ] Check IIS config: `type C:\inetpub\wwwroot\web.config`
- [ ] Check for KeePass databases: `dir /s /b C:\*.kdbx`
- [ ] Check browser saved passwords
- [ ] Check WiFi passwords: `netsh wlan show profile name="SSID" key=clear`

## Phase 5: Automated Scan

- [ ] Run WinPEAS: `C:\Temp\winpeas.exe`
- [ ] Run PowerUp: `Invoke-AllChecks`
- [ ] Review RED findings in WinPEAS output

---

## Token Impersonation Quick Reference

| Privilege | Tool | OS Support |
|-----------|------|-----------|
| SeImpersonate | PrintSpoofer | Win 10 / Server 2016+ |
| SeImpersonate | GodPotato | Win 8–11 / Server 2012–2022 |
| SeImpersonate | JuicyPotato | Win 7–10 / Server 2008–2016 |
| SeImpersonate | RoguePotato | Win 10 / Server 2019 |
| SeAssignPrimaryToken | Same as above | Same |
| SeBackup | reg save SAM/SYSTEM | All |

---

**← Back to [16-windows-privilege-escalation/README.md](../README.md)**
