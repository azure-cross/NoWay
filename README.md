# NoWay

Windows privilege-escalation audit.

Read-only audit. Makes **no changes**, does **not** exploit anything, and does **not** dump passwords or credential contents. Any password-like value found in a path / task argument is shown as `[REDACTED]`, never as-is.

## Disclaimer

This is a checker. It is intended to help a user check whether a normal user can escalate to admin. Only run it on a machine you own, or where you have permission to test.

## What it does

This script does **not** decide what is malware.

It surfaces things that are hard to spot with normal eyes — a long service list, a PathName column you never read, a file hiding in System32, a service + task + GPO all pointing at the same file — and shows **why** each one is unusual, so a human can decide.

Detection is by behaviour / properties: interpreter chain, arguments, signature, metadata, location vs what it does, and correlation. An attacker renaming a file does not hide it from these checks.

## Files

- `NoWay.ps1` — the audit script
- `README.md` — this file
- `LICENSE` — MIT licence

## How to use it

Run in PowerShell on Windows.

### Menu — easiest, no arguments needed

```powershell
.\NoWay.ps1
```

Type a number:

```
  [1] User & Groups
  [2] Privileges (whoami /priv)
  [3] Services
  [4] Scheduled Tasks
  [5] Registry
  [6] PATH Folders
  [7] Credential Files (unattend / sysprep)
  [8] UAC
  [9] GPO / Persistence
  [10] DLL Hijacking
  [11] Full Scan
  [12] Host Discovery (standalone only)
  [13] Port Scan (standalone only)
  [14] Credential Search (standalone only)
  [0] Exit
```

### No menu — run once and exit

```powershell
.\NoWay.ps1 -Full
.\NoWay.ps1 -Full -Format Json -Output .\audit.json
.\NoWay.ps1 -Checks Services, GPO -Detailed
.\NoWay.ps1 -Help
```

For the full argument guide, with plain-English explanations and examples for every argument, run `.\NoWay.ps1 -Help` or `Get-Help .\NoWay.ps1 -Full`.

Check names for `-Checks`, exact spellings, no quotes:

```
User, Privileges, Services, ScheduledTasks, Registry,
Path, CredentialFiles, UAC, GPO, DLLHijacking,
HostDiscovery, PortScan, CredentialSearch
```

Note: `ScheduledTasks` is one word, no space.

## How to read the results

Each finding has Risk, Exploitable, Check, Finding, Detail, and Fix.

| Risk | Exploitable | Meaning |
|---|---|---|
| High | Yes | A non-admin user can use this to escalate |
| Medium | AlreadyAdmin | User is already admin, still fix it, but it is not an escalation |
| Medium | No | Surfaced for review, not claimed as exploitable / malware |
| Low | No | Check passed |
| Info | No / Unknown | Informational, or a check could not run |

**Surface only:** a Medium / No finding is not a verdict. It means "look at this, here is why it is unusual". You decide if it is legit admin automation or not.

Flagging is based on the **current user**, not on a generic severity. Use `-Detailed` to see the full Detail / Fix for every finding.

## Check 10 — DLL Hijacking

For programs that run as SYSTEM / Admin / Highest, this check looks at the folders Windows searches for DLLs, in order: the program's own folder, then System32, then Windows, then PATH folders.

If a program folder, or a DLL in it, can be written to by the current low-priv user, it is flagged **High / Yes**. Writable DLLs in an already-writable folder are grouped into one finding per folder, not listed one by one. A DLL that is not writable is not flagged, even if its signature or version is weak. Registry Run entries are **Medium / No**, not High — they run as the logon user, not SYSTEM.

## Check 12 — Host Discovery

Standalone only, never part of Full Scan. It lists the private networks on this machine (you pick one if there are two), shows the derived subnet, and only scans after you type the subnet exactly. Discovery is a ping sweep + ARP, nmap if installed. The output is a plain list of live hosts — hosts alone do not say much, so it has no Risk, no Exploitable, and no summary counts. No port scan is done here; use Check 13 for that. It only scans private ranges (10/8, 172.16/12, 192.168/16).

## Check 13 — Port Scan

Standalone only, never part of Full Scan. You enter a target — one private IP (e.g. 192.168.1.5) or a subnet (e.g. 192.168.1.0/24) — and the ports as a comma-separated list (e.g. 22,80,443), "all" for ports 1-65535, or press Enter for the default 14 ports (21, 22, 23, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080). Every port you enter must be a number from 1 to 65535; anything else is rejected and you are asked again. The check is TCP connect only, no banner grab, no login, no UDP. The output is a plain list of what was open.

## Check 14 — Credential Search

Standalone only, never part of Full Scan. It walks the known places credentials and secrets live on a Windows machine, so you do not miss an area: credential files and stores (Unattend / Sysprep, SSH private keys, cloud CLI credentials, KeePass databases, WinSCP / FileZilla / mRemoteNG configs — existence and permissions only, never contents), a scoped content scan (user profile, `%ProgramData%`, `C:\inetpub`, plus any extra folder given with `-ScanRoot`; any text file, detected by content with no extension list, so .py and .js are caught too; .man files (Windows manifests) are skipped; only credential assignments like `password = "..."` match, a bare mention of the word does not; files over 1 MB skipped, 120-second cap with an Info finding for what was not scanned), registry and Windows stores (AutoLogon DefaultPassword existence only, PuTTY / WinSCP sessions, `cmdkey` target names, saved RDP servers, Wi-Fi profile names, RunMRU / TypedPaths / TypedURLs entry names with credential-looking values shown as `[REDACTED]`, GPP cpassword files in SYSVOL), and install / server leftovers (IIS `applicationHost.config`, Panther folder). It also lists the files in Desktop, Downloads, Documents, the user home folder and Public as a plain tree, so you can review them yourself — the tool does not decide which of these files are secrets.

A finding reports the file, the line number and the keyword matched — never the line content, never a secret value. Nothing is decrypted. Check 14 findings carry no Risk / Exploitable grade — the results are shown as-is, for a human to judge.

## Check 15 — Version Inventory

Standalone only, never part of Full Scan. It lists the Windows version and build, the PowerShell version, and every installed program with its version, publisher and install date (from the registry Uninstall keys, 64-bit, 32-bit and per-user; Windows updates / hotfixes and hidden system components are skipped, and the same program listed twice is shown once). The list is printed to the console and kept in the finding Detail, so it can be copied into an AI or a CVE database to check each version for known vulnerabilities. The tool does not decide a version is vulnerable — a version number alone does not prove a program is exploitable. Check 15 findings carry no Risk / Exploitable grade, like Check 14.

## Limitations

- PowerShell 5.1 (Windows / DC) is the target.
- `Get-GPO` needs the GroupPolicy module. Without it, the GPO list step is skipped with an Info message.
- `Get-ScheduledTask` needs Windows 8 / Server 2012 or later.
- Signature checking uses `Get-AuthenticodeSignature`. Unsigned does not mean malicious, and signed does not mean safe — it is one surface signal among several.
- The script does not check logs. Checks 12 and 13 are the only network checks, and they are never part of Full Scan. Checks 14 and 15 are also standalone only, never part of Full Scan. Check 12 only lists live hosts; Check 13 checks the ports you enter (or the default 14), or all TCP ports 1-65535 if you type "all" — UDP is never checked.
- Check 14 cannot find a secret that has no signal.
