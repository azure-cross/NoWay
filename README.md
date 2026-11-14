# NoWay

Windows privilege-escalation audit.

Read-only audit. Makes **no changes**, does **not** exploit anything, and does **not** dump passwords or credential contents. Any password-like value found in a path / task argument is shown as `[REDACTED]`, never as-is.

## Disclaimer

This is a checker. It is intended to help a user check whether a normal user on a machine can escalate to administrator.

A tool is a tool — it can be used in both ways. If someone uses it as a penetration-testing tool, that is their choice and their responsibility. Only run it on a machine you own, or where you have written permission to test.

## What it does

This script does **not** decide what is malware.

It surfaces things that are hard to spot with normal eyes — a long service list, a PathName column you never read, a file hiding in System32, a service + task + GPO all pointing at the same file — and shows **why** each one is unusual, so a human can decide.

No hardcoded attacker names or paths are used for detection. Detection is by behaviour / properties: interpreter chain, arguments, signature, metadata, location vs what it does, and correlation. An attacker renaming a file does not hide it from these checks.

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
  [10] Full Scan (all checks, including GPO)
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
Path, CredentialFiles, UAC, GPO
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

## Limitations

- PowerShell 5.1 (Windows / DC) is the target.
- `Get-GPO` needs the GroupPolicy module. Without it, the GPO list step is skipped with an Info message.
- `Get-ScheduledTask` needs Windows 8 / Server 2012 or later.
- Signature checking uses `Get-AuthenticodeSignature`. Unsigned does not mean malicious, and signed does not mean safe — it is one surface signal among several.
- The script does not check logs or network traffic.
