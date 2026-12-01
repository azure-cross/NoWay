<#
.SYNOPSIS
    NoWay - Windows privilege-escalation audit.
.DESCRIPTION
    Local checks are read-only and make NO changes. Checks 12 and 13 are
    standalone exceptions that send traffic, only after the user confirms
    a private target: 12 sends ping traffic for host discovery, 13 sends
    TCP connect traffic for a port scan. The script does NOT
    exploit anything or dump passwords or credential contents. Any password-like value
    found in a path / task argument is shown as [REDACTED], never as-is.

    Disclaimer: this is a checker. It is intended to help a user check
    whether a normal user can escalate to admin. Only run it on a
    machine you own, or where you have permission to test.

    v2 adds, on top of the original 1-8 checks:
      9   GPO / Persistence  - GPO list, SYSVOL ScheduledTasks, GPO backup /
                               manifest link, payload size + hash in SYSVOL
                               vs System32, and a correlation view
      10  DLL Hijacking      - for programs that run as SYSTEM / Admin /
                               Highest: is the program folder, or a DLL
                               in it, writable by the current user, so
                               a file with the same name could be
                               planted or replaced and loaded as
                               SYSTEM / Admin next run.
                               Unquoted service paths are resolved by
                               longest existing .exe prefix, and
                               writable DLLs in an already-writable
                               folder are grouped into one finding.
      12  Host Discovery     - standalone only, never part of Full Scan.
                               Shows the private subnet and only scans
                               after you type the subnet exactly. Ping
                               sweep + ARP, nmap if installed. Lists
                               live hosts, no port scan.
      13  Port Scan          - standalone only, never part of Full Scan.
                               You enter a target (one private IP or a
                               subnet) and the ports as a comma-separated
                               list, or press Enter for the default
                               14 ports. TCP connect only, no banner
                               grab or login.
      14  Credential Search  - standalone only, never part of Full Scan.
                               Walks the known places credentials and
                               secrets live: credential files and
                               stores, a scoped keyword scan of configs
                               and scripts, registry / Windows stores,
                               install and server leftovers. Reports
                               file, line number and keyword matched -
                               never the line content, never a secret
                               value. Graded by who can read it.
      Full Scan progress     - each check prints "[n] Name..." then
                               "[n] Name done" as it runs, so a long
                               scan does not look hung. Write-Host
                               only, suppressed for Json / Csv output.
      Services (3) upgraded  - full PathName shown, interpreter chain,
                               Bypass / Hidden / script-file flags,
                               file signature + version surface
      Scheduled Tasks (4) upgraded - full Command + Arguments shown,
                               RunAs / RunLevel / Hidden, interpreter /
                               Bypass / copy flags, file surface
      File surface helper    - signed? publisher? company / version?
                               created after Windows install?  Used for
                               files hiding in a legitimate folder.
      Correlation view       - same file in Service + Task + GPO, listed
                               once with all three links

    This script does NOT decide what is malware. It surfaces things that
    are hard to spot with normal eyes - a long service list, a PathName
    column you never read, a file hiding in System32, a service + task +
    GPO all pointing at the same file - and shows WHY each one is
    unusual, so a human can decide.

    Detection is by
    behaviour / properties: interpreter chain, arguments, signature,
    metadata, location vs what it does, and correlation. An attacker
    renaming a file does not hide it from these checks.

    HOW TO RUN IT - menu (easiest, no arguments needed):
        .\NoWay.ps1
        .\NoWay.ps1 -Help

    Menu:
        1  User & Groups
        2  Privileges
        3  Services
        4  Scheduled Tasks
        5  Registry
        6  PATH Folders
        7  Credential Files
        8  UAC
        9  GPO / Persistence
        10 DLL Hijacking
        11 Full Scan
        12 Host Discovery (standalone only)
        13 Port Scan (standalone only)
        14 Credential Search (standalone only)
        0  Exit

    HOW TO RUN IT - non-interactive (no menu, for scripts / one run):
    Each argument below is explained in plain words, with an example.
    You do not need to guess the format - copy an example and change
    only the check names or the file name.

        -Full
            A switch. No value after it. Just type -Full.
            Means: run ALL checks, 1-9 plus DLL Hijacking.
            Example:  .\NoWay.ps1 -Full

        -Checks <list>
            A list of check names, separated by commas, no quotes.
            Use the exact names below, spelled exactly like this:
              User, Privileges, Services, ScheduledTasks, Registry,
              Path, CredentialFiles, UAC, GPO, DLLHijacking,
              HostDiscovery, PortScan, CredentialSearch
            HostDiscovery and PortScan are separate and send traffic;
            Credential Search is standalone only. None of the three
            is part of Full Scan.
            Note: it is "ScheduledTasks" as one word, no space.
            Example - one check:
              .\NoWay.ps1 -Checks Services
            Example - two checks:
              .\NoWay.ps1 -Checks Services, GPO
            Example - three checks:
              .\NoWay.ps1 -Checks Services, ScheduledTasks, GPO

        -Detailed
            A switch. No value after it. Just type -Detailed.
            Means: show the full Detail / Fix for every finding,
            not just the short table.
            Example:  .\NoWay.ps1 -Checks GPO -Detailed

        -Format <word>
            One word, no quotes. Allowed words are:
              Table   - show results on screen as a table (default)
              Csv     - save results as a CSV file (needs -Output)
              Json    - save results as a JSON file (needs -Output)
            Example:  .\NoWay.ps1 -Full -Format Json -Output .\audit.json

        -Output <file path>
            A file path, where to save the results.
            Use .\name.json for JSON, or .\name.csv for CSV.
            If you use -Format Json, use a .json file.
            If you use -Format Csv, use a .csv file.
            Example:  .\NoWay.ps1 -Full -Format Csv -Output .\audit.csv

        -Help
            A switch. No value after it. Just type -Help.
            Means: show this usage guide and exit, run nothing.
            Example:  .\NoWay.ps1 -Help
            You can also run:  Get-Help .\NoWay.ps1 -Full

    The table flags each finding against the CURRENT user:
        Risk = High    + Exploitable = Yes         -> a non-admin user can
                                                       use this to escalate
        Risk = Medium  + Exploitable = AlreadyAdmin -> user is already admin,
                                                       still fix it, but it
                                                       is not an escalation
        Risk = Low     + Exploitable = No           -> check passed
        Risk = Medium  + Exploitable = No           -> surfaced for review,
                                                       not claimed as
                                                       exploitable / malware
        The Network checks (12 Host Discovery and 13 Port Scan) are the
        exception: they report other hosts, so Exploitable shows as n/a
        (the local escalation question does not apply), and a host with
        no listed ports open shows as Info, not a risk.
.EXAMPLE
    .\NoWay.ps1
    Show the menu, pick a number.
.EXAMPLE
    .\NoWay.ps1 -Full
    Run all checks once, no menu.
.EXAMPLE
    .\NoWay.ps1 -Checks Services, GPO
    Run only Services and GPO, no menu. Note the comma, no quotes.
.EXAMPLE
    .\NoWay.ps1 -Checks GPO -Detailed
    Run only GPO, and show full detail for every finding.
.EXAMPLE
    .\NoWay.ps1 -Checks DLLHijacking -Detailed
    Run only the DLL Hijacking check, and show full detail.
.EXAMPLE
    .\NoWay.ps1 -Full -Format Json -Output .\audit.json
    Run all checks, save the results as JSON in audit.json in the
    current folder.
.NOTES
    Run in PowerShell on Windows. Some checks show more detail as
    Administrator, but admin is not required. GPO / SYSVOL checks show
    most detail on a Domain Controller, or on a domain-joined machine
    with the GroupPolicy module available. If a command, module, log or
    file does not exist, the check says so instead of failing silently.
#>

[CmdletBinding()]
param(
    [switch]$Full,
    [ValidateSet('User', 'Privileges', 'Services', 'ScheduledTasks', 'Registry', 'Path', 'CredentialFiles', 'UAC', 'GPO', 'DLLHijacking', 'HostDiscovery', 'PortScan', 'CredentialSearch', 'VersionInventory')]
    [string[]]$Checks,
    [switch]$Menu,
    [switch]$Detailed,
    [string]$Output,
    [ValidateSet('Table', 'Csv', 'Json')]
    [string]$Format = 'Table',
    [string[]]$ScanRoot,
    [switch]$Help
)

# ---- Current-user privilege context (used for every flag) ----
try {
    $Script:CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    $Script:IsAdmin = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {
    $Script:CurrentUser = $env:USERNAME
    $Script:IsAdmin = $false
}

# Referenced files seen across checks, for the correlation view.
# Each entry: Source (Service / ScheduledTask / GPO), Name, FilePath
$Script:ReferencedFiles = @()

# Folders that could NOT be checked at all, e.g. Test-Path rejected
# the path. They are NOT hidden - they are surfaced as Info results
# at the end, so a human can check them manually. A folder in this
# list is not proven safe and not proven writable.
$Script:UncheckedFolders = @()

$MenuItems = @(
    @{ Number = 1;  Name = 'User';            Label = 'User & Groups' }
    @{ Number = 2;  Name = 'Privileges';      Label = 'Privileges (whoami /priv)' }
    @{ Number = 3;  Name = 'Services';        Label = 'Services (PathName, interpreter chain, file surface)' }
    @{ Number = 4;  Name = 'ScheduledTasks';  Label = 'Scheduled Tasks (full command, RunAs, file surface)' }
    @{ Number = 5;  Name = 'Registry';        Label = 'Registry (AlwaysInstallElevated, AutoLogon)' }
    @{ Number = 6;  Name = 'Path';            Label = 'PATH Folders' }
    @{ Number = 7;  Name = 'CredentialFiles'; Label = 'Credential Files (unattend / sysprep)' }
    @{ Number = 8;  Name = 'UAC';             Label = 'UAC' }
    @{ Number = 9;  Name = 'GPO';             Label = 'GPO / Persistence (SYSVOL, backup / manifest, correlation)' }
    @{ Number = 10; Name = 'DLLHijacking';   Label = 'DLL Hijacking (writable program folder / DLL for privileged programs)' }
    @{ Number = 11; Name = 'Full';            Label = 'Full Scan' }
    @{ Number = 12; Name = 'HostDiscovery';   Label = 'Host Discovery (sends ping traffic)' }
    @{ Number = 13; Name = 'PortScan';        Label = 'Port Scan (sends TCP connect traffic)' }
    @{ Number = 14; Name = 'CredentialSearch'; Label = 'Credential Search (secrets surfaced, never printed)' }
    @{ Number = 15; Name = 'VersionInventory'; Label = 'Version Inventory (installed software + Windows build)' }
    @{ Number = 0;  Name = 'Exit';            Label = 'Exit' }
)

$AllChecks = @('User', 'Privileges', 'Services', 'ScheduledTasks', 'Registry', 'Path', 'CredentialFiles', 'UAC', 'GPO', 'DLLHijacking')

function New-AuditResult {
    param(
        [string]$Check,
        [ValidateSet('Pass', 'Warning', 'Info', 'Error')]
        [string]$Status,
        [string]$Finding,
        [string]$Detail = '',
        [string]$Recommendation = '',
        [switch]$Vulnerable
    )
    if ($Status -eq 'Pass') {
        $risk = 'Low'; $exploitable = 'No'
    } elseif ($Status -eq 'Info') {
        $risk = 'Info'; $exploitable = 'No'
    } elseif ($Status -eq 'Error') {
        $risk = 'Info'; $exploitable = 'Unknown'
    } elseif ($Vulnerable -and -not $Script:IsAdmin) {
        $risk = 'High'; $exploitable = 'Yes'
    } elseif ($Vulnerable -and $Script:IsAdmin) {
        $risk = 'Medium'; $exploitable = 'AlreadyAdmin'
    } else {
        $risk = 'Medium'; $exploitable = 'No'
    }
    [PSCustomObject]@{
        Risk        = $risk
        Exploitable = $exploitable
        User        = $Script:CurrentUser
        IsAdmin     = $Script:IsAdmin
        Check       = $Check
        Status      = $Status
        Finding     = $Finding
        Detail      = $Detail
        Fix         = $Recommendation
    }
}

function Protect-Text {
    param([string]$Text)
    if (-not $Text) { return '' }
    $out = $Text
    # Never show a password value that appears in a path / argument.
    $out = $out -replace '(?i)(password\s*=\s*)("[^"]*"|\S+)', '$1[REDACTED]'
    $out = $out -replace '(?i)(pwd\s*=\s*)("[^"]*"|\S+)', '$1[REDACTED]'
    $out = $out -replace '(?i)(DefaultPassword\s*=\s*)("[^"]*"|\S+)', '$1[REDACTED]'
    return $out
}

function Test-FolderWritableByLowPriv {
    param([string]$FolderPath)
    # FIX 2026-11-14: some folders on a real machine have a path that
    # Test-Path rejects, e.g. a PATH entry with an illegal character
    # in it. That used to print a red Test-Path error and continue.
    # A folder we cannot even check is not writable by a low-priv
    # user - return $false quietly, no red error, no crash.
    if (-not $FolderPath) { return $false }
    if ($FolderPath -match '[<>|?*]') {
        # Record it, do not hide it. It will be surfaced as an Info
        # finding at the end, with its full path, so it can be checked
        # manually. It is not counted as writable, and not as safe.
        if ($Script:UncheckedFolders -notcontains $FolderPath) { $Script:UncheckedFolders += $FolderPath }
        return $false
    }
    try {
        if (-not (Test-Path -LiteralPath $FolderPath -ErrorAction SilentlyContinue)) { return $false }
        $acl = Get-Acl -LiteralPath $FolderPath -ErrorAction Stop
        $lowPrivNames = @('Everyone', 'Authenticated Users', 'Users', 'BUILTIN\Users', 'NT AUTHORITY\Authenticated Users')
        foreach ($rule in $acl.Access) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            $identity = $rule.IdentityReference.Value
            $isLowPriv = $false
            foreach ($name in $lowPrivNames) {
                if ($identity -eq $name -or $identity -like "*\$name" -or $identity -like "*\Users") { $isLowPriv = $true }
            }
            if (-not $isLowPriv) { continue }
            if ($rule.FileSystemRights.ToString() -match 'Write|Modify|FullControl|CreateFiles|AppendData') { return $true }
        }
    } catch {
        # Could not check this folder at all - record it, do not hide it.
        if ($Script:UncheckedFolders -notcontains $FolderPath) { $Script:UncheckedFolders += $FolderPath }
    }
    return $false
}

function Get-UncheckedFolderResults {
    # One Info result per folder that could not be checked.
    # Consumes the list, so a second Show-Results call does not duplicate it.
    $out = @()
    foreach ($f in ($Script:UncheckedFolders | Select-Object -Unique)) {
        $out += New-AuditResult -Check 'Path' -Status 'Info' `
            -Finding "Folder could not be checked: $f" `
            -Detail 'Test-Path / Get-Acl rejected this path, likely an illegal character in it. Its permissions were NOT checked, so it is not proven safe and not proven writable - check it manually in Explorer or with Get-Acl.' `
            -Recommendation 'Open the folder in Explorer, check its name for an illegal character (< > | ? *), and check its ACLs manually. If it is a broken PATH entry, remove it.'
    }
    $Script:UncheckedFolders = @()
    return $out
}

# ---- v2 helpers: surface, not decide ----

function Get-ExecutableFromPathName {
    param([string]$PathName)
    # Returns @{ Binary = '...'; Arguments = '...'; IsUnquoted = $true/$false;
    #            UnquotedFolders = @('C:\', 'C:\Program Files\') }.
    # Quoted: the text inside the first pair of quotes is the binary.
    # Unquoted: the path is resolved by longest existing .exe prefix,
    # so "C:\Program Files\Vuln Test\vuln.exe" is the binary, not
    # "C:\Program". Splitting at the first space used to report the
    # program as C:\Program, in folder C:\, which was wrong.
    # Resolution only works when the file exists on disk at scan
    # time. If no .exe prefix exists on disk, fall back to the text
    # up to the first ".exe", so a missing / deleted file is still
    # reported with its full path, not a truncated one.
    # For an unquoted path, UnquotedFolders lists the intermediate
    # folders where a file named after the next path component
    # could be planted, e.g. C:\ (for C:\Program.exe) and
    # C:\Program Files\ (for C:\Program Files\Vuln.exe). No names
    # are hardcoded - they are derived from the path itself.
    if (-not $PathName) { return @{ Binary = ''; Arguments = ''; IsUnquoted = $false; UnquotedFolders = @() } }
    $t = $PathName.Trim()
    $binary = ''
    $args = ''
    $isUnquoted = $false
    $unquotedFolders = @()
    if ($t.StartsWith('"')) {
        $end = $t.IndexOf('"', 1)
        if ($end -gt 0) {
            $binary = $t.Substring(1, $end - 1)
            $args = $t.Substring($end + 1).Trim()
        } else {
            $binary = $t.Trim('"')
        }
    } else {
        $isUnquoted = $true
        # Find every ".exe" in the string, longest candidate first.
        $exeMatches = [regex]::Matches($t, '(?i)\.exe(?=\s|$)')
        $resolved = ''
        if ($exeMatches.Count -gt 0) {
            foreach ($m in ($exeMatches | Sort-Object -Property Index -Descending)) {
                $candidate = $t.Substring(0, $m.Index + 4)
                if (Test-Path -LiteralPath $candidate -ErrorAction SilentlyContinue) {
                    try {
                        $item = Get-Item -LiteralPath $candidate -ErrorAction Stop
                        if (-not $item.PSIsContainer) { $resolved = $candidate; break }
                    } catch { }
                }
            }
            if (-not $resolved) {
                # No .exe prefix exists on disk - use the first ".exe"
                # so the full path is reported, not a truncated token.
                $resolved = $t.Substring(0, $exeMatches[0].Index + 4)
            }
        }
        if ($resolved) {
            $binary = $resolved
            $args = $t.Substring($resolved.Length).Trim()
        } else {
            # No ".exe" at all - fall back to the first token, as before.
            $parts = $t -split '\s+', 2
            $binary = $parts[0]
            if ($parts.Count -gt 1) { $args = $parts[1] }
        }
        # Intermediate folders, from the spaces in the binary path.
        # Each space marks a point where Windows, parsing an
        # unquoted path, would try a shorter .exe first.
        if ($binary -match '\s') {
            foreach ($m in [regex]::Matches($binary, '\s')) {
                $prefix = $binary.Substring(0, $m.Index)
                $pfolder = Split-Path -Path $prefix -Parent -ErrorAction SilentlyContinue
                if ($pfolder -and $unquotedFolders -notcontains $pfolder) { $unquotedFolders += $pfolder }
            }
        }
    }
    return @{ Binary = $binary; Arguments = $args; IsUnquoted = $isUnquoted; UnquotedFolders = $unquotedFolders }
}

function Get-FileSurface {
    param([string]$FilePath)
    # Surface only: exists, size, dates, company / version, signature.
    # No content is read. A missing file is reported, not treated as safe.
    $info = [PSCustomObject]@{
        Exists       = $false
        Length       = $null
        CreationTime = $null
        LastWriteTime = $null
        CompanyName  = ''
        FileVersion  = ''
        Signed       = 'Unknown'
        Publisher    = ''
    }
    if (-not $FilePath) { return $info }
    # Strip a trailing script / argument after .exe / .ps1 / .bat, if present.
    $p = $FilePath.Trim().Trim('"')
    if ($p -match '[<>|?*]') { return $info }
    try {
        if (-not (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue)) { return $info }
        $item = Get-Item -LiteralPath $p -ErrorAction Stop
        if ($item.PSIsContainer) { return $info }
        $info.Exists = $true
        $info.Length = $item.Length
        $info.CreationTime = $item.CreationTime
        $info.LastWriteTime = $item.LastWriteTime
        try {
            $ver = $item.VersionInfo
            if ($ver) {
                $info.CompanyName = $ver.CompanyName
                $info.FileVersion = $ver.FileVersion
            }
        } catch { }
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
            if ($sig) {
                $info.Signed = $sig.Status.ToString()
                if ($sig.SignerCertificate) { $info.Publisher = $sig.SignerCertificate.Subject }
            }
        } catch { }
    } catch { }
    return $info
}

function Format-FileSurface {
    param($Surface)
    if (-not $Surface -or -not $Surface.Exists) { return 'File not found on disk (path may be remote / deleted / not a file)' }
    $parts = @()
    $parts += ("Size={0} bytes" -f $Surface.Length)
    if ($Surface.CreationTime) { $parts += ("Created={0}" -f $Surface.CreationTime) }
    if ($Surface.LastWriteTime) { $parts += ("Modified={0}" -f $Surface.LastWriteTime) }
    if ($Surface.CompanyName) { $parts += ("Company={0}" -f $Surface.CompanyName) } else { $parts += 'Company=(none)' }
    if ($Surface.FileVersion) { $parts += ("Version={0}" -f $Surface.FileVersion) } else { $parts += 'Version=(none)' }
    $parts += ("Signature={0}" -f $Surface.Signed)
    if ($Surface.Publisher) { $parts += ("Publisher={0}" -f $Surface.Publisher) }
    return ($parts -join '; ')
}

function Get-CommandFlags {
    param([string]$CommandText)
    # Generic behaviour flags, no hardcoded attacker names.
    # Returns a list of short reason strings.
    $flags = @()
    if (-not $CommandText) { return $flags }
    $c = $CommandText
    if ($c -match '(?i)\b(cmd\.exe|powershell\.exe|pwsh\.exe|wscript\.exe|cscript\.exe|mshta\.exe|rundll32\.exe|regsvr32\.exe)\b') {
        $flags += 'runs via interpreter (cmd / PowerShell / script host / rundll32)'
    }
    if ($c -match '(?i)-ExecutionPolicy\s+Bypass') { $flags += 'ExecutionPolicy Bypass' }
    if ($c -match '(?i)-EncodedCommand|-enc\b') { $flags += 'EncodedCommand' }
    if ($c -match '(?i)-WindowStyle\s+Hidden|Hidden') { $flags += 'Hidden / WindowStyle Hidden' }
    if ($c -match '(?i)\.(ps1|bat|cmd|vbs|js)\b') { $flags += 'runs a script file (.ps1 / .bat / .vbs / .js)' }
    if ($c -match '(?i)\b(copy|Start-Process|Invoke-Expression|iex\b)') { $flags += 'copy / Start-Process / Invoke in arguments' }
    if ($c -match '(?i)\b(Restore-GPO|New-GPLink|Invoke-GPUpdate|Remove-GPO)\b') { $flags += 'GPO cmdlet in arguments (Restore-GPO / New-GPLink / Invoke-GPUpdate / Remove-GPO)' }
    return $flags
}

function Add-ReferencedFile {
    param([string]$Source, [string]$Name, [string]$FilePath)
    if (-not $FilePath) { return }
    $Script:ReferencedFiles += [PSCustomObject]@{ Source = $Source; Name = $Name; FilePath = $FilePath }
}

function Get-ReferencedFileFromCommand {
    param([string]$CommandText)
    # Pull out .exe / .ps1 / .bat file paths from a command string.
    $found = @()
    if (-not $CommandText) { return $found }
    foreach ($m in [regex]::Matches($CommandText, '(?i)([A-Za-z]:\\[^\s"'';]+\.(exe|ps1|bat|cmd|vbs|msi))')) {
        $found += $m.Groups[1].Value
    }
    foreach ($m in [regex]::Matches($CommandText, '(?i)(\\\\[^\s"'';]+\.(exe|ps1|bat|cmd|vbs|msi))')) {
        $found += $m.Groups[1].Value
    }
    return ($found | Select-Object -Unique)
}

function Invoke-UserCheck {
    $results = @()
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $groups = $identity.Groups | ForEach-Object {
            try { $_.Translate([System.Security.Principal.NTAccount]).Value } catch { $_.Value }
        }
        $results += New-AuditResult -Check 'User' -Status 'Info' `
            -Finding "Current user: $($identity.Name) | Admin: $($Script:IsAdmin)" `
            -Detail ($groups -join '; ') `
            -Recommendation 'Remove the account from privileged groups it does not need.'
    } catch {
        $results += New-AuditResult -Check 'User' -Status 'Error' -Finding 'Could not read current user' -Detail $_.Exception.Message
    }
    return $results
}

function Invoke-PrivilegeCheck {
    $results = @()
    try {
        $output = whoami /priv 2>$null
        $dangerous = @('SeImpersonatePrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeDebugPrivilege', 'SeLoadDriverPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege')
        $found = @()
        foreach ($line in $output) {
            foreach ($priv in $dangerous) {
                if ($line -match $priv -and $line -match 'Enabled') { $found += $priv }
            }
        }
        if ($found.Count -gt 0) {
            $results += New-AuditResult -Check 'Privileges' -Status 'Warning' -Vulnerable `
                -Finding 'Dangerous privileges enabled' `
                -Detail ($found -join ', ') `
                -Recommendation 'SeImpersonate / SeAssignPrimaryToken / SeDebug in a low-privileged account are classic escalation paths. Restrict them.'
        } else {
            $results += New-AuditResult -Check 'Privileges' -Status 'Pass' -Finding 'No dangerous enabled privileges found'
        }
    } catch {
        $results += New-AuditResult -Check 'Privileges' -Status 'Error' -Finding 'Could not run whoami /priv' -Detail $_.Exception.Message
    }
    return $results
}

function Invoke-ServiceCheck {
    $results = @()
    # Existence check first: Win32_Service / CIM must be available.
    if (-not (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) {
        $results += New-AuditResult -Check 'Services' -Status 'Error' -Finding 'Get-CimInstance is not available on this system' -Detail 'Cannot enumerate services without CIM.'
        return $results
    }
    try {
        $services = Get-CimInstance -ClassName Win32_Service -ErrorAction Stop
        $flagged = 0
        foreach ($svc in $services) {
            $pathName = ($svc.PathName | Out-String).Trim()
            if (-not $pathName) { continue }
            $cleanPath = Protect-Text -Text $pathName
            $parsed = Get-ExecutableFromPathName -PathName $pathName
            $binary = $parsed.Binary
            $args = $parsed.Arguments
            Add-ReferencedFile -Source 'Service' -Name $svc.Name -FilePath $binary
            foreach ($ref in (Get-ReferencedFileFromCommand -CommandText $args)) {
                Add-ReferencedFile -Source 'Service' -Name $svc.Name -FilePath $ref
            }
            # Original checks: unquoted path, writable folder.
            # FIX 2026-11-14: unquoted path is only exploitable if the
            # executable path ITSELF contains a space, e.g.
            #   C:\Program Files\My App\service.exe
            # A path like C:\Windows\system32\svchost.exe -k netsvcs
            # has spaces AFTER the .exe (in its arguments), not in the
            # path, so Windows parses it correctly and it is NOT
            # exploitable. Checking the whole PathName for any space
            # flagged every svchost service on a normal machine.
            # $binary is the parsed executable path, so check that.
            if ($binary -and $binary -match '\s' -and $pathName -notmatch '^"') {
                $flagged++
                # Unquoted path: Windows tries a shorter .exe first at
                # each space, e.g. for
                #   C:\Program Files\Vuln Test\vuln.exe
                # it tries C:\Program.exe, then
                # C:\Program Files\Vuln.exe, then the real file.
                # $parsed.UnquotedFolders lists those intermediate
                # folders, derived from the path itself. Name them
                # here, and say which of them the current user can
                # actually write to - that is where a planted file
                # would run as the service account.
                $writableIntermediates = @()
                foreach ($uf in @($parsed.UnquotedFolders)) {
                    if ($uf -and (Test-FolderWritableByLowPriv -FolderPath $uf)) { $writableIntermediates += $uf }
                }
                $unquotedDetail = "PathName: $cleanPath | Binary: $binary | Arguments: $args | Intermediate folders (a file named after the next path component could be planted here): $(@($parsed.UnquotedFolders) -join '; ')"
                if ($writableIntermediates.Count -gt 0) {
                    $unquotedDetail += " | Writable intermediate folders: $($writableIntermediates -join '; ')"
                } else {
                    $unquotedDetail += ' | Writable intermediate folders: none found for the current user'
                }
                $results += New-AuditResult -Check 'Services' -Status 'Warning' -Vulnerable `
                    -Finding "Unquoted service path: $($svc.Name)" `
                    -Detail $unquotedDetail `
                    -Recommendation ("Quote the service path in the service configuration, e.g. `"$binary`". If an intermediate folder above is writable by a non-admin, tighten its ACLs first - quoting the path stops Windows trying the shorter names, but a writable folder is still a planting spot for other programs. Check who can write to each intermediate folder: Get-Acl '<folder>'.")
            }
            $folder = Split-Path -Path $binary -Parent -ErrorAction SilentlyContinue
            if ($folder -and (Test-FolderWritableByLowPriv -FolderPath $folder)) {
                $flagged++
                $results += New-AuditResult -Check 'Services' -Status 'Warning' -Vulnerable `
                    -Finding "Service binary folder writable: $($svc.Name)" `
                    -Detail $folder `
                    -Recommendation 'Tighten ACLs so only Administrators / SYSTEM can write to the service folder.'
            }
            # v2: interpreter chain / arguments - surface, do not claim malware.
            $flags = Get-CommandFlags -CommandText $pathName
            if ($flags.Count -gt 0) {
                $flagged++
                $surface = Get-FileSurface -FilePath $binary
                $detail = "PathName: $cleanPath | Flags: $($flags -join '; ') | Binary surface: $(Format-FileSurface -Surface $surface)"
                $results += New-AuditResult -Check 'Services' -Status 'Warning' -Vulnerable `
                    -Finding "Service runs via interpreter / script: $($svc.Name) (DisplayName: $($svc.DisplayName))" `
                    -Detail (Protect-Text -Text $detail) `
                    -Recommendation 'Check why this service runs via an interpreter / script instead of its own .exe. A legit service rarely does this. Review the script it runs, and who created the service.'
            }
            # v2: file surface alone - unsigned / no company / no version, even in System32.
            # Surfaced as Medium / No, not as exploitable - the human decides.
            $surface2 = Get-FileSurface -FilePath $binary
            if ($surface2.Exists -and $binary -match '(?i)\.exe$') {
                $surfaceFlags = @()
                if ($surface2.Signed -ne 'Valid') { $surfaceFlags += "signature=$($surface2.Signed)" }
                if (-not $surface2.CompanyName) { $surfaceFlags += 'no CompanyName' }
                if (-not $surface2.FileVersion) { $surfaceFlags += 'no FileVersion' }
                if ($surfaceFlags.Count -ge 2) {
                    $results += New-AuditResult -Check 'Services' -Status 'Warning' `
                        -Finding "Service binary has weak file surface: $($svc.Name)" `
                        -Detail ("Binary: $binary | $($surfaceFlags -join '; ') | $(Format-FileSurface -Surface $surface2)") `
                        -Recommendation 'Surface only: compare this file against a known-good baseline. Unsigned / no-version in System32 is unusual - check its hash and origin before trusting it.'
                }
            }
        }
        if ($flagged -eq 0) {
            $results += New-AuditResult -Check 'Services' -Status 'Pass' -Finding 'No unquoted service paths, writable service folders, or interpreter-chain services found'
        }
    } catch {
        $results += New-AuditResult -Check 'Services' -Status 'Error' -Finding 'Could not enumerate services' -Detail $_.Exception.Message
    }
    return $results
}

function Invoke-ScheduledTaskCheck {
    $results = @()
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $results += New-AuditResult -Check 'ScheduledTasks' -Status 'Error' -Finding 'Get-ScheduledTask is not available on this system' -Detail 'Cannot enumerate scheduled tasks without the ScheduledTasks module.'
        return $results
    }
    try {
        $tasks = Get-ScheduledTask -ErrorAction Stop
        $flagged = 0
        foreach ($task in $tasks) {
            foreach ($action in $task.Actions) {
                $exe = $action.Execute
                $args = $action.Arguments
                if (-not $exe) { continue }
                $fullCommand = "$exe $args".Trim()
                Add-ReferencedFile -Source 'ScheduledTask' -Name $task.TaskName -FilePath $exe
                foreach ($ref in (Get-ReferencedFileFromCommand -CommandText $fullCommand)) {
                    Add-ReferencedFile -Source 'ScheduledTask' -Name $task.TaskName -FilePath $ref
                }
                $folder = Split-Path -Path $exe -Parent -ErrorAction SilentlyContinue
                if ($folder -and (Test-FolderWritableByLowPriv -FolderPath $folder)) {
                    $flagged++
                    $results += New-AuditResult -Check 'ScheduledTasks' -Status 'Warning' -Vulnerable `
                        -Finding "Scheduled task executable folder writable: $($task.TaskName)" `
                        -Detail "Runs as: $($task.Principal.UserId) | Path: $exe" `
                        -Recommendation 'Tighten ACLs on the task executable folder.'
                }
                # v2: full command shown, with RunAs / RunLevel / Hidden.
                # FIX 2026-11-14: rundll32.exe alone is NOT unusual -
                # most built-in Windows tasks run via rundll32, e.g.
                #   rundll32.exe PcaSvc.dll,PcaPatchSdbTask
                # Flagging interpreter-only as High gave 11 false Highs
                # on a normal machine. Only flag as High when there is
                # a stronger flag too: Bypass, EncodedCommand, Hidden,
                # a script file, copy / Start-Process, or a GPO cmdlet.
                # Interpreter-only is surfaced as Medium / No instead.
                $flags = Get-CommandFlags -CommandText $fullCommand
                $runAs = ''
                try { $runAs = $task.Principal.UserId } catch { }
                $runLevel = ''
                try { $runLevel = $task.Principal.RunLevel } catch { }
                $hidden = ''
                try { $hidden = $task.Settings.Hidden } catch { }
                $strongFlags = @($flags | Where-Object { $_ -ne 'runs via interpreter (cmd / PowerShell / script host / rundll32)' })
                if ($strongFlags.Count -gt 0) {
                    $flagged++
                    $surface = Get-FileSurface -FilePath $exe
                    # FIX 2026-11-14: the table only shows Finding, not
                    # Detail, so a Finding like "unusual command:
                    # Monitoring" tells the user nothing to check.
                    # Put the actual file in the Finding, and the
                    # exact next steps in the Fix. Expand %systemroot%
                    # etc. first, so the path is a real file path.
                    $expandedCommand = [Environment]::ExpandEnvironmentVariables($fullCommand)
                    $refs = @(Get-ReferencedFileFromCommand -CommandText $expandedCommand)
                    $targetFile = if ($refs.Count -gt 0) { $refs[0] } else { $exe }
                    $targetSurface = Get-FileSurface -FilePath $targetFile
                    $detail = "Task: $($task.TaskPath)$($task.TaskName) | Runs as: $runAs | RunLevel: $runLevel | Hidden: $hidden | Command: $(Protect-Text -Text $fullCommand) | File to check: $targetFile | File surface: $(Format-FileSurface -Surface $targetSurface) | Flags: $($flags -join '; ') | Binary surface: $(Format-FileSurface -Surface $surface)"
                    # FIX 2026-11-14: flagging is based on the current
                    # user, so a task is only High if the CURRENT user
                    # can actually change the file it runs. If the
                    # target file's folder is NOT writable by a
                    # low-priv user - e.g. System32, TrustedInstaller
                    # owned, Users ReadAndExecute only - then a normal
                    # user cannot hijack it, and it is NOT High.
                    # Surface it as Medium / No instead, with why.
                    $targetFolder = Split-Path -Path $targetFile -Parent -ErrorAction SilentlyContinue
                    $targetWritable = $false
                    if ($targetFolder) { $targetWritable = Test-FolderWritableByLowPriv -FolderPath $targetFolder }
                    if ($targetWritable -and -not $Script:IsAdmin) {
                        $results += New-AuditResult -Check 'ScheduledTasks' -Status 'Warning' -Vulnerable `
                            -Finding "Scheduled task with unusual command: $($task.TaskName) - runs $targetFile as $runAs ($runLevel)" `
                            -Detail (Protect-Text -Text $detail) `
                            -Recommendation ("Abuse - what an attacker could do with this, like most malware does: if anyone who is not an admin can edit or replace '$targetFile', then the next time this task runs, Windows will run THEIR code instead, as $runAs, at $runLevel. That is how malware persists - it does not need to be the task itself, it just needs to change the file the task runs. What to do next, in order: 1) Check the file exists: Test-Path '$targetFile'  2) Read it if it is a script (.cmd / .bat / .ps1 are text): Get-Content '$targetFile'  3) Check its size, dates and signature: Get-Item '$targetFile'; Get-AuthenticodeSignature '$targetFile'  4) Check who can write to it: Get-Acl '$targetFile' - if anyone except SYSTEM / Administrators can write to it, that is the real problem. 5) Check the task in Task Scheduler, under its TaskPath, for its author and creation date. If the file is a known Microsoft file in System32 and only admins can write to it, it is likely legit - do not delete it. If the file is in Temp / Users / AppData, is unsigned, or its contents run something unfamiliar, treat it as suspicious and investigate further.")
                    } else {
                        $results += New-AuditResult -Check 'ScheduledTasks' -Status 'Warning' `
                            -Finding "Scheduled task runs a script as $runAs ($runLevel), but file is not writable by current user: $($task.TaskName) - runs $targetFile" `
                            -Detail (Protect-Text -Text ($detail + " | Target folder writable by low-priv user: $targetWritable")) `
                            -Recommendation 'Surface only: this task runs a script as SYSTEM / admin, so the mechanism looks powerful, but the current user cannot write to the file it runs, so they cannot hijack it from here. Check the file contents and signature once, as above, then note it as legit if it is a known Microsoft file in System32.'
                    }
                } elseif ($flags.Count -gt 0) {
                    # Interpreter-only, e.g. a normal rundll32 Windows task.
                    # Surface only, not exploitable.
                    # FIX 2026-11-14: $exe can contain %windir% /
                    # %systemroot% - expand it before checking the
                    # file, otherwise Get-FileSurface reports
                    # "File not found" for a file that does exist,
                    # e.g. %windir%\system32\rundll32.exe.
                    $exeExpanded = [Environment]::ExpandEnvironmentVariables($exe)
                    $surface = Get-FileSurface -FilePath $exeExpanded
                    $expandedCommand = [Environment]::ExpandEnvironmentVariables($fullCommand)
                    $refs = @(Get-ReferencedFileFromCommand -CommandText $expandedCommand)
                    $targetFile = if ($refs.Count -gt 0) { $refs[0] } else { $exe }
                    $detail = "Task: $($task.TaskPath)$($task.TaskName) | Runs as: $runAs | RunLevel: $runLevel | Hidden: $hidden | Command: $(Protect-Text -Text $fullCommand) | File to check: $targetFile | Flags: $($flags -join '; ') | Binary surface: $(Format-FileSurface -Surface $surface)"
                    $results += New-AuditResult -Check 'ScheduledTasks' -Status 'Warning' `
                        -Finding "Scheduled task runs via interpreter: $($task.TaskName) - runs $targetFile" `
                        -Detail (Protect-Text -Text $detail) `
                        -Recommendation 'Surface only: most built-in Windows tasks run via rundll32 / cmd. Check it only if the DLL / script it runs looks unfamiliar.'
                } elseif ($task.Settings.Hidden -eq $true) {
                    # Hidden alone is surfaced, not flagged as exploitable.
                    # FIX 2026-11-14: this was Warning, which maps to
                    # Medium / No - "medium risk but not exploitable"
                    # makes no sense. Hidden alone is just hard to
                    # spot, not a risk on its own. Use Info, so it
                    # shows as Info / No, surface only.
                    $results += New-AuditResult -Check 'ScheduledTasks' -Status 'Info' `
                        -Finding "Hidden scheduled task: $($task.TaskName)" `
                        -Detail "Runs as: $runAs | Command: $(Protect-Text -Text $fullCommand)" `
                        -Recommendation 'Surface only: hidden tasks are easy to miss in Task Scheduler. Check what it runs and who created it.'
                }
            }
        }
        if ($flagged -eq 0) {
            $results += New-AuditResult -Check 'ScheduledTasks' -Status 'Pass' -Finding 'No writable scheduled-task folders or unusual task commands found'
        }
    } catch {
        $results += New-AuditResult -Check 'ScheduledTasks' -Status 'Error' -Finding 'Could not enumerate scheduled tasks' -Detail $_.Exception.Message
    }
    return $results
}

function Invoke-RegistryCheck {
    $results = @()
    try {
        $hklm = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name 'AlwaysInstallElevated' -ErrorAction SilentlyContinue
        $hkcu = Get-ItemProperty -Path 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name 'AlwaysInstallElevated' -ErrorAction SilentlyContinue
        if ($hklm.AlwaysInstallElevated -eq 1 -and $hkcu.AlwaysInstallElevated -eq 1) {
            $results += New-AuditResult -Check 'Registry' -Status 'Warning' -Vulnerable `
                -Finding 'AlwaysInstallElevated enabled in both HKLM and HKCU' `
                -Detail 'MSI packages can install with SYSTEM privileges.' `
                -Recommendation 'Set AlwaysInstallElevated to 0 in both locations unless explicitly required.'
        } else {
            $results += New-AuditResult -Check 'Registry' -Status 'Pass' -Finding 'AlwaysInstallElevated is not enabled in both locations'
        }
    } catch {
        $results += New-AuditResult -Check 'Registry' -Status 'Error' -Finding 'Could not read AlwaysInstallElevated' -Detail $_.Exception.Message
    }
    try {
        $winlogon = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
        if ($null -ne $winlogon.DefaultPassword) {
            $results += New-AuditResult -Check 'Registry' -Status 'Warning' -Vulnerable `
                -Finding 'AutoLogon password value is present in Winlogon registry' `
                -Detail 'Password value deliberately NOT shown' `
                -Recommendation 'Disable AutoLogon or remove the stored password.'
        }
    } catch { }
    return $results
}

function Invoke-PathCheck {
    $results = @()
    try {
        $paths = $env:Path -split ';' | Where-Object { $_ -and $_.Trim() -ne '' }
        $flagged = 0
        foreach ($p in $paths) {
            if (Test-FolderWritableByLowPriv -FolderPath $p) {
                $flagged++
                $results += New-AuditResult -Check 'Path' -Status 'Warning' -Vulnerable `
                    -Finding 'Writable folder in PATH' `
                    -Detail $p `
                    -Recommendation 'Remove writable folders from PATH or tighten their ACLs - DLL / binary planting risk.'
            }
        }
        if ($flagged -eq 0) {
            $results += New-AuditResult -Check 'Path' -Status 'Pass' -Finding 'No writable folders found in PATH'
        }
    } catch {
        $results += New-AuditResult -Check 'Path' -Status 'Error' -Finding 'Could not check PATH folders' -Detail $_.Exception.Message
    }
    return $results
}

function Invoke-CredentialFileCheck {
    $results = @()
    $candidates = @(
        'C:\Windows\Panther\Unattend.xml',
        'C:\Windows\Panther\Unattended.xml',
        'C:\Windows\System32\Sysprep\unattend.xml',
        'C:\Windows\System32\Sysprep\sysprep.xml',
        'C:\unattend.xml'
    )
    $found = 0
    foreach ($file in $candidates) {
        if (Test-Path -LiteralPath $file) {
            $found++
            $results += New-AuditResult -Check 'CredentialFiles' -Status 'Warning' -Vulnerable `
                -Finding 'Unattend / Sysprep file present - may contain credentials' `
                -Detail $file `
                -Recommendation 'Remove the file after deployment, or confirm it contains no credentials. Contents are NOT read by this script.'
        }
    }
    if ($found -eq 0) {
        $results += New-AuditResult -Check 'CredentialFiles' -Status 'Pass' -Finding 'No common unattend / sysprep files found'
    }
    return $results
}

function Invoke-UacCheck {
    $results = @()
    try {
        $policy = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop
        if ($policy.EnableLUA -eq 0) {
            $results += New-AuditResult -Check 'UAC' -Status 'Warning' -Vulnerable `
                -Finding 'UAC is disabled (EnableLUA = 0)' `
                -Recommendation 'Enable UAC unless there is a documented exception.'
        } else {
            $results += New-AuditResult -Check 'UAC' -Status 'Pass' -Finding "UAC enabled (EnableLUA = $($policy.EnableLUA))"
        }
    } catch {
        $results += New-AuditResult -Check 'UAC' -Status 'Error' -Finding 'Could not read UAC policy' -Detail $_.Exception.Message
    }
    return $results
}

function Invoke-GPOCheck {
    $results = @()
    # Existence checks first - say what is missing, do not fail silently.
    $hasGetGPO = [bool](Get-Command Get-GPO -ErrorAction SilentlyContinue)
    $domain = $env:USERDNSDOMAIN
    if (-not $domain) {
        try { $domain = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Domain } catch { }
    }
    $sysvolRoot = $null
    if ($domain) { $sysvolRoot = Join-Path $env:SystemRoot ("SYSVOL\sysvol\" + $domain) }
    $sysvolExists = $false
    if ($sysvolRoot -and (Test-Path -LiteralPath $sysvolRoot)) { $sysvolExists = $true }

    if (-not $hasGetGPO) {
        $results += New-AuditResult -Check 'GPO' -Status 'Info' -Finding 'Get-GPO is not available on this system' -Detail 'GroupPolicy module not installed / not a DC. SYSVOL and backup checks below still ran where possible.' -Recommendation 'Install RSAT Group Policy tools, or run this check on a Domain Controller, for the full GPO list.'
    }
    if (-not $sysvolExists) {
        $results += New-AuditResult -Check 'GPO' -Status 'Info' -Finding 'SYSVOL folder not found on this system' -Detail ("Looked for: $sysvolRoot") -Recommendation 'This is normal on a non-DC / non-domain machine. Run on a DC to check SYSVOL GPO files.'
    }

    # 1. GPO list, if available.
    if ($hasGetGPO) {
        try {
            $gpos = Get-GPO -All -ErrorAction Stop
            foreach ($gpo in $gpos) {
                $results += New-AuditResult -Check 'GPO' -Status 'Info' `
                    -Finding "GPO: $($gpo.DisplayName)" `
                    -Detail ("Id: $($gpo.Id) | Status: $($gpo.GpoStatus) | Created: $($gpo.CreationTime) | Modified: $($gpo.ModificationTime)") `
                    -Recommendation 'Review the GPO list for names you do not recognise. Do not judge by date alone - timestamps can be changed. Check contents.'
            }
            if (-not $gpos -or $gpos.Count -eq 0) {
                $results += New-AuditResult -Check 'GPO' -Status 'Info' -Finding 'No GPOs returned by Get-GPO -All' -Detail ''
            }
        } catch {
            $results += New-AuditResult -Check 'GPO' -Status 'Error' -Finding 'Could not run Get-GPO -All' -Detail $_.Exception.Message
        }
    }

    # 2. SYSVOL Policies: ScheduledTasks.xml, scripts, payload files.
    #    Surface contents, not just dates.
    if ($sysvolExists) {
        try {
            $policiesRoot = Join-Path $sysvolRoot 'Policies'
            if (Test-Path -LiteralPath $policiesRoot) {
                $taskFiles = Get-ChildItem -Path $policiesRoot -Filter 'ScheduledTasks.xml' -Recurse -ErrorAction SilentlyContinue
                foreach ($tf in $taskFiles) {
                    $results += New-AuditResult -Check 'GPO' -Status 'Info' `
                        -Finding 'ScheduledTasks.xml found in SYSVOL Policies' `
                        -Detail ("Path: $($tf.FullName) | Size: $($tf.Length) bytes | Modified: $($tf.LastWriteTime) | Created: $($tf.CreationTime)") `
                        -Recommendation 'Open this file and read the task Command / Arguments. A task that copies a file to System32 is worth checking.'
                    # Parse the task, surface Command / Arguments, never a password.
                    try {
                        [xml]$xml = Get-Content -LiteralPath $tf.FullName -ErrorAction Stop
                        $nodes = $xml.SelectNodes('//*[local-name()="Exec"]')
                        if (-not $nodes -or $nodes.Count -eq 0) {
                            $nodes = $xml.SelectNodes('//Exec')
                        }
                        foreach ($node in $nodes) {
                            $cmd = ''
                            $argsText = ''
                            try { $cmd = $node.Command } catch { }
                            try { $argsText = $node.Arguments } catch { }
                            if (-not $cmd -and -not $argsText) { continue }
                            $full = "$cmd $argsText".Trim()
                            Add-ReferencedFile -Source 'GPO' -Name 'ScheduledTasks.xml' -FilePath $cmd
                            foreach ($ref in (Get-ReferencedFileFromCommand -CommandText $full)) {
                                Add-ReferencedFile -Source 'GPO' -Name 'ScheduledTasks.xml' -FilePath $ref
                            }
                            $flags = Get-CommandFlags -CommandText $full
                            $results += New-AuditResult -Check 'GPO' -Status 'Warning' -Vulnerable `
                                -Finding 'GPO Scheduled Task command surfaced' `
                                -Detail ("File: $($tf.FullName) | Command: $(Protect-Text -Text $full) | Flags: $($flags -join '; ')") `
                                -Recommendation 'Surface only: read the full command. If it copies a file from SYSVOL to System32, or runs it, check that file - size, hash, signature - and whether clients actually ran it.'
                            # Payload referenced in the task: SYSVOL vs System32, size + hash.
                            foreach ($ref in (Get-ReferencedFileFromCommand -CommandText $full)) {
                                $leaf = Split-Path -Path $ref -Leaf -ErrorAction SilentlyContinue
                                if (-not $leaf) { continue }
                                $sysvolFile = $null
                                if ($ref -match '(?i)sysvol') {
                                    # UNC / SYSVOL path - try the local SYSVOL equivalent.
                                    $sysvolFile = Join-Path $sysvolRoot $leaf
                                } else {
                                    $sysvolFile = Join-Path $sysvolRoot $leaf
                                }
                                $system32File = Join-Path $env:SystemRoot ("System32\" + $leaf)
                                $s1 = Get-FileSurface -FilePath $sysvolFile
                                $s2 = Get-FileSurface -FilePath $system32File
                                $hash1 = ''
                                $hash2 = ''
                                try { if ($s1.Exists) { $hash1 = (Get-FileHash -LiteralPath $sysvolFile -Algorithm MD5 -ErrorAction Stop).Hash } } catch { }
                                try { if ($s2.Exists) { $hash2 = (Get-FileHash -LiteralPath $system32File -Algorithm MD5 -ErrorAction Stop).Hash } } catch { }
                                $match = 'Unknown'
                                if ($hash1 -and $hash2) { if ($hash1 -eq $hash2) { $match = 'MD5 match' } else { $match = 'MD5 DIFFERENT' } }
                                $results += New-AuditResult -Check 'GPO' -Status 'Warning' `
                                    -Finding "Payload file referenced by GPO task: $leaf" `
                                    -Detail ("SYSVOL: $sysvolFile | Exists: $($s1.Exists) | $(Format-FileSurface -Surface $s1) | MD5: $hash1 | System32: $system32File | Exists: $($s2.Exists) | $(Format-FileSurface -Surface $s2) | MD5: $hash2 | Hash: $match") `
                                    -Recommendation 'Surface only: same size / hash in both places does not prove the task copied it - check creation times, and whether clients ran it. Different hash, or System32-only, is also worth noting.'
                            }
                        }
                    } catch {
                        $results += New-AuditResult -Check 'GPO' -Status 'Error' -Finding 'Could not parse ScheduledTasks.xml' -Detail ("File: $($tf.FullName) | $($_.Exception.Message)")
                    }
                }
                if (-not $taskFiles -or $taskFiles.Count -eq 0) {
                    $results += New-AuditResult -Check 'GPO' -Status 'Pass' -Finding 'No ScheduledTasks.xml found under SYSVOL Policies'
                }
                # Other script / payload files under Policies.
                $scriptFiles = Get-ChildItem -Path $policiesRoot -Recurse -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.Extension -match '(?i)\.(bat|ps1|vbs|cmd|msi|exe)$' }
                foreach ($sf in $scriptFiles) {
                    $results += New-AuditResult -Check 'GPO' -Status 'Warning' `
                        -Finding "Script / payload file in SYSVOL Policies: $($sf.Name)" `
                        -Detail ("Path: $($sf.FullName) | Size: $($sf.Length) bytes | Modified: $($sf.LastWriteTime)") `
                        -Recommendation 'Surface only: read the file contents / hash before deciding what it does. A script in SYSVOL is not automatically malicious, but it is not normal either.'
                }
            }
        } catch {
            $results += New-AuditResult -Check 'GPO' -Status 'Error' -Finding 'Could not scan SYSVOL Policies' -Detail $_.Exception.Message
        }
    }

    # 3. GPO backup / manifest - generic, no hardcoded BackupId / GPO name.
    #    A manifest is surfaced because of its contents (BackupId -> GPO),
    #    not because of its folder name. The System32\GPOAdmin folder is
    #    checked first as a known backup location, then
    #    a generic scan runs for any manifest.xml under a GPO folder.
    try {
        $manifests = @()
        $gpoAdminRoot = Join-Path $env:SystemRoot 'System32\GPOAdmin'
        if (Test-Path -LiteralPath $gpoAdminRoot) {
            $manifests += Get-ChildItem -Path $gpoAdminRoot -Filter 'manifest.xml' -Recurse -ErrorAction SilentlyContinue
        }
        $manifests += Get-ChildItem -Path (Join-Path $env:SystemRoot 'System32') -Filter 'manifest.xml' -Recurse -Depth 2 -ErrorAction SilentlyContinue | Where-Object { $_.DirectoryName -match '(?i)GPO' }
        $manifests = $manifests | Select-Object -Unique -ExpandProperty FullName | ForEach-Object { Get-Item -LiteralPath $_ -ErrorAction SilentlyContinue } | Where-Object { $_ }
        foreach ($mf in $manifests) {
            try {
                [xml]$mx = Get-Content -LiteralPath $mf.FullName -ErrorAction Stop
                $guid = ''; $display = ''; $bid = ''; $btime = ''; $gdomain = ''
                try { $guid = $mx.BackupInst.GPOGuid } catch { }
                try { $display = $mx.BackupInst.GPODisplayName } catch { }
                try { $bid = $mx.BackupInst.ID } catch { }
                try { $btime = $mx.BackupInst.BackupTime } catch { }
                try { $gdomain = $mx.BackupInst.GPODomain } catch { }
                $results += New-AuditResult -Check 'GPO' -Status 'Warning' `
                    -Finding 'GPO backup manifest.xml found' `
                    -Detail ("File: $($mf.FullName) | BackupId: $bid | GPOGuid: $guid | GPODisplayName: $display | Domain: $gdomain | BackupTime: $btime") `
                    -Recommendation 'Surface only: this manifest links a BackupId to a GPO. Restore-GPO reads it. Check whether a script on this machine restores this backup, and whether that GPO is supposed to exist.'
            } catch {
                $results += New-AuditResult -Check 'GPO' -Status 'Error' -Finding 'Could not parse GPO backup manifest.xml' -Detail ("File: $($mf.FullName) | $($_.Exception.Message)")
            }
        }
        if ($manifests.Count -eq 0) {
            $results += New-AuditResult -Check 'GPO' -Status 'Pass' -Finding 'No GPO backup manifest.xml found under System32 GPO folders'
        }
    } catch {
        $results += New-AuditResult -Check 'GPO' -Status 'Error' -Finding 'Could not scan for GPO backup manifests' -Detail $_.Exception.Message
    }

    # 4. Scripts in System32 that use GPO cmdlets - surface cmdlet names only.
    try {
        $ps1Files = Get-ChildItem -Path (Join-Path $env:SystemRoot 'System32\*.ps1') -ErrorAction SilentlyContinue
        foreach ($pf in $ps1Files) {
            $matches = @()
            try {
                $hits = Select-String -LiteralPath $pf.FullName -Pattern 'Restore-GPO|New-GPLink|Invoke-GPUpdate|Remove-GPO' -ErrorAction Stop
                foreach ($h in $hits) {
                    foreach ($m in [regex]::Matches($h.Line, '(Restore-GPO|New-GPLink|Invoke-GPUpdate|Remove-GPO)')) {
                        $matches += $m.Value
                    }
                }
            } catch { }
            $matches = $matches | Select-Object -Unique
            if ($matches.Count -gt 0) {
                $results += New-AuditResult -Check 'GPO' -Status 'Warning' -Vulnerable `
                    -Finding "PowerShell script in System32 uses GPO cmdlets: $($pf.Name)" `
                    -Detail ("File: $($pf.FullName) | Size: $($pf.Length) bytes | Modified: $($pf.LastWriteTime) | Cmdlets found: $($matches -join ', ')") `
                    -Recommendation 'Surface only: a .ps1 in System32 that restores / links a GPO is unusual. Read the script - what BackupId, Domain, Server and Target does it use, and what service runs it?'
            }
        }
    } catch {
        $results += New-AuditResult -Check 'GPO' -Status 'Error' -Finding 'Could not scan System32 .ps1 files' -Detail $_.Exception.Message
    }

    # 5. Correlation view - same file in Service + Task + GPO.
    try {
        $grouped = $Script:ReferencedFiles | Where-Object { $_.FilePath } | Group-Object -Property FilePath
        foreach ($g in $grouped) {
            $sources = ($g.Group | Select-Object -ExpandProperty Source -Unique) -join ', '
            if (($g.Group | Select-Object -ExpandProperty Source -Unique).Count -ge 2) {
                $names = ($g.Group | ForEach-Object { "$($_.Source): $($_.Name)" }) -join '; '
                $results += New-AuditResult -Check 'GPO' -Status 'Warning' -Vulnerable `
                    -Finding "Same file referenced by multiple persistence mechanisms: $($g.Name)" `
                    -Detail ("Sources: $sources | $names") `
                    -Recommendation 'Correlation is the strongest surface signal here: one file linked from a service AND a task AND / OR a GPO is easy to miss by looking at each list separately. Check that file first.'
            }
        }
    } catch { }

    if ($results.Count -eq 0) {
        $results += New-AuditResult -Check 'GPO' -Status 'Pass' -Finding 'GPO / persistence check completed with no findings surfaced'
    }
    return $results
}


# ---- Check 10: DLL Hijacking ----
# Logic, approved before building:
#   A program that runs as SYSTEM / Admin / Highest loads DLLs from
#   its own folder first, then System32, then Windows, then PATH
#   folders. If any of those folders, or a DLL file in them, can be
#   written to by the current low-priv user, that user can plant a
#   file with the same name as a DLL the program loads, or replace
#   a DLL that is already there, and the program will load it with
#   the program's privileges next time it runs.
#   No DLL names are hardcoded. Every folder and every DLL in a
#   program folder is checked the same way, by writability, not
#   by name. No finding here decides a file is malicious - a
#   planted file and a legit file can have the same name. The
#   human decides, from the file, its signature, its hash and
#   where it came from.
#   What this check does NOT do: it does not run Process Monitor,
#   so it cannot say which DLL a program actually loads, or which
#   DLL it tries to load and does not find. That is manual work
#   with ProcMon (look for NAME NOT FOUND on .dll). It also does
#   not compare a DLL hash against a baseline - that is a
#   separate baseline-compare job: baseline says "this file
#   changed", this check says "someone could plant or replace
#   a file here in the first place".
#   Registry Run / RunOnce entries do NOT run as SYSTEM. They run
#   as the user who logs on, so a planted file there only runs
#   with admin privileges if an admin logs on. They are checked
#   and surfaced, but a writable folder for a Run entry alone is
#   Medium / No, not High / Yes, and the Detail says why.

function Test-FileWritableByLowPriv {
    param([string]$FilePath)
    # Same low-priv rule as Test-FolderWritableByLowPriv, applied
    # to one file instead of a folder. Returns $false quietly if
    # the file cannot be checked - a file that cannot be checked
    # is not proven writable and not proven safe.
    if (-not $FilePath) { return $false }
    if ($FilePath -match '[<>|?*]') { return $false }
    try {
        if (-not (Test-Path -LiteralPath $FilePath -ErrorAction SilentlyContinue)) { return $false }
        $acl = Get-Acl -LiteralPath $FilePath -ErrorAction Stop
        $lowPrivNames = @('Everyone', 'Authenticated Users', 'Users', 'BUILTIN\Users', 'NT AUTHORITY\Authenticated Users')
        foreach ($rule in $acl.Access) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            $identity = $rule.IdentityReference.Value
            $isLowPriv = $false
            foreach ($name in $lowPrivNames) {
                if ($identity -eq $name -or $identity -like "*\$name" -or $identity -like "*\Users") { $isLowPriv = $true }
            }
            if (-not $isLowPriv) { continue }
            if ($rule.FileSystemRights.ToString() -match 'Write|Modify|FullControl|CreateFiles|AppendData') { return $true }
        }
    } catch { }
    return $false
}

function Get-PrivilegedProgramCandidates {
    # One entry per program that could load a DLL with elevated
    # privileges. Sources: Services, Scheduled Tasks, Registry
    # Run / RunOnce. Each entry: ProgramName, Source, ExePath,
    # Folder, RunAs, RunLevel, IsPrivileged.
    # IsPrivileged is true only for SYSTEM / Admin / Highest.
    # Anything else is still returned, so its folders and DLLs
    # are surfaced, but it is never flagged High / Yes.
    $candidates = @()
    $seenExe = @()

    # Services: StartName is the account the service runs as.
    try {
        if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
            $services = Get-CimInstance -ClassName Win32_Service -ErrorAction Stop
            foreach ($svc in $services) {
                $pathName = ($svc.PathName | Out-String).Trim()
                if (-not $pathName) { continue }
                $parsed = Get-ExecutableFromPathName -PathName $pathName
                $binary = [Environment]::ExpandEnvironmentVariables($parsed.Binary)
                if (-not $binary -or $binary -match '(?i)\.(ps1|bat|cmd|vbs|js)$') { continue }
                if ($seenExe -contains $binary) { continue }
                $seenExe += $binary
                $runAs = ''
                try { $runAs = $svc.StartName } catch { }
                $isPriv = $false
                if ($runAs -match '(?i)SYSTEM|LocalSystem|Administrator') { $isPriv = $true }
                $folder = Split-Path -Path $binary -Parent -ErrorAction SilentlyContinue
                if (-not $folder) { continue }
                $candidates += [PSCustomObject]@{
                    ProgramName = $svc.Name; Source = 'Service'; ExePath = $binary
                    Folder = $folder; RunAs = $runAs; RunLevel = 'Service'; IsPrivileged = $isPriv
                    UnquotedFolders = @($parsed.UnquotedFolders)
                }
            }
        }
    } catch { }

    # Scheduled Tasks: Principal.UserId is the account, RunLevel
    # is Limited or Highest.
    try {
        if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
            $tasks = Get-ScheduledTask -ErrorAction Stop
            foreach ($task in $tasks) {
                foreach ($action in $task.Actions) {
                    $exe = $action.Execute
                    if (-not $exe) { continue }
                    $exeExpanded = [Environment]::ExpandEnvironmentVariables($exe)
                    if ($exeExpanded -match '(?i)\.(ps1|bat|cmd|vbs|js)$') { continue }
                    if ($seenExe -contains $exeExpanded) { continue }
                    $seenExe += $exeExpanded
                    $runAs = ''
                    try { $runAs = $task.Principal.UserId } catch { }
                    $runLevel = ''
                    try { $runLevel = $task.Principal.RunLevel } catch { }
                    $isPriv = $false
                    if ($runAs -match '(?i)SYSTEM|Administrator') { $isPriv = $true }
                    if ($runLevel -match '(?i)Highest') { $isPriv = $true }
                    $folder = Split-Path -Path $exeExpanded -Parent -ErrorAction SilentlyContinue
                    if (-not $folder) { continue }
                    $candidates += [PSCustomObject]@{
                        ProgramName = $task.TaskName; Source = 'ScheduledTask'; ExePath = $exeExpanded
                        Folder = $folder; RunAs = $runAs; RunLevel = $runLevel; IsPrivileged = $isPriv
                        UnquotedFolders = @()
                    }
                }
            }
        }
    } catch { }

    # Registry Run / RunOnce: HKLM runs for every user who logs
    # on, HKCU runs only for the current user. Neither runs as
    # SYSTEM. IsPrivileged stays $false here, so a writable
    # folder for a Run entry is surfaced as Medium / No, with
    # the Detail explaining it needs an admin logon to escalate.
    $runKeys = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Hive = 'HKLM Run' }
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Hive = 'HKLM RunOnce' }
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Hive = 'HKCU Run' }
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Hive = 'HKCU RunOnce' }
    )
    foreach ($rk in $runKeys) {
        try {
            $props = Get-ItemProperty -Path $rk.Path -ErrorAction Stop
            foreach ($prop in $props.PSObject.Properties) {
                if ($prop.Name -match '^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider)$') { continue }
                $value = "$($prop.Value)"
                if (-not $value) { continue }
                $refs = @(Get-ReferencedFileFromCommand -CommandText $value)
                if ($refs.Count -eq 0) {
                    $parsed = Get-ExecutableFromPathName -PathName $value
                    if ($parsed.Binary) { $refs = @($parsed.Binary) }
                }
                foreach ($ref in $refs) {
                    $refExpanded = [Environment]::ExpandEnvironmentVariables($ref)
                    if ($refExpanded -match '(?i)\.(ps1|bat|cmd|vbs|js)$') { continue }
                    if ($seenExe -contains $refExpanded) { continue }
                    $seenExe += $refExpanded
                    $folder = Split-Path -Path $refExpanded -Parent -ErrorAction SilentlyContinue
                    if (-not $folder) { continue }
                    $candidates += [PSCustomObject]@{
                        ProgramName = "$($rk.Hive): $($prop.Name)"; Source = 'RegistryRun'; ExePath = $refExpanded
                        Folder = $folder; RunAs = 'Logon user'; RunLevel = 'Logon'; IsPrivileged = $false
                        UnquotedFolders = @()
                    }
                }
            }
        } catch { }
    }
    return $candidates
}

function Invoke-DLLHijackCheck {
    $results = @()
    $flagged = 0
    $checkedPrograms = 0
    $checkedFolders = 0
    $checkedDlls = 0
    $seenFolders = @()
    $seenDlls = @()
    $seenTruncatedFolders = @()
    $seenUnquotedFolders = @()
    $seenGroupedFolders = @()
    $folderWritableByFolder = @{}
    $systemRoot = $env:SystemRoot
    $system32 = Join-Path $systemRoot 'System32'
    $sysWow64 = Join-Path $systemRoot 'SysWOW64'

    $candidates = @(Get-PrivilegedProgramCandidates)
    $checkedPrograms = $candidates.Count
    if ($candidates.Count -eq 0) {
        $results += New-AuditResult -Check 'DLLHijacking' -Status 'Info' -Finding 'No service / scheduled-task / registry-run programs found to check for DLL hijacking' -Detail 'Services, scheduled tasks and Run / RunOnce entries could not be enumerated, or none had an executable path.' -Recommendation 'Check that Get-CimInstance and Get-ScheduledTask work on this machine, then re-run this check.'
        return $results
    }

    # The other DLL search-order folders, checked once each,
    # not once per program: System32, Windows, and PATH folders.
    # A writable system folder is serious on its own, even
    # before any single program is considered.
    $searchFolders = @()
    $searchFolders += $system32
    $searchFolders += $systemRoot
    if ($sysWow64 -and (Test-Path -LiteralPath $sysWow64 -ErrorAction SilentlyContinue)) { $searchFolders += $sysWow64 }
    foreach ($p in ($env:Path -split ';' | Where-Object { $_ -and $_.Trim() -ne '' })) { $searchFolders += $p }
    $searchFolders = $searchFolders | Select-Object -Unique
    $anyPrivileged = ($candidates | Where-Object { $_.IsPrivileged }).Count -gt 0
    foreach ($sf in $searchFolders) {
        if (-not $sf) { continue }
        if (Test-FolderWritableByLowPriv -FolderPath $sf) {
            $flagged++
            if ($anyPrivileged) {
                $results += New-AuditResult -Check 'DLLHijacking' -Status 'Warning' -Vulnerable `
                    -Finding "Writable DLL search-order folder: $sf" `
                    -Detail "This folder is in the DLL search order (program folder, then System32, then Windows, then PATH). A privileged program looking for a DLL can load one from here. At least one program in this check runs as SYSTEM / Admin / Highest." `
                    -Recommendation ("Abuse - what an attacker could do with this, like most malware does: if anyone who is not an admin can write to '$sf', they can put a file there with the same name as a DLL a privileged program loads. The next time that program runs, Windows loads THEIR file instead, as SYSTEM / Admin. What to do next, in order: 1) Check who can write to it: Get-Acl '$sf'  2) List what is already in it: Get-ChildItem '$sf' -Filter *.dll  3) Tighten the ACLs so only Administrators / SYSTEM can write to it. If this folder is a PATH folder, remove it from PATH or move it somewhere only admins can write to.")
            } else {
                $results += New-AuditResult -Check 'DLLHijacking' -Status 'Warning' `
                    -Finding "Writable DLL search-order folder (no privileged program found): $sf" `
                    -Detail 'This folder is writable by the current user and is in the DLL search order, but no program in this check runs as SYSTEM / Admin / Highest, so it is not an escalation from here.' `
                    -Recommendation 'Surface only: tighten the ACLs anyway, and re-check after a privileged program is installed.'
            }
        }
    }

    foreach ($cand in $candidates) {
        $folder = $cand.Folder
        $program = $cand.ProgramName
        $runAs = $cand.RunAs
        $runLevel = $cand.RunLevel
        $targetFile = $cand.ExePath

        # 1. The program folder itself - first in the search order.
        if ($seenFolders -notcontains $folder) {
            $seenFolders += $folder
            $checkedFolders++
            $folderWritable = Test-FolderWritableByLowPriv -FolderPath $folder
            $folderWritableByFolder[$folder] = $folderWritable
            if ($folderWritable) {
                $flagged++
                if ($cand.IsPrivileged) {
                    $results += New-AuditResult -Check 'DLLHijacking' -Status 'Warning' -Vulnerable `
                        -Finding "DLL hijack - writable program folder: $program - runs $targetFile as $runAs ($runLevel) from $folder" `
                        -Detail ("Program: $program | Source: $($cand.Source) | Runs as: $runAs | RunLevel: $runLevel | Program folder: $folder | That folder is first in the DLL search order for this program, before System32.") `
                        -Recommendation ("Abuse - what an attacker could do with this, like most malware does: if anyone who is not an admin can write to '$folder', they can put a file there with the same name as a DLL '$targetFile' loads. The next time '$targetFile' runs, Windows loads THEIR file instead, as $runAs, at $runLevel. What to do next, in order: 1) Check who can write to it: Get-Acl '$folder'  2) List the DLLs already in it: Get-ChildItem '$folder' -Filter *.dll  3) Tighten the ACLs so only Administrators / SYSTEM can write to it. 4) If a DLL in there looks unfamiliar, check its signature and hash before trusting it. If the folder is a normal program folder and only admins can write to it, it is likely legit - do not delete the program.")
                } else {
                    $results += New-AuditResult -Check 'DLLHijacking' -Status 'Warning' `
                        -Finding "Writable program folder (not privileged): $program - runs $targetFile as $runAs ($runLevel) from $folder" `
                        -Detail ("Program: $program | Source: $($cand.Source) | Runs as: $runAs | RunLevel: $runLevel | Program folder: $folder | Registry Run entries run as the user who logs on, not as SYSTEM, so a file planted here only runs with admin privileges if an admin logs on.") `
                        -Recommendation 'Surface only: tighten the ACLs so only Administrators / SYSTEM can write to this folder, and check the DLLs in it once, as above.'
                }
            }
        }

        # 1b. Intermediate folders from an unquoted service path.
        # The program folder above is now the REAL folder, e.g.
        # C:\Program Files\Vuln Test\, not C:\. The intermediate
        # folders, e.g. C:\ and C:\Program Files\, are where Windows
        # would try a shorter .exe first. Flag a writable one once
        # per folder, labelled as intermediate, not as the program
        # folder - that is the planting spot for a file named after
        # the next path component, and it runs as the service account.
        $folderWritable = $folderWritableByFolder[$folder]
        foreach ($uf in @($cand.UnquotedFolders)) {
            if (-not $uf -or $seenUnquotedFolders -contains $uf) { continue }
            if ($uf -eq $folder) { continue }
            $seenUnquotedFolders += $uf
            if (Test-FolderWritableByLowPriv -FolderPath $uf) {
                $flagged++
                if ($cand.IsPrivileged) {
                    $results += New-AuditResult -Check 'DLLHijacking' -Status 'Warning' -Vulnerable `
                        -Finding "Unquoted path - intermediate folder writable: $program - runs $targetFile as $runAs ($runLevel), intermediate folder $uf" `
                        -Detail ("Program: $program | Source: $($cand.Source) | Runs as: $runAs | RunLevel: $runLevel | Real program: $targetFile | Real program folder: $folder | Intermediate folder: $uf | The service path is unquoted, so Windows tries a file named after the next path component in this folder first, before the real program.") `
                        -Recommendation ("Abuse - what an attacker could do with this: if anyone who is not an admin can write to '$uf', they can put a file there named after the next part of the program path, and the service will run THEIR file instead, as $runAs. What to do next: 1) Quote the service path, so Windows no longer tries the shorter names. 2) Tighten the ACLs on '$uf' so only Administrators / SYSTEM can write to it.")
                } else {
                    $results += New-AuditResult -Check 'DLLHijacking' -Status 'Warning' `
                        -Finding "Unquoted path - intermediate folder writable (not privileged): $program - intermediate folder $uf" `
                        -Detail ("Program: $program | Real program: $targetFile | Intermediate folder: $uf | Not a privileged program, so a planted file here runs only with the logon user's privileges.") `
                        -Recommendation 'Surface only: quote the path and tighten the ACLs on the intermediate folder.'
                }
            }
        }

        # 2. DLL files already in the program folder.
        # System folders hold hundreds of DLLs - enumerating
        # every one would flood the results. For System32 /
        # SysWOW64 / Windows, check folder writability only
        # (done above) and skip the per-DLL list, and say so.
        $isSystemFolder = ($folder -eq $system32) -or ($folder -eq $sysWow64) -or ($folder -eq $systemRoot)
        if ($isSystemFolder) { continue }
        try {
            $dlls = Get-ChildItem -LiteralPath $folder -Filter '*.dll' -ErrorAction SilentlyContinue
        } catch { $dlls = @() }
        $dllCount = @($dlls).Count
        # Writable DLLs first, so a writable DLL is never cut off
        # by the cap: test writability for every DLL in the folder,
        # sort writable first, then take the first 200. The cap is
        # 200, not 50, so large folders (e.g. 408 DLLs) are mostly
        # covered, and any writable DLL is always in the checked set.
        $dllInfos = @($dlls | ForEach-Object {
            [PSCustomObject]@{ Dll = $_; Writable = (Test-FileWritableByLowPriv -FilePath $_.FullName) }
        } | Sort-Object -Property @{ Expression = { $_.Writable }; Descending = $true })
        if ($dllCount -gt 200) {
            # One Info line per folder, not one per program sharing it.
            if ($seenTruncatedFolders -notcontains $folder) {
                $seenTruncatedFolders += $folder
                $results += New-AuditResult -Check 'DLLHijacking' -Status 'Info' `
                    -Finding "Many DLLs in program folder, only first 200 checked (writable DLLs first): $folder ($dllCount DLLs)" `
                    -Detail 'This check lists at most 200 DLLs per program folder, writable DLLs first, so the results stay readable. A writable DLL is never cut off by the cap. Check the rest manually with Get-ChildItem.' `
                    -Recommendation 'Run Get-ChildItem on the folder and check the remaining DLLs the same way - signature, company, version, and who can write to each file.'
            }
            $dllInfos = @($dllInfos | Select-Object -First 200)
        }
        # Grouping, FIX 2026-11-14: if the program folder is already
        # flagged as writable, every DLL in it inherits that
        # writability, so flagging each DLL individually floods the
        # results - 204 Highs for one folder with 250 DLLs, seen on
        # a real test. The folder finding already says "any DLL
        # planted here loads as SYSTEM", so one grouped finding per
        # folder/program, with the count and the first 5 DLLs listed,
        # says everything the 204 individual findings said, in one
        # line. Individual DLL findings are only used when the
        # folder itself is NOT writable, but that specific file is -
        # that is the case where the file finding adds new information.
        $writableDlls = @($dllInfos | Where-Object { $_.Writable })
        if ($folderWritable -and $writableDlls.Count -gt 0) {
            $checkedDlls += @($dllInfos).Count
            foreach ($di in $dllInfos) { if ($seenDlls -notcontains $di.Dll.FullName) { $seenDlls += $di.Dll.FullName } }
            if ($seenGroupedFolders -notcontains $folder) {
                $seenGroupedFolders += $folder
                $flagged++
                $firstFive = @($writableDlls | Select-Object -First 5 | ForEach-Object { $_.Dll.Name }) -join ', '
                $firstFivePaths = @($writableDlls | Select-Object -First 5 | ForEach-Object { $_.Dll.FullName }) -join '; '
                if ($cand.IsPrivileged) {
                    $results += New-AuditResult -Check 'DLLHijacking' -Status 'Warning' -Vulnerable `
                        -Finding "DLL hijack - writable program folder contains $($writableDlls.Count) writable DLLs: $program - $folder (first 5: $firstFive)" `
                        -Detail ("Program: $program | Source: $($cand.Source) | Runs as: $runAs | RunLevel: $runLevel | Program folder: $folder | Writable DLLs in this folder (among the first 200 checked, of $dllCount total): $($writableDlls.Count) | First 5: $firstFivePaths | The folder itself is already flagged as writable, so every DLL in it can be replaced or planted - they are grouped here instead of listed one by one.") `
                        -Recommendation ("Abuse - what an attacker could do with this: if anyone who is not an admin can write to '$folder', they can replace any DLL in it, or plant a new one with the same name as a DLL '$targetFile' loads. The next time '$targetFile' runs, Windows loads THEIR file instead, as $runAs, at $runLevel. What to do next: 1) Tighten the ACLs on '$folder' so only Administrators / SYSTEM can write to it. 2) List the DLLs in it and check any unfamiliar ones: Get-ChildItem '$folder' -Filter *.dll; Get-AuthenticodeSignature '<dll>'; Get-FileHash '<dll>'.")
                } else {
                    $results += New-AuditResult -Check 'DLLHijacking' -Status 'Warning' `
                        -Finding "Writable program folder contains $($writableDlls.Count) writable DLLs (not privileged): $program - $folder (first 5: $firstFive)" `
                        -Detail ("Program: $program | Source: $($cand.Source) | Runs as: $runAs | RunLevel: $runLevel | Program folder: $folder | Writable DLLs: $($writableDlls.Count) | First 5: $firstFivePaths | Registry Run entries run as the user who logs on, not as SYSTEM.") `
                        -Recommendation 'Surface only: tighten the ACLs on this folder, and check the DLLs in it once.'
                }
            }
            continue
        }
        foreach ($dllInfo in $dllInfos) {
            $dll = $dllInfo.Dll
            $dllPath = $dll.FullName
            if ($seenDlls -contains $dllPath) { continue }
            $seenDlls += $dllPath
            $checkedDlls++
            $surface = Get-FileSurface -FilePath $dllPath
            $fileWritable = $dllInfo.Writable
            if ($fileWritable) {
                $flagged++
                if ($cand.IsPrivileged) {
                    $results += New-AuditResult -Check 'DLLHijacking' -Status 'Warning' -Vulnerable `
                        -Finding "DLL hijack - writable DLL file: $program - $dllPath runs as $runAs ($runLevel)" `
                        -Detail ("Program: $program | Source: $($cand.Source) | Runs as: $runAs | RunLevel: $runLevel | DLL: $dllPath | File surface: $(Format-FileSurface -Surface $surface)") `
                        -Recommendation ("Abuse - what an attacker could do with this, like most malware does: if anyone who is not an admin can write to '$dllPath', they can replace that file with a file of the same name that runs THEIR code instead. The next time '$targetFile' runs, Windows loads the replaced file as $runAs, at $runLevel. What to do next, in order: 1) Check who can write to it: Get-Acl '$dllPath'  2) Check its signature and hash: Get-AuthenticodeSignature '$dllPath'; Get-FileHash '$dllPath'  3) Compare it against a known-good copy, or reinstall the program that owns it. 4) Tighten the ACLs so only Administrators / SYSTEM can write to it.")
                } else {
                    $results += New-AuditResult -Check 'DLLHijacking' -Status 'Warning' `
                        -Finding "Writable DLL file (not privileged): $program - $dllPath runs as $runAs ($runLevel)" `
                        -Detail ("Program: $program | Source: $($cand.Source) | Runs as: $runAs | RunLevel: $runLevel | DLL: $dllPath | File surface: $(Format-FileSurface -Surface $surface) | Registry Run entries run as the user who logs on, not as SYSTEM.") `
                        -Recommendation 'Surface only: tighten the ACLs on this file, and check its signature and hash once.'
                }
            } else {
                # Not writable: no finding. A DLL that the current
                # user cannot write to cannot be replaced by them,
                # so it is not a DLL-hijack path from here - even
                # if its signature / company / version is weak.
                # Flagging weak surface here produced 20+ Medium
                # noise findings for normal vendor DLLs (Chrome,
                # Edge, Intel, VMware) and drowned the real
                # signal. The file surface is still shown in the
                # Detail of any writable-DLL finding, above.
            }
        }
    }

    if ($flagged -eq 0) {
        $results += New-AuditResult -Check 'DLLHijacking' -Status 'Pass' -Finding 'No writable DLL search folders, writable program folders, or writable DLLs found for privileged programs' -Detail ("Programs checked: $checkedPrograms | Program folders checked: $checkedFolders | DLL files checked: $checkedDlls") -Recommendation 'Re-run after installing new software, or after changing folder permissions.'
    } else {
        $results += New-AuditResult -Check 'DLLHijacking' -Status 'Info' -Finding "DLL Hijacking check summary: $checkedPrograms programs, $checkedFolders folders, $checkedDlls DLLs checked" -Detail 'This check does not use Process Monitor, so it cannot say which DLL a program actually loads, or which DLL it tries to load and does not find. Use ProcMon (NAME NOT FOUND on .dll) for that, manually.' -Recommendation 'Use ProcMon on a program flagged here to see which DLLs it actually tries to load.'
    }
    return $results
}

function Convert-NetworkResults {
    # The Risk / Exploitable columns are the local privilege-escalation
    # model (can the current user escalate with this?). That question
    # does not apply to another host, so the Network checks (12 Host
    # Discovery and 13 Port Scan) show Exploitable as not applicable.
    # A clean host is information, not a risk, so a Pass shows as
    # Info - it is still counted in the summary tally, which only
    # adds up High + Medium + Low + Info.
    param([array]$Results)
    foreach ($r in $Results) {
        $r.Exploitable = 'n/a'
        if ($r.Status -eq 'Pass') { $r.Risk = 'Info' }
    }
    return ,$Results
}

function Get-PrivateNetworkCandidates {
    # Lists every usable private IPv4 interface, so the user can choose
    # which subnet to scan when the machine has more than one NIC.
    # Returns an array of candidate objects (Address, IPAddress,
    # PrefixLength, InterfaceAlias, Mask, Network, Subnet, IsDefault).
    # Throws if no private IPv4 address is found on any interface.
    $defaultRoute = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
    $candidates = @()
    foreach ($addr in (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' })) {
        $a = $addr.IPAddress
        if (-not ($a -match '^10\.' -or $a -match '^192\.168\.' -or $a -match '^172\.(1[6-9]|2[0-9]|3[01])\.')) { continue }
        $oct = [System.Net.IPAddress]::Parse($a).GetAddressBytes()
        $m = [byte[]]::new(4)
        for ($i = 0; $i -lt 4; $i++) {
            $bits = [Math]::Max(0, [Math]::Min(8, [int]$addr.PrefixLength - ($i * 8)))
            $m[$i] = [byte]$(if ($bits -eq 0) { 0 } else { (256 - (1 -shl (8 - $bits))) })
        }
        $net = [byte[]]::new(4)
        for ($i = 0; $i -lt 4; $i++) { $net[$i] = [byte]($oct[$i] -band $m[$i]) }
        $candidates += [PSCustomObject]@{
            Address = $addr
            IPAddress = $a
            PrefixLength = $addr.PrefixLength
            InterfaceAlias = $addr.InterfaceAlias
            Mask = $m
            Network = $net
            Subnet = '{0}/{1}' -f ([System.Net.IPAddress]::new($net).ToString()), $addr.PrefixLength
            IsDefault = ($null -ne $defaultRoute -and $addr.InterfaceIndex -eq $defaultRoute.InterfaceIndex)
        }
    }
    if (-not $candidates.Count) { throw 'No private IPv4 address found on any interface.' }
    return ,$candidates
}

function Select-PrivateNetworkCandidate {
    # When there is one private network, return it. When there are
    # more, list them (default route marked) and let the user pick.
    # Returns the chosen candidate, or $null if the user did not
    # pick a valid number.
    param([array]$Candidates)
    if ($Candidates.Count -eq 1) { return $Candidates[0] }
    Write-Host '' -ForegroundColor Yellow
    Write-Host 'More than one private network found. Choose which one to scan:' -ForegroundColor Yellow
    for ($i = 0; $i -lt $Candidates.Count; $i++) {
        $tag = if ($Candidates[$i].IsDefault) { ' (default route)' } else { '' }
        Write-Host ("  [{0}] {1} - {2} ({3}){4}" -f ($i + 1), $Candidates[$i].InterfaceAlias, $Candidates[$i].IPAddress, $Candidates[$i].Subnet, $tag) -ForegroundColor Yellow
    }
    $pick = Read-Host 'Enter the number of the network to scan'
    $n = 0
    if (-not [int]::TryParse($pick.Trim(), [ref]$n) -or $n -lt 1 -or $n -gt $Candidates.Count) { return $null }
    return $Candidates[$n - 1]
}

function Get-NetworkBytes {
    # Given an IPv4 address string and a prefix length, returns
    # @{ Mask = [byte[]]; Network = [byte[]] } for that CIDR.
    param([string]$IPAddress, [int]$PrefixLength)
    $oct = [System.Net.IPAddress]::Parse($IPAddress).GetAddressBytes()
    $m = [byte[]]::new(4)
    for ($i = 0; $i -lt 4; $i++) {
        $bits = [Math]::Max(0, [Math]::Min(8, $PrefixLength - ($i * 8)))
        $m[$i] = [byte]$(if ($bits -eq 0) { 0 } else { (256 - (1 -shl (8 - $bits))) })
    }
    $net = [byte[]]::new(4)
    for ($i = 0; $i -lt 4; $i++) { $net[$i] = [byte]($oct[$i] -band $m[$i]) }
    return @{ Mask = $m; Network = $net }
}

function Test-PrivateIPv4 {
    # True only for a private IPv4 address: 10/8, 172.16/12, 192.168/16.
    # Loopback and link-local are not private and return false.
    param([string]$IPAddress)
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($IPAddress, [ref]$ip)) { return $false }
    if ($ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $a = $ip.ToString()
    return ($a -match '^10\.' -or $a -match '^192\.168\.' -or $a -match '^172\.(1[6-9]|2[0-9]|3[01])\.')
}

function Get-LiveHostsInSubnet {
    # Discovers live hosts in a confirmed private subnet: nmap -sn if
    # installed, else a PowerShell ping sweep, plus ARP entries that
    # fall inside the subnet. Returns @{ Hosts = @(...); Info = @(...);
    # TooLarge = $true/$false }. Info holds Info results (nmap missing,
    # discovery failed, ARP unreadable). TooLarge is true when the
    # range is too large for the PowerShell fallback, in which case
    # Hosts is empty and Info explains it.
    param(
        [byte[]]$Network,
        [byte[]]$Mask,
        [int]$PrefixLength,
        [int]$InterfaceIndex,
        [string]$Subnet,
        [string]$CheckName
    )
    $info = @()
    $hosts = @()
    $nmap = Get-Command nmap.exe, nmap -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($nmap) {
        Write-Host 'Discovering hosts with nmap; scope is the confirmed range.'
        $output = @(& $nmap.Source -sn -n $Subnet 2>&1)
        if ($LASTEXITCODE -ne 0) {
            $info += New-AuditResult -Check $CheckName -Status 'Info' -Finding 'nmap discovery failed' -Detail (($output | Out-String).Trim()) -Recommendation 'Check nmap availability; the PowerShell ping and ARP fallback will be used.'
        } else {
            foreach ($line in $output) { if ($line -match '^Nmap scan report for (?:.+?\s+\()?((?:\d{1,3}\.){3}\d{1,3})\)?$') { $hosts += $Matches[1] } }
        }
    } else {
        $info += New-AuditResult -Check $CheckName -Status 'Info' -Finding 'nmap is not installed; using the PowerShell fallback' -Detail 'The fallback uses parallel ping jobs for discovery.' -Recommendation 'Install nmap to use its more efficient discovery and connect-scan engine.'
        # Bound fallback discovery concurrency and keep all targets inside the confirmed CIDR.
        $hostCount = [Math]::Pow(2, 32 - $PrefixLength)
        if ($hostCount -gt 65536) {
            $info += New-AuditResult -Check $CheckName -Status 'Info' -Finding 'Range too large for the PowerShell fallback' -Detail ("Confirmed range {0} contains {1} addresses." -f $Subnet, $hostCount) -Recommendation 'Install nmap or use a smaller private subnet.'
            return @{ Hosts = @(); Info = $info; TooLarge = $true }
        }
        $base = [System.BitConverter]::ToUInt32([byte[]]@($Network[3],$Network[2],$Network[1],$Network[0]), 0)
        $addresses = @()
        for ($n = 1; $n -lt ($hostCount - 1); $n++) { $v = [System.BitConverter]::GetBytes([uint32]($base + $n)); $addresses += ('{0}.{1}.{2}.{3}' -f $v[3],$v[2],$v[1],$v[0]) }
        $batchSize = 32
        for ($wave = 0; $wave -lt $addresses.Count; $wave += ($batchSize * 16)) {
            $jobs = @()
            for ($start = $wave; $start -lt [Math]::Min($wave + ($batchSize * 16), $addresses.Count); $start += $batchSize) {
                $end = [Math]::Min($start + $batchSize - 1, $addresses.Count - 1)
                $batch = @($addresses[$start..$end])
                $jobs += Start-Job -ArgumentList (,$batch) -ScriptBlock { param($items) foreach ($target in $items) { if (Test-Connection -ComputerName $target -Count 1 -Quiet -ErrorAction SilentlyContinue) { $target } } }
            }
            foreach ($job in $jobs) { $hosts += @(Wait-Job $job | Receive-Job); Remove-Job $job }
        }
    }
    # Include only ARP entries that fall within the derived subnet.
    try {
        foreach ($entry in (Get-NetNeighbor -AddressFamily IPv4 -InterfaceIndex $InterfaceIndex -ErrorAction Stop | Where-Object { $_.State -notin @('Unreachable','Incomplete') })) {
            $b = [System.Net.IPAddress]::Parse($entry.IPAddress).GetAddressBytes(); $inside = $true
            for ($i=0; $i -lt 4; $i++) { if (($b[$i] -band $Mask[$i]) -ne $Network[$i]) { $inside = $false } }
            if ($inside) { $hosts += $entry.IPAddress }
        }
    } catch { $info += New-AuditResult -Check $CheckName -Status 'Info' -Finding 'ARP neighbor table could not be read' -Detail $_.Exception.Message -Recommendation 'Review host discovery coverage; ping discovery may still have found hosts.' }
    $hosts = @($hosts | Sort-Object -Unique)
    return @{ Hosts = $hosts; Info = $info; TooLarge = $false }
}

function Invoke-HostDiscoveryCheck {
    # Check 12 - Host Discovery only. Lists live hosts in a confirmed
    # private subnet. Sends ping traffic (and reads the local ARP
    # table). No port scan. This check is deliberately separate from
    # $AllChecks. It sends traffic.
    $results = @()
    # List every usable private IPv4 interface so the user can choose
    # which subnet to scan when the machine has more than one NIC.
    try {
        $candidates = Get-PrivateNetworkCandidates
    } catch {
        return ,(Convert-NetworkResults @(New-AuditResult -Check 'HostDiscovery' -Status 'Error' -Finding 'Could not safely derive a private IPv4 subnet' -Detail $_.Exception.Message -Recommendation 'Check the active network adapter and its IPv4 configuration.'))
    }
    $chosen = Select-PrivateNetworkCandidate -Candidates $candidates
    if (-not $chosen) {
        return ,(Convert-NetworkResults @(New-AuditResult -Check 'HostDiscovery' -Status 'Info' -Finding 'Host discovery cancelled; no valid network was chosen' -Detail ("Found {0} private networks." -f $candidates.Count) -Recommendation 'Run the check again and enter the number of the private network you are authorized to scan.'))
    }
    $ip = $chosen.Address
    $mask = $chosen.Mask
    $network = $chosen.Network
    $subnet = $chosen.Subnet
    $addrText = $chosen.IPAddress

    Write-Host '' -ForegroundColor Yellow
    Write-Host 'HOST DISCOVERY: this sends ping traffic.' -ForegroundColor Yellow
    Write-Host 'Only scan a network you own or have written permission to test.' -ForegroundColor Yellow
    Write-Host ("Derived range: {0} (local address {1})" -f $subnet, $addrText) -ForegroundColor Yellow
    Write-Host 'This lists live hosts only. No port scan is done here - use Check 13 for that.' -ForegroundColor Yellow
    $answer = Read-Host ("Type {0} exactly to confirm this range" -f $subnet)
    if ($answer -cne $subnet) {
        return ,(Convert-NetworkResults @(New-AuditResult -Check 'HostDiscovery' -Status 'Info' -Finding 'Host discovery cancelled; range was not confirmed' -Detail ("Derived range: {0}" -f $subnet) -Recommendation 'Run the check again and confirm the displayed private range if you are authorized to scan it.'))
    }

    $discovery = Get-LiveHostsInSubnet -Network $network -Mask $mask -PrefixLength ([int]$ip.PrefixLength) -InterfaceIndex $ip.InterfaceIndex -Subnet $subnet -CheckName 'HostDiscovery'
    $results += $discovery.Info
    if ($discovery.TooLarge) {
        return ,(Convert-NetworkResults $results)
    }
    $hosts = $discovery.Hosts
    if (-not $hosts.Count) {
        $results += New-AuditResult -Check 'HostDiscovery' -Status 'Pass' -Finding 'No other responding hosts found in the confirmed range' -Detail ("Range: {0}. Discovery may miss hosts that block ping and have no ARP entry." -f $subnet) -Recommendation 'Review router or firewall client lists if you expect other devices.'
        return ,(Convert-NetworkResults $results)
    }
    $results += New-AuditResult -Check 'HostDiscovery' -Status 'Info' -Finding ("Discovered {0} host(s) in {1}" -f $hosts.Count,$subnet) -Detail 'Only the confirmed private range was used. Hosts alone do not say what services they run - use Check 13 to check ports.' -Recommendation 'Review each host below; a responding host is not itself a finding.'
    foreach ($hostIp in $hosts) {
        $hostName = $hostIp
        try {
            # Use cached A records only so name display does not send DNS traffic outside the confirmed range.
            $cached = Get-DnsClientCache -ErrorAction Stop | Where-Object { $_.Data -eq $hostIp -and $_.Entry -eq 'A' } | Select-Object -First 1
            if ($cached) { $hostName = $cached.Name }
        } catch { }
        if ($hostName -and $hostName -ne $hostIp) {
            $finding = "{0} ({1})" -f $hostIp, $hostName
        } else {
            $finding = $hostIp
        }
        $results += New-AuditResult -Check 'HostDiscovery' -Status 'Info' -Finding $finding -Detail ("Live host in {0}. Found by ping sweep or ARP entry." -f $subnet) -Recommendation 'No action from discovery alone; use Check 13 to check its ports if you are authorized.'
    }
    return ,(Convert-NetworkResults $results)
}

function Invoke-PortScanCheck {
    # Check 13 - Port Scan only. You enter a target (one private IP or
    # a subnet) and the ports as a comma-separated list, or press Enter
    # for the default 14 ports. TCP connect only, no banner grab, no
    # login, no UDP. This check is deliberately separate from $AllChecks.
    # It sends traffic.
    $defaultPorts = @(21, 22, 23, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080)
    $service = @{21='FTP';22='SSH';23='Telnet';80='HTTP';135='RPC';139='NetBIOS';443='HTTPS';445='SMB';1433='MSSQL';3306='MySQL';3389='RDP';5432='PostgreSQL';5900='VNC';8080='HTTP proxy / alternate web'}
    $results = @()
    # List the private networks on this machine, so the user can see
    # which subnets are local before typing a target.
    try {
        $candidates = Get-PrivateNetworkCandidates
    } catch {
        return ,(Convert-NetworkResults @(New-AuditResult -Check 'PortScan' -Status 'Error' -Finding 'Could not safely derive a private IPv4 subnet' -Detail $_.Exception.Message -Recommendation 'Check the active network adapter and its IPv4 configuration.'))
    }
    Write-Host '' -ForegroundColor Yellow
    Write-Host 'Private networks on this machine:' -ForegroundColor Yellow
    for ($i = 0; $i -lt $candidates.Count; $i++) {
        $tag = if ($candidates[$i].IsDefault) { ' (default route)' } else { '' }
        Write-Host ("  [{0}] {1} - {2} ({3}){4}" -f ($i + 1), $candidates[$i].InterfaceAlias, $candidates[$i].IPAddress, $candidates[$i].Subnet, $tag) -ForegroundColor Yellow
    }
    Write-Host '' -ForegroundColor Yellow
    Write-Host 'PORT SCAN: this sends TCP connection traffic.' -ForegroundColor Yellow
    Write-Host 'Only scan a target you own or have written permission to test.' -ForegroundColor Yellow

    # Target: one private IP, or a private subnet in CIDR form.
    # Re-prompt until the target parses and is private.
    $targetText = ''
    $targetIp = ''
    $targetSubnet = ''
    $targetNetwork = $null
    $targetMask = $null
    $targetPrefix = 0
    $targetInterfaceIndex = 0
    while ($true) {
        $raw = Read-Host 'Enter a target - one private IP (e.g. 192.168.1.5) or a subnet (e.g. 192.168.1.0/24)'
        $targetText = $raw.Trim()
        if (-not $targetText) {
            Write-Host 'No target entered. Enter one private IP or one subnet.' -ForegroundColor Yellow
            continue
        }
        # Single IP?
        $parsedIp = $null
        if ([System.Net.IPAddress]::TryParse($targetText, [ref]$parsedIp) -and $parsedIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
            if (-not (Test-PrivateIPv4 -IPAddress $targetText)) {
                Write-Host ("'{0}' is not a private IPv4 address. Only 10/8, 172.16/12 and 192.168/16 are allowed." -f $targetText) -ForegroundColor Yellow
                continue
            }
            $targetIp = $parsedIp.ToString()
            $targetSubnet = ''
            break
        }
        # Subnet in CIDR form?
        if ($targetText -match '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(\d{1,2})$') {
            $netIp = $Matches[1]
            $prefix = [int]$Matches[2]
            $parsedNet = $null
            if ($prefix -lt 0 -or $prefix -gt 32 -or -not [System.Net.IPAddress]::TryParse($netIp, [ref]$parsedNet) -or $parsedNet.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
                Write-Host ("'{0}' is not a valid subnet. Use CIDR form, e.g. 192.168.1.0/24, with a prefix of 0-32." -f $targetText) -ForegroundColor Yellow
                continue
            }
            if (-not (Test-PrivateIPv4 -IPAddress $netIp)) {
                Write-Host ("'{0}' is not a private subnet. Only 10/8, 172.16/12 and 192.168/16 are allowed." -f $targetText) -ForegroundColor Yellow
                continue
            }
            $bytes = Get-NetworkBytes -IPAddress $netIp -PrefixLength $prefix
            $targetNetwork = $bytes.Network
            $targetMask = $bytes.Mask
            $targetPrefix = $prefix
            $targetSubnet = '{0}/{1}' -f ([System.Net.IPAddress]::new($targetNetwork).ToString()), $prefix
            $targetText = $targetSubnet
            # Use the local interface whose subnet contains this target,
            # for the ARP lookup. Fall back to the default-route interface.
            $targetInterfaceIndex = 0
            foreach ($c in $candidates) {
                $b = [System.Net.IPAddress]::Parse($c.IPAddress).GetAddressBytes()
                $inside = $true
                for ($i = 0; $i -lt 4; $i++) { if (($b[$i] -band $targetMask[$i]) -ne $targetNetwork[$i]) { $inside = $false } }
                if ($inside) { $targetInterfaceIndex = $c.Address.InterfaceIndex; break }
            }
            if (-not $targetInterfaceIndex) {
                $def = $candidates | Where-Object { $_.IsDefault } | Select-Object -First 1
                if ($def) { $targetInterfaceIndex = $def.Address.InterfaceIndex } else { $targetInterfaceIndex = $candidates[0].Address.InterfaceIndex }
            }
            break
        }
        Write-Host ("'{0}' is not a private IP or a subnet. Enter one private IP (e.g. 192.168.1.5) or a subnet (e.g. 192.168.1.0/24)." -f $targetText) -ForegroundColor Yellow
    }

    Write-Host '' -ForegroundColor Yellow
    if ($targetIp) {
        Write-Host ("Target: {0}" -f $targetIp) -ForegroundColor Yellow
    } else {
        Write-Host ("Target range: {0}" -f $targetSubnet) -ForegroundColor Yellow
    }
    # Ports: comma-separated list, "all" for 1-65535, or press Enter
    # for the default 14. Every port must be a number from 1 to
    # 65535. Bad input is rejected with a clear message and the
    # user is asked again.
    $ports = @()
    $isAllPorts = $false
    while ($true) {
        $portRaw = Read-Host 'Enter ports as a comma-separated list (e.g. 22,80,443), "all" for ports 1-65535, or press Enter for the default 14 ports'
        if (-not $portRaw -or -not $portRaw.Trim()) {
            $ports = $defaultPorts
            break
        }
        if ($portRaw.Trim() -ieq 'all') {
            $ports = 1..65535
            $isAllPorts = $true
            break
        }
        $parsed = @()
        $bad = @()
        foreach ($tok in ($portRaw -split ',')) {
            $t = $tok.Trim()
            $v = 0
            if (-not $t -or -not [int]::TryParse($t, [ref]$v) -or $v -lt 1 -or $v -gt 65535) {
                $bad += $t
            } else {
                $parsed += $v
            }
        }
        if ($bad.Count -gt 0) {
            Write-Host ("Invalid port(s): {0}. Each port must be a number from 1 to 65535, separated by commas." -f ($bad -join ', ')) -ForegroundColor Yellow
            continue
        }
        if (-not $parsed.Count) {
            Write-Host 'No ports entered. Enter ports as a comma-separated list, "all" for ports 1-65535, or press Enter for the default 14 ports.' -ForegroundColor Yellow
            continue
        }
        $ports = @($parsed | Sort-Object -Unique)
        break
    }
    if ($isAllPorts) {
        Write-Host 'Ports to check (TCP connect only): all (1-65535)' -ForegroundColor Yellow
        Write-Host 'This scans all TCP ports 1-65535. UDP is not checked.' -ForegroundColor Yellow
    } else {
        $portList = ($ports | ForEach-Object { if ($service.ContainsKey($_)) { '{0} ({1})' -f $_, $service[$_] } else { '{0}' -f $_ } }) -join ', '
        Write-Host ("Ports to check (TCP connect only): {0}" -f $portList) -ForegroundColor Yellow
        Write-Host 'This is not a full port scan. Services on other ports and UDP are not checked.' -ForegroundColor Yellow
    }

    $nmap = Get-Command nmap.exe, nmap -ErrorAction SilentlyContinue | Select-Object -First 1
    $hosts = @()
    if ($targetIp) {
        $hosts = @($targetIp)
        if (-not $nmap) {
            $results += New-AuditResult -Check 'PortScan' -Status 'Info' -Finding 'nmap is not installed; using the PowerShell fallback' -Detail 'The fallback uses TCP connect checks for the ports you entered.' -Recommendation 'Install nmap to use its more efficient connect-scan engine.'
        }
    } else {
        $discovery = Get-LiveHostsInSubnet -Network $targetNetwork -Mask $targetMask -PrefixLength $targetPrefix -InterfaceIndex $targetInterfaceIndex -Subnet $targetSubnet -CheckName 'PortScan'
        $results += $discovery.Info
        if ($discovery.TooLarge) {
            return ,(Convert-NetworkResults $results)
        }
        $hosts = $discovery.Hosts
        if (-not $hosts.Count) {
            $results += New-AuditResult -Check 'PortScan' -Status 'Pass' -Finding 'No other responding hosts found in the confirmed range' -Detail ("Range: {0}. Discovery may miss hosts that block ping and have no ARP entry." -f $targetSubnet) -Recommendation 'Review router or firewall client lists if you expect other devices.'
            return ,(Convert-NetworkResults $results)
        }
        $results += New-AuditResult -Check 'PortScan' -Status 'Info' -Finding ("Discovered {0} host(s) in {1}" -f $hosts.Count,$targetSubnet) -Detail $(if ($isAllPorts) { 'Only the confirmed private range was used. This scans all TCP ports 1-65535. UDP is not checked.' } else { 'Only the confirmed private range was used. This checks only the ports you entered and does not scan all ports or UDP.' }) -Recommendation 'Review each host and open port below; a valid use does not establish that a service is safe.'
    }

    $fallbackOpen = @{}
    if (-not $nmap) {
        # Native PowerShell fallback. Split the port list into chunks
        # of 4096 so a full 1-65535 scan runs in parallel (one job
        # per host + chunk) instead of one port at a time. A small
        # list stays in a single chunk, so a focused check is
        # unchanged. Run up to 16 scans concurrently. Each TCP
        # connect has a 700 ms timeout.
        $chunkSize = 4096
        $workItems = @()
        for ($i = 0; $i -lt $ports.Count; $i += $chunkSize) {
            $end = [Math]::Min($i + $chunkSize - 1, $ports.Count - 1)
            $chunk = @($ports[$i..$end])
            foreach ($target in $hosts) {
                $workItems += @{ Target = $target; Ports = $chunk }
            }
        }
        for ($start = 0; $start -lt $workItems.Count; $start += 16) {
            $end = [Math]::Min($start + 15, $workItems.Count - 1)
            $batch = @($workItems[$start..$end])
            $jobs = @()
            foreach ($item in $batch) {
                # Pass the chunk as one argument: the comma already
                # nests it as a single element. Do NOT wrap it as
                # (,$chunk) - that adds a second level, so $portList
                # becomes an array holding the port list, [int]$p
                # fails, and no open port is ever reported.
                $jobs += Start-Job -ArgumentList $item.Target, $item.Ports -ScriptBlock {
                    param($targetIp, $portList)
                    foreach ($p in $portList) {
                        $tcp = New-Object System.Net.Sockets.TcpClient
                        try {
                            $ar = $tcp.BeginConnect($targetIp, [int]$p, $null, $null)
                            if ($ar.AsyncWaitHandle.WaitOne(700, $false)) {
                                try { $tcp.EndConnect($ar); "$targetIp|$p" } catch { }
                            }
                        } catch { } finally { $tcp.Close() }
                    }
                }
            }
            foreach ($job in $jobs) {
                foreach ($line in (Wait-Job $job | Receive-Job)) {
                    $parts = $line -split '\|'
                    if ($parts.Count -eq 2) { $fallbackOpen[($parts[0] + '|' + $parts[1])] = $true }
                }
                Remove-Job $job
            }
        }
    }

    $portArg = if ($isAllPorts) { '1-65535' } else { ($ports -join ',') }
    foreach ($hostIp in $hosts) {
        $hostName = $hostIp
        try {
            # Use cached A records only so name display does not send DNS traffic outside the confirmed range.
            $cached = Get-DnsClientCache -ErrorAction Stop | Where-Object { $_.Data -eq $hostIp -and $_.Entry -eq 'A' } | Select-Object -First 1
            if ($cached) { $hostName = $cached.Name }
        } catch { }
        $open = @()
        if ($nmap) {
            $scan = @(& $nmap.Source -sT -Pn -n --open -p $portArg $hostIp 2>&1)
            if ($LASTEXITCODE -eq 0) { foreach ($line in $scan) { if ($line -match '^\s*(\d+)/tcp\s+open\b') { $open += [int]$Matches[1] } } }
            else { $results += New-AuditResult -Check 'PortScan' -Status 'Info' -Finding ("Port scan incomplete for {0}" -f $hostIp) -Detail (($scan | Out-String).Trim()) -Recommendation 'Treat this host as partially checked; review it with nmap or the network administrator.' }
        } else {
            foreach ($port in $ports) { if ($fallbackOpen.ContainsKey($hostIp + '|' + $port)) { $open += $port } }
        }
        if (-not $open.Count) {
            $results += New-AuditResult -Check 'PortScan' -Status 'Pass' -Finding ("{0} ({1}): none of the listed TCP ports were open" -f $hostIp,$hostName) -Detail $(if ($isAllPorts) { 'All TCP ports 1-65535 were checked. UDP was not checked.' } else { 'This is not a full port scan. Services on other ports and UDP were not checked.' }) -Recommendation 'No action from this focused check; review the host inventory and firewall policy.'
        } else {
            foreach ($port in ($open | Sort-Object -Unique)) {
                $severity = if ($port -in @(23,445,3389)) { 'High' } else { 'Medium' }
                $svcName = $service[$port]
                if ($svcName) { $portLabel = "{0}/tcp open ({1})" -f $port, $svcName } else { $portLabel = "{0}/tcp open" -f $port }
                $portLine = if ($svcName) { "Port: $port/tcp ($svcName)" } else { "Port: $port/tcp" }
                $detail = "Host: $hostIp ($hostName)`n$portLine`nAbuse scenario: a network user may be able to reach this service; impact depends on configuration, patching, and authentication.`nHow to check: confirm the service is expected, verify its authentication and patch level, and review the host firewall scope.`nCoverage: TCP connect only; no login, payload, banner grab, version detection, UDP$(if ($isAllPorts) { '.' } else { ', or other ports.' })"
                $result = New-AuditResult -Check 'PortScan' -Status 'Warning' -Finding ("{0} ({1}): {2}" -f $hostIp,$hostName,$portLabel) -Detail $detail -Recommendation 'Disable or restrict the service if it is not needed. If expected, verify strong authentication, current patches, and access limited to required devices.'
                $result.Risk = $severity
                $results += $result
            }
        }
    }
    return ,(Convert-NetworkResults $results)
}

# ---- Check 14: Credential Search ----
# Logic:
#   An auditor's biggest risk is not a clever hiding spot, it is a
#   whole area they never thought to look in. This check walks every
#   known place credentials and secrets live on a Windows machine,
#   so the auditor does not have to go through them one by one.
#   It folds in the CredAudit v2 credential-file checks (existence,
#   counts, permissions) instead of building a second search.
#   A. Credential files and stores - existence and permissions only,
#      never contents: Unattend / Sysprep, SSH private keys, cloud
#      CLI credentials, .git-credentials, _netrc, KeePass databases,
#      WinSCP / FileZilla / mRemoteNG / VNC configs.
#   B. Secrets inside configs and scripts - keyword scan, scoped to
#      the user profile, %ProgramData%, C:\inetpub and script folders,
#      text files only, files over 1 MB skipped, whole scan stops at
#      a 120-second cap and says what was not scanned. Reports file,
#      line number and keyword matched - NEVER the line content,
#      never the secret value.
#   C. Registry and Windows stores - AutoLogon DefaultPassword
#      existence only, PuTTY / WinSCP sessions, cmdkey target names
#      only, saved RDP servers, Wi-Fi profile names only, GPP
#      cpassword files (existence only, never decrypted).
#   D. Install and server leftovers - IIS applicationHost.config and
#      Panther / install leftovers.
#   Grading is by WHO CAN READ IT, from the current user's point of
#   view - the same way the DLL check grades by who can write it.
#   A plaintext secret a low-priv user can read is High; the same
#   file readable only by admins is Medium / AlreadyAdmin; an
#   encrypted store that exists, or a keyword hit that cannot be
#   confirmed as a real secret, is Medium / No.
#   What this check does NOT do: no DPAPI decryption (browser logins
#   and Credential Manager secrets are existence only), nothing in
#   memory, no full-disk grep. The promise is complete coverage of
#   the known areas, not a search of everything.
#   No finding here decides a file is malicious - a planted file
#   and a legit file can have the same name. The human decides,
#   from the file, its ACL, and where it came from.

function Test-FileReadableByLowPriv {
    param([string]$FilePath)
    # Mirror of Test-FolderWritableByLowPriv, for Read instead of
    # Write. True when Everyone / Authenticated Users / Users can
    # read the file. A file whose ACL cannot be read at all returns
    # $false and is recorded in $Script:CredentialSearchUnchecked,
    # so the check surfaces it as Info instead of hiding it.
    if (-not $FilePath) { return $false }
    try {
        if (-not (Test-Path -LiteralPath $FilePath -ErrorAction SilentlyContinue)) { return $false }
        $acl = Get-Acl -LiteralPath $FilePath -ErrorAction Stop
        $lowPrivNames = @('Everyone', 'Authenticated Users', 'Users', 'BUILTIN\Users', 'NT AUTHORITY\Authenticated Users')
        foreach ($rule in $acl.Access) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            $identity = $rule.IdentityReference.Value
            $isLowPriv = $false
            foreach ($name in $lowPrivNames) {
                if ($identity -eq $name -or $identity -like "*\$name" -or $identity -like "*\Users") { $isLowPriv = $true }
            }
            if (-not $isLowPriv) { continue }
            if ($rule.FileSystemRights.ToString() -match 'Read|FullControl|Modify') { return $true }
        }
    } catch {
        if ($null -ne $Script:CredentialSearchUnchecked -and $Script:CredentialSearchUnchecked -notcontains $FilePath) {
            $Script:CredentialSearchUnchecked += $FilePath
        }
        return $false
    }
    return $false
}

function Test-FileIsText {
    param([string]$FilePath)
    # Content-based text test - no extension list. Reads the first
    # 8 KB and treats the file as text only if there is no null
    # byte in it. Binary files (executables, images, archives,
    # SQLite) carry nulls early, so they are skipped; .py, .js,
    # .md, .csv and any other text file gets in without being
    # named here. UTF-16 files start with a BOM (FF FE / FE FF)
    # and their ASCII bytes carry nulls, so the BOM is checked
    # first and counts as text. An empty file counts as text.
    try {
        $fs = [System.IO.File]::OpenRead($FilePath)
        try {
            $buf = New-Object byte[] 8192
            $read = $fs.Read($buf, 0, 8192)
            if ($read -eq 0) { return $true }
            $bytes = $buf[0..($read - 1)]
        } finally { $fs.Close() }
    } catch { return $false }
    if ($bytes.Count -ge 2 -and (($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF))) { return $true }
    if ($bytes -contains 0) { return $false }
    return $true
}

function Get-CredentialKeywordHits {
    param(
        [string]$FilePath,
        [string]$KeywordPattern,
        [int]$MaxHitsPerFile = 5
    )
    # Returns @{ Hits = @(@{ Line = n; Keyword = 'password' }); Truncated = $true/$false }.
    # The pattern matches a credential ASSIGNMENT (name = value),
    # not a bare word. Only the credential NAME is returned, never
    # the line content and never the value - the whole match is the
    # assignment including the value, so reporting it would leak
    # the secret. The name comes from the pattern's named group.
    $out = @{ Hits = @(); Truncated = $false }
    try {
        $matches = Select-String -LiteralPath $FilePath -Pattern $KeywordPattern -ErrorAction Stop
    } catch {
        return $out
    }
    if (-not $matches) { return $out }
    foreach ($m in $matches) {
        if ($out.Hits.Count -ge $MaxHitsPerFile) { $out.Truncated = $true; break }
        $keyword = ''
        try { $keyword = $m.Matches[0].Groups['name'].Value } catch { }
        if (-not $keyword) { $keyword = 'credential' }
        $out.Hits += @{ Line = $m.LineNumber; Keyword = $keyword }
    }
    if ($matches.Count -gt $MaxHitsPerFile) { $out.Truncated = $true }
    return $out
}

function Test-TextHasCredential {
    param(
        [string]$Text,
        [string]$AssignmentPattern
    )
    # True when a short string (a registry value, a typed command)
    # looks like it holds a credential. Checks the assignment
    # pattern (password = value), a user:pass@host form, and the
    # smbclient form (-U user%pass). Used for RunMRU / TypedPaths /
    # TypedURLs. The caller reports only that a credential-looking
    # value is there - the value itself is never returned.
    if (-not $Text) { return $false }
    if ($AssignmentPattern -and ($Text -match $AssignmentPattern)) { return $true }
    if ($Text -match '(?i)\b[\w.%+-]+:[^\s/@]+@') { return $true }
    if ($Text -match '(?i)-U\s+[\w.%+-]+%[^\s]+') { return $true }
    return $false
}

function Get-UserFileInventory {
    # Lists the files in the places people save things (Desktop,
    # Downloads, Documents, the user home folder, Public) as a
    # plain-text tree, so a human can eyeball it and decide which
    # files might hold passwords or secrets. It does NOT decide
    # which files are secrets, and it NEVER reads file contents -
    # only names, sizes and dates. Roots that do not exist are
    # skipped silently. A root that cannot be listed returns an
    # Error on its result instead of failing the whole check.
    param(
        [array]$Roots  # each: @{ Path = '...'; Label = '...'; MaxDepth = 3 }
    )
    $maxTotalFiles = 300
    $maxFilesPerFolder = 50
    $state = @{ TotalFiles = 0 }

    function Format-InventorySize {
        param([long]$Bytes)
        if ($Bytes -lt 1024) { return "$Bytes B" }
        $kb = $Bytes / 1KB
        if ($kb -lt 1024) {
            $v = [math]::Round($kb, 1)
            if ($v -eq [math]::Floor($v)) { return "$([int]$v) KB" }
            return "$v KB"
        }
        $mb = $Bytes / 1MB
        if ($mb -lt 1024) {
            $v = [math]::Round($mb, 1)
            if ($v -eq [math]::Floor($v)) { return "$([int]$v) MB" }
            return "$v MB"
        }
        $gb = $Bytes / 1GB
        $v = [math]::Round($gb, 1)
        if ($v -eq [math]::Floor($v)) { return "$([int]$v) GB" }
        return "$v GB"
    }

    function Test-InventoryVisible {
        param($Item)
        $a = $Item.Attributes
        if ($a -band [System.IO.FileAttributes]::Hidden) { return $false }
        if ($a -band [System.IO.FileAttributes]::System) { return $false }
        if ($a -band [System.IO.FileAttributes]::ReparsePoint) { return $false }
        return $true
    }

    function Walk-InventoryFolder {
        param(
            [string]$Path,
            [int]$Depth,
            [int]$MaxDepth,
            [string]$Indent,
            [System.Collections.ArrayList]$Lines,
            [hashtable]$State,
            [int]$MaxFilesPerFolder,
            [int]$MaxTotalFiles,
            $RootResult
        )
        try {
            $children = @(Get-ChildItem -LiteralPath $Path -ErrorAction Stop)
        } catch {
            if ($Depth -eq 1) {
                $RootResult.Error = $_.Exception.Message
            } else {
                $Lines.Add("$Indent[could not list this folder]") | Out-Null
            }
            return
        }
        $visible = @($children | Where-Object { Test-InventoryVisible -Item $_ })
        $folders = @($visible | Where-Object { $_.PSIsContainer } | Sort-Object Name)
        $files = @($visible | Where-Object { -not $_.PSIsContainer } | Sort-Object Name)
        foreach ($folder in $folders) {
            if ($folder.Name -ieq 'AppData') { continue }
            # Desktop, Documents and Downloads have their own
            # dedicated roots, so skip them here when walking the
            # profile root itself - otherwise their files are
            # listed twice.
            if ($Depth -eq 1 -and $Path -ieq $env:USERPROFILE -and $folder.Name -iin @('Desktop', 'Documents', 'Downloads')) { continue }
            $Lines.Add("$Indent$($folder.Name)/") | Out-Null
            if ($Depth -lt $MaxDepth) {
                Walk-InventoryFolder -Path $folder.FullName -Depth ($Depth + 1) -MaxDepth $MaxDepth -Indent ($Indent + '  ') -Lines $Lines -State $State -MaxFilesPerFolder $MaxFilesPerFolder -MaxTotalFiles $MaxTotalFiles -RootResult $RootResult
            }
        }
        $shown = 0
        foreach ($file in $files) {
            if ($shown -ge $MaxFilesPerFolder -or $State.TotalFiles -ge $MaxTotalFiles) {
                $RootResult.FilesOmitted++
                $RootResult.Truncated = $true
                continue
            }
            $size = Format-InventorySize -Bytes $file.Length
            $date = $file.LastWriteTime.ToString('yyyy-MM-dd')
            $Lines.Add("$Indent$($file.Name) - $size - $date") | Out-Null
            $shown++
            $State.TotalFiles++
            $RootResult.FilesShown++
        }
        if ($files.Count -gt $shown) {
            $Lines.Add("$Indent... and $($files.Count - $shown) more file(s) in this folder") | Out-Null
        }
    }

    $results = @()
    foreach ($root in $Roots) {
        $rootPath = $root.Path
        $label = $root.Label
        $maxDepth = $root.MaxDepth
        $result = [PSCustomObject]@{
            Root = $rootPath
            Label = $label
            Lines = (New-Object System.Collections.ArrayList)
            FilesShown = 0
            FilesOmitted = 0
            Truncated = $false
            Error = $null
        }
        if (-not (Test-Path -LiteralPath $rootPath)) { continue }
        $result.Lines.Add($label) | Out-Null
        Walk-InventoryFolder -Path $rootPath -Depth 1 -MaxDepth $maxDepth -Indent '  ' -Lines $result.Lines -State $state -MaxFilesPerFolder $maxFilesPerFolder -MaxTotalFiles $maxTotalFiles -RootResult $result
        $results += $result
    }
    return $results
}

function Invoke-CredentialSearchCheck {
    $results = @()
    if ($Format -eq 'Table') { Write-Host '[14] Credential Search...' }
    $Script:CredentialSearchUnchecked = @()
    $seenPaths = @{}
    # Assignment pattern, not bare keywords: a credential name
    # (password, passwd, pwd, secret, api_key, apikey, access_key,
    # token, credentials, connectionstring - case-insensitive),
    # then = or : with optional whitespace and quotes, then a
    # non-empty value. Matches password = "hunter2", api_key:
    # abc123, pwd=hunter2, "password": "hunter2". A bare mention
    # of the word in a comment or doc with no assignment does NOT
    # match. Quotes are \x22 / \x27 so the pattern stays a plain
    # single-quoted string. Only the named group 'name' is ever
    # reported - the whole match includes the value and is never
    # shown.
    $assignmentPattern = '(?i)(?<name>password|passwd|pwd|secret|api_key|apikey|access_key|token|credentials|connectionstring)\s*[\x22\x27]?\s*[=:]\s*[\x22\x27]?[^\s\x22\x27;,}\]]+'
    $foundAny = 0

    # ---- A. Credential files and stores (existence + permissions only) ----
    $credentialFiles = @()
    $profile = $env:USERPROFILE
    $appData = $env:APPDATA
    # Unattend / Sysprep, including any *.xml left in Panther folders.
    $credentialFiles += @{ Path = 'C:\Windows\Panther\Unattend.xml'; Kind = 'Unattend / Sysprep answer file' }
    $credentialFiles += @{ Path = 'C:\Windows\Panther\Unattended.xml'; Kind = 'Unattend / Sysprep answer file' }
    $credentialFiles += @{ Path = 'C:\Windows\System32\Sysprep\unattend.xml'; Kind = 'Unattend / Sysprep answer file' }
    $credentialFiles += @{ Path = 'C:\Windows\System32\Sysprep\sysprep.xml'; Kind = 'Unattend / Sysprep answer file' }
    $credentialFiles += @{ Path = 'C:\unattend.xml'; Kind = 'Unattend / Sysprep answer file' }
    try {
        $pantherXml = Get-ChildItem -Path 'C:\Windows\Panther' -Filter '*.xml' -ErrorAction SilentlyContinue
        foreach ($px in $pantherXml) {
            $credentialFiles += @{ Path = $px.FullName; Kind = 'Unattend / Sysprep answer file (Panther folder)' }
        }
    } catch { }
    # SSH private keys - private keys only, never .pub.
    foreach ($keyName in @('id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519')) {
        $credentialFiles += @{ Path = (Join-Path $profile (".ssh\" + $keyName)); Kind = 'SSH private key' }
    }
    # Cloud CLI credentials.
    $credentialFiles += @{ Path = (Join-Path $profile '.aws\credentials'); Kind = 'AWS CLI credentials file' }
    $credentialFiles += @{ Path = (Join-Path $profile '.aws\config'); Kind = 'AWS CLI config file' }
    $credentialFiles += @{ Path = (Join-Path $profile '.kube\config'); Kind = 'Kubernetes kubeconfig (may hold credentials)' }
    $credentialFiles += @{ Path = (Join-Path $profile '.git-credentials'); Kind = 'Git credentials file' }
    $credentialFiles += @{ Path = (Join-Path $profile '_netrc'); Kind = '_netrc credentials file' }
    $credentialFiles += @{ Path = (Join-Path $appData 'gcloud\application_default_credentials.json'); Kind = 'GCP application-default credentials' }
    # Connection-manager configs with stored credentials - existence
    # only, stored passwords in these are encrypted or encoded and
    # are never decoded by this script.
    $credentialFiles += @{ Path = (Join-Path $appData 'WinSCP.ini'); Kind = 'WinSCP config (may hold stored sessions / passwords)' }
    $credentialFiles += @{ Path = (Join-Path $appData 'FileZilla\sitemanager.xml'); Kind = 'FileZilla site manager (may hold stored passwords)' }
    $credentialFiles += @{ Path = (Join-Path $appData 'FileZilla\recentservers.xml'); Kind = 'FileZilla recent servers (may hold stored passwords)' }
    $credentialFiles += @{ Path = (Join-Path $appData 'mRemoteNG\confCons.xml'); Kind = 'mRemoteNG connections (may hold stored passwords)' }
    # .azure and KeePass databases are folders / patterns, not single files.
    $azureFiles = @()
    try {
        $azureDir = Join-Path $profile '.azure'
        if (Test-Path -LiteralPath $azureDir) {
            $azureFiles = @(Get-ChildItem -Path $azureDir -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 20)
        }
    } catch { }
    $kdbxFiles = @()
    try {
        $kdbxFiles = @(Get-ChildItem -Path $profile -Filter '*.kdbx' -Recurse -Depth 3 -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '(?i)\\AppData\\' } | Select-Object -First 20)
    } catch { }

    $checkedA = 0
    $foundA = 0
    foreach ($entry in $credentialFiles) {
        $path = $entry.Path
        if (-not $path) { continue }
        $checkedA++
        try { $exists = Test-Path -LiteralPath $path -ErrorAction SilentlyContinue } catch { $exists = $false }
        if (-not $exists) { continue }
        $foundA++; $foundAny++
        $seenPaths[$path.ToLower()] = $true
        $readable = $false
        try { $readable = Test-FileReadableByLowPriv -FilePath $path } catch { $readable = $false }
        $surface = ''
        try { $surface = Format-FileSurface -Surface (Get-FileSurface -FilePath $path) } catch { }
        if ($readable) {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' -Vulnerable `
                -Finding "$($entry.Kind) present and readable by a low-priv user: $path" `
                -Detail ("File: $path | $surface | Readable by Everyone / Authenticated Users / Users. Contents were NOT read.") `
                -Recommendation 'Check who this credential belongs to and where it is trusted. Move it to a location only its owner can read, or remove it if it is a leftover. Never copy the secret value into a ticket or chat.'
        } else {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' `
                -Finding "$($entry.Kind) present: $path" `
                -Detail ("File: $path | $surface | Not readable by a low-priv user, but it exists - review whether it should be there. Contents were NOT read.") `
                -Recommendation 'Confirm this file is expected and its permissions are intentional. A credential file readable only by admins is still worth removing if it is a leftover.'
        }
    }
    foreach ($af in $azureFiles) {
        $foundA++; $foundAny++
        $seenPaths[$af.FullName.ToLower()] = $true
        $readable = $false
        try { $readable = Test-FileReadableByLowPriv -FilePath $af.FullName } catch { }
        if ($readable) {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' -Vulnerable `
                -Finding "Azure CLI credential file present and readable by a low-priv user: $($af.FullName)" `
                -Detail ("File: $($af.FullName) | Readable by Everyone / Authenticated Users / Users. Contents were NOT read.") `
                -Recommendation 'Check which Azure account this signs into and where it is trusted. Tighten its permissions or remove it if it is a leftover.'
        } else {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' `
                -Finding "Azure CLI credential file present: $($af.FullName)" `
                -Detail ("File: $($af.FullName) | Not readable by a low-priv user, but it exists. Contents were NOT read.") `
                -Recommendation 'Confirm this file is expected. Remove it if it is a leftover from a past login.'
        }
    }
    foreach ($kf in $kdbxFiles) {
        $foundA++; $foundAny++
        $seenPaths[$kf.FullName.ToLower()] = $true
        $readable = $false
        try { $readable = Test-FileReadableByLowPriv -FilePath $kf.FullName } catch { }
        if ($readable) {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' -Vulnerable `
                -Finding "KeePass database present and readable by a low-priv user: $($kf.FullName)" `
                -Detail ("File: $($kf.FullName) | A KeePass database holds many passwords at once. The database was NOT opened and its contents were NOT read.") `
                -Recommendation 'Move the database to a location only its owner can read. Anyone who can read it can copy it and attack the master password offline.'
        } else {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' `
                -Finding "KeePass database present: $($kf.FullName)" `
                -Detail ("File: $($kf.FullName) | Not readable by a low-priv user. The database was NOT opened and its contents were NOT read.") `
                -Recommendation 'Confirm this database is expected and its permissions are intentional.'
        }
    }
    if ($foundA -eq 0) {
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Pass' -Finding "No credential files found in the known locations ($checkedA paths checked)"
    }

    # ---- B. Secrets inside files (scoped content scan) ----
    # Roots are the user profile, %ProgramData%, C:\inetpub.
    # Excluded: C:\Windows, C:\Program Files, browser profile
    # folders (large SQLite files, no plaintext secrets). There is
    # NO extension list - a file is scanned if its content is text
    # (Test-FileIsText: no null bytes in the first 8 KB, UTF-16
    # BOM counts as text), so .py, .js, .md, .csv and any other
    # text file is caught without being named here. Only credential
    # ASSIGNMENTS match (name = value), not a bare mention of the
    # word. Files over 1 MB are skipped. The whole scan stops at a
    # 120-second cap and reports what was not scanned.
    $scanRoots = @()
    if ($profile) { $scanRoots += $profile }
    if ($env:ProgramData) { $scanRoots += $env:ProgramData }
    if (Test-Path -LiteralPath 'C:\inetpub') { $scanRoots += 'C:\inetpub' }
    # Extra folder(s) the user asked to scan, via -ScanRoot.
    # Added after the built-in roots, so they are scanned too.
    # A path that does not exist is skipped silently.
    foreach ($extra in $Script:ScanRoot) {
        if ($extra -and (Test-Path -LiteralPath $extra)) { $scanRoots += $extra }
    }
    $scanExclude = '(?i)\\(AppData\\Local\\(Google|Mozilla|Microsoft|Packages)|node_modules|\.git|AppData\\Local\\Temp)\\'
    $scanWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $scanTimedOut = $false
    $scannedFiles = 0
    $skippedLarge = 0
    $skippedBinary = 0
    $keywordHits = 0
    $unscannedRoots = @()
    for ($ri = 0; $ri -lt $scanRoots.Count; $ri++) {
        $root = $scanRoots[$ri]
        if ($scanTimedOut) { $unscannedRoots += $root; continue }
        try {
            $files = @(Get-ChildItem -Path $root -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch $scanExclude })
        } catch {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Error' -Finding "Could not list files under scan root: $root" -Detail $_.Exception.Message
            continue
        }
        foreach ($f in $files) {
            if ($scanWatch.Elapsed.TotalSeconds -gt 120) { $scanTimedOut = $true; break }
            # Never scan this script itself, and never scan the output
            # file if one was requested - both would be self-reporting.
            if ($PSCommandPath -and ($f.FullName -eq $PSCommandPath)) { continue }
            if ($Output -and ($f.FullName -eq $Output)) { continue }
            if ($seenPaths.ContainsKey($f.FullName.ToLower())) { continue }
            # .man files are Windows manifests (XML component
            # definitions), not credential stores - the Defender /
            # Antimalware .man files were flagged as "possible
            # secret" only because a keyword appears in them.
            # Skip them so real hits stand out.
            if ($f.Extension -ieq '.man') { continue }
            if ($f.Length -gt 1MB) { $skippedLarge++; continue }
            if (-not (Test-FileIsText -FilePath $f.FullName)) { $skippedBinary++; continue }
            $scannedFiles++
            $hitInfo = Get-CredentialKeywordHits -FilePath $f.FullName -KeywordPattern $assignmentPattern
            if ($hitInfo.Hits.Count -eq 0) { continue }
            $keywordHits += $hitInfo.Hits.Count
            $foundAny++
            $readable = $false
            try { $readable = Test-FileReadableByLowPriv -FilePath $f.FullName } catch { }
            $hitText = ($hitInfo.Hits | ForEach-Object { "line $($_.Line): keyword '$($_.Keyword)'" }) -join '; '
            if ($hitInfo.Truncated) { $hitText += '; more hits in this file not shown (first 5 only)' }
            # First hit only, in the finding itself, so the table
            # shows which keyword matched and where - comma, not
            # colon, so the file path stays the last ': ' in the
            # finding and the Yellow path highlight still works.
            $firstHit = $hitInfo.Hits[0]
            $hitLabel = "line $($firstHit.Line), keyword '$($firstHit.Keyword)'"
            if ($readable) {
                $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' -Vulnerable `
                    -Finding "Possible secret in a file readable by a low-priv user ($hitLabel): $($f.FullName)" `
                    -Detail ("File: $($f.FullName) | $hitText | Line content is NEVER shown - the line is where the value lives, so only its number and the keyword are reported.") `
                    -Recommendation 'Open the file at the reported line numbers and check whether a real secret is there. If yes, rotate it, remove it from the file, and tighten the file permissions. An example or placeholder value in a comment is not a secret - the human decides.'
            } else {
                $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' `
                    -Finding "Possible credential assignment in file ($hitLabel): $($f.FullName)" `
                    -Detail ("File: $($f.FullName) | $hitText | Not readable by a low-priv user, so this is review-only. Line content is NEVER shown.") `
                    -Recommendation 'Open the file at the reported line numbers. If a real secret is there, rotate it and remove it from the file, even though a low-priv user cannot read it today.'
            }
        }
        if ($scanTimedOut -and ($ri -lt ($scanRoots.Count - 1))) {
            for ($rj = $ri + 1; $rj -lt $scanRoots.Count; $rj++) { $unscannedRoots += $scanRoots[$rj] }
        }
    }
    if ($scanTimedOut) {
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' `
            -Finding "Content scan stopped at the 120-second cap after $scannedFiles files ($keywordHits keyword hits so far)" `
            -Detail ("Unscanned roots: $(if ($unscannedRoots.Count -gt 0) { $unscannedRoots -join '; ' } else { 'none - the cap hit inside the last root, so part of that root was not scanned' }) | Files over 1 MB skipped: $skippedLarge | Binary files skipped: $skippedBinary. Partial coverage is stated here, never silent - re-run this check alone for a fuller scan.") `
            -Recommendation 'Re-run Check 14 on its own, or narrow the scan, to cover what the cap cut off.'
    } else {
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' `
            -Finding "Content scan complete: $scannedFiles files scanned, $keywordHits assignment hits, $skippedLarge files over 1 MB skipped, $skippedBinary binary files skipped" `
            -Detail ("Roots: $($scanRoots -join '; ') | Text files only, detected by content (no extension list) | Time: $([math]::Round($scanWatch.Elapsed.TotalSeconds, 1)) seconds.") `
            -Recommendation 'No action - this is the coverage record for the scan above.'
    }
    # PowerShell history is a classic find: passwords typed inline.
    $historyFile = Join-Path $appData 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (Test-Path -LiteralPath $historyFile) {
        $historyHits = Get-CredentialKeywordHits -FilePath $historyFile -KeywordPattern $assignmentPattern
        if ($historyHits.Hits.Count -gt 0) {
            $foundAny++
            $hitText = ($historyHits.Hits | ForEach-Object { "line $($_.Line): keyword '$($_.Keyword)'" }) -join '; '
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' -Vulnerable `
                -Finding 'PowerShell history contains a possible password keyword' `
                -Detail ("File: $historyFile | $hitText | Line content is NEVER shown. History is readable by the current user, so anything typed there is already on disk in plaintext.") `
                -Recommendation 'Open the history at the reported lines. If a real password was typed inline, change that password, clear the history file, and use a prompt or vault instead of typing secrets on the command line.'
        }
    }

    # ---- C. Registry and Windows stores (existence / names only) ----
    # AutoLogon: report whether a DefaultPassword value EXISTS.
    # Its value is never read into a variable and never printed.
    try {
        $winlogon = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
        $hasDefaultPassword = $false
        if ($null -ne $winlogon) { $hasDefaultPassword = ($winlogon.PSObject.Properties.Name -contains 'DefaultPassword') }
        if ($hasDefaultPassword) {
            $foundAny++
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' -Vulnerable `
                -Finding 'Winlogon AutoLogon DefaultPassword value exists' `
                -Detail 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon has a DefaultPassword value. The value itself was NOT read and is NOT shown. Anyone who can read this key can recover the password it holds.' `
                -Recommendation 'Remove the DefaultPassword value and turn off AutoLogon, or move the machine to a login that does not store a password in the registry.'
        } else {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Pass' -Finding 'No Winlogon DefaultPassword value'
        }
    } catch {
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Error' -Finding 'Could not read Winlogon AutoLogon key' -Detail $_.Exception.Message
    }
    # PuTTY sessions in the registry - session names only.
    try {
        $puttySessions = @(Get-ChildItem -Path 'HKCU:\Software\SimonTatham\PuTTY\Sessions' -ErrorAction SilentlyContinue)
        if ($puttySessions.Count -gt 0) {
            $foundAny++
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' `
                -Finding "PuTTY saved sessions found: $($puttySessions.Count)" `
                -Detail ("HKCU:\Software\SimonTatham\PuTTY\Sessions | Sessions: $(($puttySessions | Select-Object -First 5 | ForEach-Object { $_.PSChildName }) -join ', ') | Saved sessions can hold usernames and hostnames - check whether any hold a stored password.") `
                -Recommendation 'Open each session in PuTTY and check for a stored password. Remove sessions you no longer use.'
        }
    } catch { }
    # WinSCP sessions in the registry.
    try {
        $winscpSessions = @(Get-ChildItem -Path 'HKCU:\Software\Martin Prikryl\WinSCP 2\Sessions' -ErrorAction SilentlyContinue)
        if ($winscpSessions.Count -gt 0) {
            $foundAny++
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' `
                -Finding "WinSCP saved sessions found in the registry: $($winscpSessions.Count)" `
                -Detail 'HKCU:\Software\Martin Prikryl\WinSCP 2\Sessions | Stored WinSCP passwords are encrypted, but the sessions themselves show where the machine connects. Contents were NOT read.' `
                -Recommendation 'Review the saved sessions and remove any you no longer use.'
        }
    } catch { }
    # Credential Manager: cmdkey /list - target names only, never secrets.
    try {
        $cmdkeyOut = cmdkey /list 2>&1
        $targets = @()
        foreach ($line in $cmdkeyOut) {
            if ($line -match 'Target:\s*(.+)$') { $targets += $matches[1].Trim() }
        }
        if ($targets.Count -gt 0) {
            $foundAny++
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' `
                -Finding "Credential Manager has stored credentials: $($targets.Count) target(s)" `
                -Detail ("Targets: $(($targets | Select-Object -First 5) -join '; ') | Target names only - the secrets themselves were NOT listed and NOT read.") `
                -Recommendation 'Review the stored targets with cmdkey /list. Remove any for accounts or systems you no longer use.'
        } else {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Pass' -Finding 'Credential Manager has no stored targets listed by cmdkey /list'
        }
    } catch {
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' -Finding 'Could not run cmdkey /list' -Detail $_.Exception.Message
    }
    # Saved RDP: *.rdp files and Terminal Server Client server names.
    $rdpFiles = @()
    try {
        $rdpFiles = @(Get-ChildItem -Path $profile -Filter '*.rdp' -Recurse -Depth 3 -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '(?i)\\AppData\\' })
    } catch { }
    $rdpServers = @()
    try {
        $rdpServers = @(Get-ChildItem -Path 'HKCU:\Software\Microsoft\Terminal Server Client\Servers' -ErrorAction SilentlyContinue)
    } catch { }
    if ($rdpFiles.Count -gt 0 -or $rdpServers.Count -gt 0) {
        $foundAny++
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' `
            -Finding "Saved RDP connections found: $($rdpFiles.Count) .rdp file(s), $($rdpServers.Count) server(s) in the registry" `
            -Detail ("RDP files: $(($rdpFiles | Select-Object -First 5 | ForEach-Object { $_.FullName }) -join '; ') | Servers: $(($rdpServers | Select-Object -First 5 | ForEach-Object { $_.PSChildName }) -join ', ') | Server names only - no passwords are stored in an .rdp file by default, but check for a password line before sharing one.") `
            -Recommendation 'Check each .rdp file for a password line and remove saved connections you no longer use.'
    }
    # Wi-Fi profiles: profile names only, the key is never shown.
    try {
        $wifiOut = netsh wlan show profiles 2>&1
        $wifiNames = @()
        foreach ($line in $wifiOut) {
            if ($line -match 'All User Profile\s*:\s*(.+)$') { $wifiNames += $matches[1].Trim() }
        }
        if ($wifiNames.Count -gt 0) {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' `
                -Finding "Wi-Fi profiles saved on this machine: $($wifiNames.Count)" `
                -Detail ("Profiles: $(($wifiNames | Select-Object -First 10) -join ', ') | Profile names only - the keys were NOT shown and were NOT read (netsh wlan show profile name=... key=clear would show them, and this script never runs it).") `
                -Recommendation 'Remove profiles for networks you no longer use. A saved profile lets anyone on this machine join that network.'
        }
    } catch {
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' -Finding 'Could not list Wi-Fi profiles' -Detail $_.Exception.Message
    }
    # RunMRU, TypedPaths, TypedURLs - what the user typed in Win+R
    # and the Explorer / browser address bars. A command typed
    # inline can carry a credential (smb -U user%pass, a URL with
    # user:pass@host, password=...). Entry NAMES are reported;
    # a credential-looking value is reported as a finding with
    # the value shown as [REDACTED] - never printed.
    $historyKeys = @(
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'; Label = 'RunMRU (Win+R commands)' }
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths'; Label = 'TypedPaths (Explorer address bar)' }
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedURLs'; Label = 'TypedURLs (browser address bar)' }
    )
    foreach ($hk in $historyKeys) {
        try {
            $props = Get-ItemProperty -Path $hk.Path -ErrorAction Stop
        } catch { continue }
        if ($null -eq $props) { continue }
        $entries = @()
        foreach ($prop in $props.PSObject.Properties) {
            $name = $prop.Name
            if ($name -like 'PS*') { continue }
            if ($name -eq 'MRUList') { continue }
            $val = $prop.Value
            if ($null -eq $val) { continue }
            $entries += @{ Name = $name; Value = [string]$val }
        }
        if ($entries.Count -eq 0) { continue }
        $foundAny++
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' `
            -Finding "$($hk.Label): $($entries.Count) typed entr$(if ($entries.Count -eq 1) { 'y' } else { 'ies' })" `
            -Detail ("$($hk.Path) | Entry names: $(($entries | ForEach-Object { $_.Name }) -join ', ') | Names only - the typed commands themselves are NOT shown.") `
            -Recommendation 'Review the typed entries on the machine. If you typed a credential inline, rotate it and clear the history.'
        foreach ($entry in $entries) {
            if (Test-TextHasCredential -Text $entry.Value -AssignmentPattern $assignmentPattern) {
                $foundAny++
                $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' `
                    -Finding "$($hk.Label) entry '$($entry.Name)' looks like it contains a credential" `
                    -Detail ("$($hk.Path) | Entry: $($entry.Name) | Value: [REDACTED] - the typed command is NOT shown because it appears to hold a credential.") `
                    -Recommendation 'Rotate the credential that was typed here, then clear the entry from the history. Type credentials at a prompt or use a vault instead of typing them inline.'
            }
        }
    }
    # Group Policy Preferences cpassword files in SYSVOL - existence
    # only, never decrypted. The AES key is public, so a cpassword
    # file is effectively a plaintext password to anyone who can
    # read SYSVOL.
    $domain = $env:USERDNSDOMAIN
    if (-not $domain) {
        try { $domain = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).Domain } catch { }
    }
    if ($domain) {
        try {
            $sysvolRoot = Join-Path $env:SystemRoot ("SYSVOL\sysvol\" + $domain)
            $policiesRoot = Join-Path $sysvolRoot 'Policies'
            $gppFiles = @()
            if (Test-Path -LiteralPath $policiesRoot) {
                $gppFiles = @(Get-ChildItem -Path $policiesRoot -Filter 'Groups.xml' -Recurse -ErrorAction SilentlyContinue)
            }
            foreach ($gf in $gppFiles) {
                $foundAny++
                $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' -Vulnerable `
                    -Finding "Group Policy Preferences file found in SYSVOL: $($gf.FullName)" `
                    -Detail ("File: $($gf.FullName) | GPP files can carry a cpassword attribute. It was NOT read and NOT decrypted here, but the AES key for cpassword is public, so treat any cpassword in this file as a plaintext password to anyone who can read SYSVOL.") `
                    -Recommendation 'Open the file and check for a cpassword attribute. If one is present, change that password immediately and remove the preference item.'
            }
            if ($gppFiles.Count -eq 0) {
                $results += New-AuditResult -Check 'CredentialSearch' -Status 'Pass' -Finding 'No Groups.xml found under SYSVOL Policies'
            }
        } catch {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Error' -Finding 'Could not scan SYSVOL for GPP files' -Detail $_.Exception.Message
        }
    } else {
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' -Finding 'No domain found, so no SYSVOL GPP check ran' -Detail 'This is normal on a non-domain machine. Run on a domain-joined machine to check SYSVOL.'
    }

    # ---- D. Install and server leftovers ----
    $iisConfig = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $iisConfig) {
        $foundAny++
        $iisHits = Get-CredentialKeywordHits -FilePath $iisConfig -KeywordPattern $assignmentPattern
        if ($iisHits.Hits.Count -gt 0) {
            $hitText = ($iisHits.Hits | ForEach-Object { "line $($_.Line): keyword '$($_.Keyword)'" }) -join '; '
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Warning' `
                -Finding 'IIS applicationHost.config contains a possible credential keyword' `
                -Detail ("File: $iisConfig | $hitText | Line content is NEVER shown.") `
                -Recommendation 'Open applicationHost.config at the reported lines. If a connection string or password is there, rotate it and move it to a protected store.'
        } else {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' -Finding 'IIS applicationHost.config exists, no credential keyword found in it' -Detail ("File: $iisConfig")
        }
    }
    try {
        $pantherLeftovers = @(Get-ChildItem -Path 'C:\Windows\Panther' -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer })
        if ($pantherLeftovers.Count -gt 0) {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' `
                -Finding "Files left in C:\Windows\Panther: $($pantherLeftovers.Count)" `
                -Detail ("Files: $(($pantherLeftovers | Select-Object -First 5 | ForEach-Object { $_.Name }) -join ', ') | Panther is where unattended-install files live - check whether any of these still hold credentials.") `
                -Recommendation 'Review the Panther folder and remove install leftovers you no longer need.'
        }
    } catch { }

    # Files whose ACL could not be checked are surfaced, not hidden.
    foreach ($uf in ($Script:CredentialSearchUnchecked | Select-Object -Unique)) {
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' -Finding "File could not be checked: $uf" -Detail 'Get-Acl rejected this path. Its permissions were NOT checked, so it is not proven safe and not proven readable - check it manually.'
    }

    # ---- E. File inventory - where the user's files live ----
    # A user-written password can be anything, even an ordinary
    # word in a passage, so no content scan can find it. This
    # section does not search for passwords. It lists the files
    # in the places people save things, so a human can eyeball
    # the list and decide which files might hold secrets.
    $inventoryRoots = @(
        @{ Path = (Join-Path $profile 'Desktop');   Label = 'Desktop';   MaxDepth = 3 }
        @{ Path = (Join-Path $profile 'Documents'); Label = 'Documents'; MaxDepth = 3 }
        @{ Path = (Join-Path $profile 'Downloads'); Label = 'Downloads'; MaxDepth = 3 }
        @{ Path = $profile;                          Label = (Split-Path -Leaf $profile); MaxDepth = 2 }
        @{ Path = 'C:\Users\Public';                 Label = 'Public';    MaxDepth = 3 }
    )
    $inventory = Get-UserFileInventory -Roots $inventoryRoots
    foreach ($inv in $inventory) {
        if ($inv.Error) {
            $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' -Finding "File inventory: could not list $($inv.Root)" -Detail $inv.Error -Recommendation 'Check the folder permissions and list it manually.'
            continue
        }
        if ($inv.Lines.Count -le 1) {
            $treeText = 'No files'
        } else {
            $treeText = ($inv.Lines -join "`n")
        }
        $detail = $treeText
        if ($inv.Truncated) {
            $detail += "`nListing truncated: $($inv.FilesOmitted) file(s) omitted."
        }
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' -Finding "File inventory: $($inv.Root)" -Detail $detail -Recommendation 'Review this list yourself - you know which of these files hold passwords or secrets. Move anything sensitive into a password manager and delete the file.'
        # The file list is the point of the inventory, so print it
        # to the console here - the results table only shows the
        # Finding (the folder path), not the tree in the Detail.
        # $Script:Format is explicit - a bare $Format can miss the
        # script-level value inside this function, and then the
        # tree never prints.
        if ($Script:Format -eq 'Table') {
            Write-Host ''
            Write-Host ("File inventory: {0}" -f $inv.Root) -ForegroundColor Cyan
            foreach ($line in ($detail -split "`n")) {
                if ($line -match '/\s*$') {
                    Write-Host $line -ForegroundColor Cyan
                } elseif ($line -match '\d{4}-\d{2}-\d{2}\s*$') {
                    Write-Host $line -ForegroundColor Yellow
                } else {
                    Write-Host $line
                }
            }
        }
    }

    if ($foundAny -eq 0) {
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Pass' -Finding 'Credential Search: nothing found in any area (files, content scan, registry, leftovers)'
    } else {
        $results += New-AuditResult -Check 'CredentialSearch' -Status 'Info' -Finding "Credential Search summary: $foundAny finding(s) above across credential files, content scan, registry stores and leftovers" -Detail 'Each finding names the file, the abuse scenario, how to check it and what to do next. Nothing here decides a file is malicious - a human decides.'
    }
    # Check 14 is ungraded: show the results, do not assign a
    # Risk / Exploitable grade. Whether a credential is actually
    # exploitable depends on what it unlocks, which this tool
    # does not know, so no grade is claimed.
    foreach ($r in $results) { $r.Risk = ''; $r.Exploitable = '' }
    return $results
}

function Invoke-VersionInventoryCheck {
    # Version inventory (Check 15): lists the Windows build and
    # every installed program with its version, so the list can
    # be pasted into an AI (or a CVE database) to check each
    # version for known vulnerabilities. The tool itself does
    # NOT decide a version is vulnerable - a version number
    # alone does not prove a program is exploitable, and a
    # patched version sometimes keeps the same number. So this
    # check is ungraded, like Check 14: versions are facts,
    # shown as-is for a human (and an AI) to judge.
    # Standalone only, never part of Full Scan.
    $results = @()

    # ---- Windows version ----
    $osCaption = ''; $osVersion = ''; $osBuild = ''; $osInstallDate = ''
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $osCaption = $os.Caption
        $osVersion = $os.Version
        $osBuild = $os.BuildNumber
        if ($os.InstallDate) { $osInstallDate = ([Management.ManagementDateTimeConverter]::ToDateTime($os.InstallDate)).ToString('yyyy-MM-dd') }
    } catch {
        $osCaption = [System.Environment]::OSVersion.VersionString
        $osVersion = [System.Environment]::OSVersion.Version.ToString()
        $osBuild = [System.Environment]::OSVersion.Version.Build.ToString()
    }
    $psVersion = ''
    try { $psVersion = $PSVersionTable.PSVersion.ToString() } catch { }
    $osLine = "Windows: $osCaption, Version $osVersion (Build $osBuild)"
    if ($osInstallDate) { $osLine += ", installed $osInstallDate" }
    if ($psVersion) { $osLine += " | PowerShell $psVersion" }

    # ---- Installed programs (registry Uninstall keys) ----
    $programs = @()
    $seen = @{}
    $uninstallPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    foreach ($regPath in $uninstallPaths) {
        try {
            $keys = @(Get-ChildItem -Path $regPath -ErrorAction SilentlyContinue)
        } catch { continue }
        foreach ($key in $keys) {
            try {
                $props = Get-ItemProperty -Path $key.PSPath -ErrorAction SilentlyContinue
            } catch { continue }
            if (-not $props) { continue }
            $name = $props.DisplayName
            if (-not $name) { continue }
            # Skip Windows updates / hotfixes and hidden system components.
            if ($props.SystemComponent -eq 1) { continue }
            if ($name -match '^(Update for|Security Update|Hotfix|Service Pack|KB\d+)') { continue }
            $version = $props.DisplayVersion
            if (-not $version) { $version = 'n/a' }
            $publisher = $props.Publisher
            if (-not $publisher) { $publisher = 'n/a' }
            $installDate = ''
            if ($props.InstallDate) {
                $d = $props.InstallDate.ToString()
                if ($d -match '^\d{8}$') {
                    $installDate = "$($d.Substring(0,4))-$($d.Substring(4,2))-$($d.Substring(6,2))"
                } else {
                    $installDate = $d
                }
            }
            $dedupKey = "$($name.ToLower())|$($version.ToLower())"
            if ($seen.ContainsKey($dedupKey)) { continue }
            $seen[$dedupKey] = $true
            $programs += [pscustomobject]@{
                Name = $name
                Version = $version
                Publisher = $publisher
                InstallDate = $installDate
            }
        }
    }
    $programs = @($programs | Sort-Object Name)

    # ---- Print to console ----
    # Version numbers are highlighted in Yellow, so they stand
    # out when scanning the list for the AI vuln check.
    if ($Script:Format -eq 'Table') {
        Write-Host ''
        Write-Host 'Version inventory' -ForegroundColor Cyan
        Write-Host ("Windows: {0}, Version " -f $osCaption) -NoNewline
        Write-Host $osVersion -ForegroundColor Yellow -NoNewline
        Write-Host " (Build " -NoNewline
        Write-Host $osBuild -ForegroundColor Yellow -NoNewline
        Write-Host ")" -NoNewline
        if ($osInstallDate) { Write-Host (", installed {0}" -f $osInstallDate) -NoNewline }
        if ($psVersion) {
            Write-Host " | PowerShell " -NoNewline
            Write-Host $psVersion -ForegroundColor Yellow -NoNewline
        }
        Write-Host ''
        Write-Host ("Installed programs ({0}):" -f $programs.Count)
        foreach ($prog in $programs) {
            Write-Host ("  {0} - " -f $prog.Name) -NoNewline
            Write-Host $prog.Version -ForegroundColor Yellow -NoNewline
            Write-Host (" - {0}" -f $prog.Publisher) -NoNewline
            if ($prog.InstallDate) { Write-Host (" - {0}" -f $prog.InstallDate) -NoNewline }
            Write-Host ''
        }
    }

    # ---- Findings (ungraded, like Check 14) ----
    $results += New-AuditResult -Check 'VersionInventory' -Status 'Info' -Finding $osLine -Recommendation 'Compare the Windows build and PowerShell version against current supported builds. An old or out-of-support build is a patching gap, not a misconfiguration - check it against CVE / vendor guidance.'
    $progLines = @()
    foreach ($prog in $programs) {
        $line = "$($prog.Name) - $($prog.Version) - $($prog.Publisher)"
        if ($prog.InstallDate) { $line += " - $($prog.InstallDate)" }
        $progLines += $line
    }
    $progDetail = if ($progLines.Count -gt 0) { $progLines -join "`n" } else { 'No installed programs found.' }
    $results += New-AuditResult -Check 'VersionInventory' -Status 'Info' -Finding "Version inventory: $($programs.Count) installed programs" -Detail $progDetail -Recommendation 'Copy this list into an AI (or a CVE database) to check each version for known vulnerabilities. A version number alone does not prove a program is exploitable - the AI / CVE entry decides, a human confirms.'

    # Ungraded, like Check 14: versions are facts, not risk grades.
    foreach ($r in $results) { $r.Risk = ''; $r.Exploitable = '' }
    return $results
}

function Show-CheckProgress {
    param([string]$CheckName, [switch]$Done)
    # Progress indicator, FIX 2026-11-14: a Full Scan, especially
    # the DLL Hijacking check with hundreds of DLLs, can sit silent
    # for a while and look hung. Print one line when each check
    # starts and one when it finishes, e.g.
    #   [3] Services (PathName, interpreter chain, file surface)...
    #   [3] Services (PathName, interpreter chain, file surface) done
    # Write-Host only, so it goes to the console, never into Json /
    # Csv output. Suppressed entirely when -Format is Json or Csv,
    # so piped / file output stays clean.
    if ($Format -ne 'Table') { return }
    $item = $MenuItems | Where-Object { $_.Name -eq $CheckName } | Select-Object -First 1
    if (-not $item) { return }
    $label = "[$($item.Number)] $($item.Label)"
    # Check 14 prints its own results as it goes (file inventory
    # tree), so a "done" line after it is noise - skip it.
    if ($Done -and ($CheckName -eq 'CredentialSearch' -or $CheckName -eq 'VersionInventory')) { return }
    if ($Done) { Write-Host "$label done" } else { Write-Host "$label..." }
}

function Invoke-SelectedCheck {
    param([string]$Name)
    switch ($Name) {
        'User'            { return Invoke-UserCheck }
        'Privileges'      { return Invoke-PrivilegeCheck }
        'Services'        { return Invoke-ServiceCheck }
        'ScheduledTasks'  { return Invoke-ScheduledTaskCheck }
        'Registry'        { return Invoke-RegistryCheck }
        'Path'            { return Invoke-PathCheck }
        'CredentialFiles' { return Invoke-CredentialFileCheck }
        'UAC'             { return Invoke-UacCheck }
        'GPO'             { return Invoke-GPOCheck }
        'DLLHijacking'    { return Invoke-DLLHijackCheck }
        'HostDiscovery'   { return Invoke-HostDiscoveryCheck }
        'PortScan'        { return Invoke-PortScanCheck }
        'CredentialSearch' { return Invoke-CredentialSearchCheck }
        'VersionInventory' { return Invoke-VersionInventoryCheck }
        default           { return @() }
    }
}

function Sort-AuditResults {
    param([array]$Results)
    # Sort by Risk, low to high: Info, Low, Medium, High.
    # So the most serious findings are at the bottom / end of the
    # table and the file, where they are easiest to spot last.
    # Within the same Risk, sort by Check, then Finding, so the
    # order is stable and easy to scan.
    $order = @{ 'Info' = 0; 'Low' = 1; 'Medium' = 2; 'High' = 3 }
    return @($Results | Sort-Object -Property `
        @{ Expression = { if ($order.ContainsKey($_.Risk)) { $order[$_.Risk] } else { 2 } } }, `
        Check, Finding)
}

function Show-Results {
    param([array]$Results)
    # Surface any folders that could not be checked, so nothing is hidden.
    $Results = @($Results) + (Get-UncheckedFolderResults)
    # Sort low to high by Risk, so High is at the end.
    $Results = Sort-AuditResults -Results $Results
    # The Network checks (12 Host Discovery and 13 Port Scan) only
    # report what was found on other hosts. Hosts and ports alone do
    # not say much, so they do not use the Risk / Exploitable columns
    # or the summary counts - they just list what was found.
    $networkOnly = ($Results.Count -gt 0 -and @($Results | Where-Object { $_.Check -notin @('HostDiscovery', 'PortScan') }).Count -eq 0)
    if ($networkOnly) {
        Write-Host ''
        Write-Host '--- Network results ---'
        $networkChecks = @($Results | Select-Object -ExpandProperty Check -Unique)
        if ($networkChecks.Count -eq 1 -and $networkChecks[0] -eq 'PortScan') {
            Write-Host 'Only open ports are listed.'
        } else {
            Write-Host 'This only lists what was found.'
        }
        foreach ($r in $Results) { Write-Host ("  {0}" -f $r.Finding) }
        if ($Output) {
            if ($Format -eq 'Json') {
                $Results | ConvertTo-Json -Depth 4 | Out-File -FilePath $Output -Encoding UTF8
            } else {
                $Results | Export-Csv -Path $Output -NoTypeInformation -Encoding UTF8
            }
            Write-Host "Saved to: $Output"
        }
        Write-Host ''
        return
    }
    Write-Host ''
    Write-Host '--- Results (flagged for current user) ---'
    # Check 14 (Credential Search) is ungraded, so when only
    # ungraded findings are present the table shows Finding
    # only - Risk, Exploitable and Check carry nothing there.
    if (@($Results | Where-Object { $_.Risk }).Count -gt 0) {
        $Results | Format-Table -AutoSize -Wrap Risk, Exploitable, Check, Finding | Out-String -Width 200 | Write-Host
    } else {
        # Ungraded (Check 14): print each Finding, highlighting the
        # file path at the end in Yellow so it stands out when
        # scanning. The path is the part after the last ': ' when it
        # looks like a Windows path (C:\... or \\server\...).
        foreach ($r in $Results) {
            $finding = $r.Finding
            $idx = $finding.LastIndexOf(': ')
            if ($idx -ge 0) {
                $tail = $finding.Substring($idx + 2)
                if ($tail -match '^[A-Za-z]:\\' -or $tail -match '^\\\\') {
                    Write-Host ($finding.Substring(0, $idx + 2)) -NoNewline
                    Write-Host $tail -ForegroundColor Yellow
                    continue
                }
            }
            Write-Host $finding
        }
    }
    if ($Detailed) {
        $Results | Format-List Check, Risk, Exploitable, Finding, Detail, Fix | Out-String -Width 200 | Write-Host
    }
    $high = @($Results | Where-Object { $_.Risk -eq 'High' }).Count
    $medium = @($Results | Where-Object { $_.Risk -eq 'Medium' }).Count
    $low = @($Results | Where-Object { $_.Risk -eq 'Low' }).Count
    $info = @($Results | Where-Object { $_.Risk -eq 'Info' }).Count
    $pass = @($Results | Where-Object { $_.Status -eq 'Pass' }).Count
    Write-Host ("User: {0} | Admin: {1}" -f $Script:CurrentUser, $Script:IsAdmin)
    # FIX 2026-11-14: the HIGH line was only printed when $high -gt 0,
    # in red, on its own line - easy to miss / look like it was not
    # flagged at all when there was only 1 High. Always print the
    # High count, on the same summary line as Medium / Passed / Total.
    # v2.11: also show Low and Info, so the tally adds up:
    # High + Medium + Low + Info = Total. Passed is a Status, not
    # a Risk, so it overlaps with Low - it is shown separately.
    # v2.12: Passed removed from the summary - it has no meaning
    # on its own, a new user will just ask what it is, and Pass
    # findings already count as Low. Removing it changes nothing
    # about the audit itself, only the summary line.
    # The summary lines are only printed when at least one finding
    # carries a grade. Check 14 (Credential Search) is ungraded -
    # the tool cannot tell whether the content inside a file is
    # actually high severity or not - so when only ungraded
    # findings are present, just the results table is shown.
    if (@($Results | Where-Object { $_.Risk }).Count -gt 0) {
        if ($high -gt 0) { Write-Host ("HIGH (exploitable by current user): {0}" -f $high) -ForegroundColor Red }
        Write-Host ("High: {0} | Medium: {1} | Low: {2} | Info: {3} | Total findings: {4}" -f $high, $medium, $low, $info, $Results.Count) -ForegroundColor Yellow
    }
    if ($Output) {
        if ($Format -eq 'Json') {
            $Results | ConvertTo-Json -Depth 4 | Out-File -FilePath $Output -Encoding UTF8
        } else {
            $Results | Export-Csv -Path $Output -NoTypeInformation -Encoding UTF8
        }
        Write-Host "Saved to: $Output"
    }
    Write-Host ''
}

function Show-Menu {
    Write-Host ''
    Write-Host '==============================================================' -ForegroundColor Cyan
    Write-Host '  _   _        __        __' -ForegroundColor Cyan
    Write-Host ' | \ | | ___   \ \      / /__ _ _   _' -ForegroundColor Cyan
    Write-Host ' |  \| |/ _ \   \ \ /\ / / _` | | | |' -ForegroundColor Cyan
    Write-Host ' | |\  | (_) |   \ V  V / (_| | |_| |' -ForegroundColor Cyan
    Write-Host ' |_| \_|\___/     \_/\_/ \__,_|\__, |' -ForegroundColor Cyan
    Write-Host '                               |___/ ' -ForegroundColor Cyan
    Write-Host '  Windows Privilege Escalation Audit' -ForegroundColor Yellow
    Write-Host '==============================================================' -ForegroundColor Cyan
    Write-Host ("  Current user : {0}" -f $Script:CurrentUser)
    Write-Host ("  Is Admin     : {0}" -f $Script:IsAdmin)
    Write-Host '--------------------------------------------------------------' -ForegroundColor DarkGray
    Write-Host '  Disclaimer: this is a checker. It is intended to help a'
    Write-Host '  user check whether a normal user can escalate to admin.'
    Write-Host '  Only run it on a machine you own, or where you have'
    Write-Host '  permission to test.'
    Write-Host '--------------------------------------------------------------' -ForegroundColor DarkGray
    foreach ($item in $MenuItems) {
        Write-Host ("  [{0}] " -f $item.Number) -ForegroundColor Yellow -NoNewline
        Write-Host $item.Label
    }
    Write-Host '--------------------------------------------------------------' -ForegroundColor DarkGray
}

function Show-Usage {
    Write-Host ''
    Write-Host 'noway - how to use it'
    Write-Host '================================'
    Write-Host ''
    Write-Host 'Disclaimer: this is a checker. It is intended to help a'
    Write-Host 'user check whether a normal user can escalate to admin.'
    Write-Host 'Only run it on a machine you own, or where you have'
    Write-Host 'permission to test.'
    Write-Host ''
    Write-Host 'EASIEST - menu, no arguments needed:'
    Write-Host '  .\NoWay.ps1'
    Write-Host '  Then type a number, 1 to 15, or 0 to exit.'
    Write-Host ''
    Write-Host 'ARGUMENTS - non-interactive, no menu:'
    Write-Host ''
    Write-Host '  -Full'
    Write-Host '    A switch. No value after it. Just type -Full.'
    Write-Host '    Means: run ALL checks.'
    Write-Host '    Example:  .\NoWay.ps1 -Full'
    Write-Host ''
    Write-Host '  -Checks <list>'
    Write-Host '    A list of check names, separated by commas, no quotes.'
    Write-Host '    Use these exact names:'
    Write-Host '      User, Privileges, Services, ScheduledTasks, Registry,'
    Write-Host '      Path, CredentialFiles, UAC, GPO, DLLHijacking, HostDiscovery, PortScan, CredentialSearch, VersionInventory'
    Write-Host '    Host Discovery and Port Scan are separate and send traffic; Credential Search and Version Inventory are standalone only. None of the four is part of Full Scan.'
    Write-Host '    Note: ScheduledTasks is one word, no space.'
    Write-Host '    Example, one check:   .\NoWay.ps1 -Checks Services'
    Write-Host '    Example, two checks:  .\NoWay.ps1 -Checks Services, GPO'
    Write-Host ''
    Write-Host '  -Detailed'
    Write-Host '    A switch. No value after it. Just type -Detailed.'
    Write-Host '    Means: show full Detail / Fix for every finding.'
    Write-Host '    Example:  .\NoWay.ps1 -Checks GPO -Detailed'
    Write-Host ''
    Write-Host '  -Format <word>'
    Write-Host '    One word, no quotes. Allowed words: Table, Csv, Json.'
    Write-Host '    Table is the default, on screen.'
    Write-Host '    Csv and Json need -Output, see below.'
    Write-Host '    Example:  .\NoWay.ps1 -Full -Format Json -Output .\audit.json'
    Write-Host ''
    Write-Host '  -Output <file path>'
    Write-Host '    A file path, where to save the results.'
    Write-Host '    Use .\audit.json for Json, or .\audit.csv for Csv.'
    Write-Host '    Example:  .\NoWay.ps1 -Full -Format Csv -Output .\audit.csv'
    Write-Host ''
    Write-Host '  -ScanRoot <folder path>'
    Write-Host '    A folder path, extra folder for Check 14 (Credential Search) to scan.'
    Write-Host '    Check 14 already scans your profile, %ProgramData% and C:\inetpub.'
    Write-Host '    Use this to add one more folder, e.g. D:\ or a project folder.'
    Write-Host '    A path that does not exist is skipped.'
    Write-Host '    Example:  .\NoWay.ps1 -Checks CredentialSearch -ScanRoot D:\Projects'
    Write-Host ''
    Write-Host '  -Help'
    Write-Host '    A switch. No value after it. Just type -Help.'
    Write-Host '    Means: show this guide and exit, run nothing.'
    Write-Host '    Example:  .\NoWay.ps1 -Help'
    Write-Host ''
    Write-Host 'If you type a check name wrong, PowerShell will list the'
    Write-Host 'allowed names for you. Copy a name from the list above.'
    Write-Host ''
}

# ---- Help mode: -Help, show usage and exit, run nothing ----
if ($Help) {
    Show-Usage
    return
}

# ---- Non-interactive mode: -Full or -Checks, run once and exit ----
if ($Full -or ($Checks -and $Checks.Count -gt 0)) {
    Write-Host '  _   _        __        __' -ForegroundColor Cyan
    Write-Host ' | \ | | ___   \ \      / /__ _ _   _' -ForegroundColor Cyan
    Write-Host ' |  \| |/ _ \   \ \ /\ / / _` | | | |' -ForegroundColor Cyan
    Write-Host ' | |\  | (_) |   \ V  V / (_| | |_| |' -ForegroundColor Cyan
    Write-Host ' |_| \_|\___/     \_/\_/ \__,_|\__, |' -ForegroundColor Cyan
    Write-Host '                               |___/ ' -ForegroundColor Cyan
    Write-Host 'Windows Privilege Escalation Audit' -ForegroundColor Yellow
    Write-Host 'Disclaimer: this is a checker. It is intended to help a user check whether a normal user can escalate to admin. Only run it on a machine you own, or where you have permission to test.'
    $selected = @()
    if ($Full) { $selected = $AllChecks } else { $selected = $Checks }
    $allResults = @()
    foreach ($check in $selected) {
        Show-CheckProgress -CheckName $check
        $allResults += Invoke-SelectedCheck -Name $check
        Show-CheckProgress -CheckName $check -Done
    }
    $allResults = @($allResults) + (Get-UncheckedFolderResults)
    $allResults = Sort-AuditResults -Results $allResults
    if ($Format -eq 'Json' -and -not $Output) {
        $allResults | ConvertTo-Json -Depth 4
    } elseif ($Format -eq 'Csv' -and -not $Output) {
        $allResults | ConvertTo-Csv -NoTypeInformation
    } else {
        if ($selected.Count -eq $AllChecks.Count) { Show-CheckProgress -CheckName 'Full' }
        Show-Results -Results $allResults
        if ($selected.Count -eq $AllChecks.Count) { Show-CheckProgress -CheckName 'Full' -Done }
    }
    return
}

# ---- Interactive menu mode (default) ----
while ($true) {
    Show-Menu
    $answer = Read-Host 'Enter choice'
    if ($answer -match '^[Qq]$' -or $answer -eq '0') { Write-Host 'Exiting.'; break }
    $selected = @()
    if ($answer -eq '11' -or $answer -match '^[Aa]$') {
        $selected = $AllChecks
    } else {
        $parts = $answer -split ','
        foreach ($part in $parts) {
            $n = 0
            if ([int]::TryParse($part.Trim(), [ref]$n)) {
                $item = $MenuItems | Where-Object { $_.Number -eq $n -and $_.Name -ne 'Full' -and $_.Name -ne 'Exit' }
                if ($item) { $selected += $item.Name }
            }
        }
        $selected = $selected | Select-Object -Unique
    }
    if ($selected.Count -eq 0) {
        Write-Host 'Invalid choice. Try 1-15, or 0 to exit.' -ForegroundColor Yellow
        continue
    }
    Write-Host ("Running: " + ($selected -join ', '))
    $allResults = @()
    foreach ($check in $selected) {
        Show-CheckProgress -CheckName $check
        $allResults += Invoke-SelectedCheck -Name $check
        Show-CheckProgress -CheckName $check -Done
    }
    if ($selected.Count -eq $AllChecks.Count) { Show-CheckProgress -CheckName 'Full' }
    Show-Results -Results $allResults
    if ($selected.Count -eq $AllChecks.Count) { Show-CheckProgress -CheckName 'Full' -Done }
    Read-Host 'Press Enter to return to the menu' | Out-Null
}
