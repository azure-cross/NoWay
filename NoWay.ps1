<#
.SYNOPSIS
    NoWay - Windows privilege-escalation audit.
.DESCRIPTION
    Read-only audit. Makes NO changes, does NOT exploit anything, and does
    NOT dump passwords or credential contents. Any password-like value
    found in a path / task argument is shown as [REDACTED], never as-is.

    Disclaimer: this is a checker. It is intended to help a user check
    whether a normal user can escalate to admin. A tool is a tool - it
    can be used in both ways. If you use it as a penetration-testing
    tool, that is your choice and your responsibility. Only run it on
    a machine you own, or where you have permission to test.

    v2 adds, on top of the original 1-8 checks:
      9   GPO / Persistence  - GPO list, SYSVOL ScheduledTasks, GPO backup /
                               manifest link, payload size + hash in SYSVOL
                               vs System32, and a correlation view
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
        10 Full Scan (all checks, including GPO)
        0  Exit

    HOW TO RUN IT - non-interactive (no menu, for scripts / one run):
    Each argument below is explained in plain words, with an example.
    You do not need to guess the format - copy an example and change
    only the check names or the file name.

        -Full
            A switch. No value after it. Just type -Full.
            Means: run ALL checks, 1-8 plus GPO.
            Example:  .\NoWay.ps1 -Full

        -Checks <list>
            A list of check names, separated by commas, no quotes.
            Use the exact names below, spelled exactly like this:
              User, Privileges, Services, ScheduledTasks, Registry,
              Path, CredentialFiles, UAC, GPO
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
    [ValidateSet('User', 'Privileges', 'Services', 'ScheduledTasks', 'Registry', 'Path', 'CredentialFiles', 'UAC', 'GPO')]
    [string[]]$Checks,
    [switch]$Menu,
    [switch]$Detailed,
    [string]$Output,
    [ValidateSet('Table', 'Csv', 'Json')]
    [string]$Format = 'Table',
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
    @{ Number = 10; Name = 'Full';            Label = 'Full Scan (all checks, including GPO)' }
    @{ Number = 0;  Name = 'Exit';            Label = 'Exit' }
)

$AllChecks = @('User', 'Privileges', 'Services', 'ScheduledTasks', 'Registry', 'Path', 'CredentialFiles', 'UAC', 'GPO')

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
    # Returns @{ Binary = '...'; Arguments = '...' }.
    # First token is the binary, quoted or not. The rest is arguments.
    if (-not $PathName) { return @{ Binary = ''; Arguments = '' } }
    $t = $PathName.Trim()
    $binary = ''
    $args = ''
    if ($t.StartsWith('"')) {
        $end = $t.IndexOf('"', 1)
        if ($end -gt 0) {
            $binary = $t.Substring(1, $end - 1)
            $args = $t.Substring($end + 1).Trim()
        } else {
            $binary = $t.Trim('"')
        }
    } else {
        $parts = $t -split '\s+', 2
        $binary = $parts[0]
        if ($parts.Count -gt 1) { $args = $parts[1] }
    }
    return @{ Binary = $binary; Arguments = $args }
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
                $results += New-AuditResult -Check 'Services' -Status 'Warning' -Vulnerable `
                    -Finding "Unquoted service path: $($svc.Name)" `
                    -Detail $cleanPath `
                    -Recommendation 'Quote the service path in the service configuration.'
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
    Write-Host ''
    Write-Host '--- Results (flagged for current user) ---'
    Write-Host 'This script surfaces unusual findings. It does NOT decide what is malware - a human decides.'
    $Results | Format-Table -AutoSize -Wrap Risk, Exploitable, Check, Finding | Out-String -Width 200 | Write-Host
    if ($Detailed) {
        $Results | Format-List Check, Risk, Exploitable, Finding, Detail, Fix | Out-String -Width 200 | Write-Host
    }
    $high = ($Results | Where-Object { $_.Risk -eq 'High' }).Count
    $medium = ($Results | Where-Object { $_.Risk -eq 'Medium' }).Count
    $low = ($Results | Where-Object { $_.Risk -eq 'Low' }).Count
    $info = ($Results | Where-Object { $_.Risk -eq 'Info' }).Count
    $pass = ($Results | Where-Object { $_.Status -eq 'Pass' }).Count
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
    if ($high -gt 0) { Write-Host ("HIGH (exploitable by current user): {0}" -f $high) -ForegroundColor Red }
    Write-Host ("High: {0} | Medium: {1} | Low: {2} | Info: {3} | Total findings: {4}" -f $high, $medium, $low, $info, $Results.Count) -ForegroundColor Yellow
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
    Write-Host '=============================================================='
    Write-Host '  _   _        __        __'
    Write-Host ' | \ | | ___   \ \      / /__ _ _   _'
    Write-Host ' |  \| |/ _ \   \ \ /\ / / _` | | | |'
    Write-Host ' | |\  | (_) |   \ V  V / (_| | |_| |'
    Write-Host ' |_| \_|\___/     \_/\_/ \__,_|\__, |'
    Write-Host '                               |___/ '
    Write-Host '  Windows Privilege Escalation Audit'
    Write-Host '=============================================================='
    Write-Host ("  Current user : {0}" -f $Script:CurrentUser)
    Write-Host ("  Is Admin     : {0}" -f $Script:IsAdmin)
    Write-Host '--------------------------------------------------------------'
    Write-Host '  Disclaimer: this is a checker. It is intended to help a'
    Write-Host '  user check whether a normal user can escalate to admin.'
    Write-Host '  A tool is a tool - it can be used in both ways. If you'
    Write-Host '  use it as a penetration-testing tool, that is your'
    Write-Host '  choice and your responsibility. Only run it on a'
    Write-Host '  machine you own, or where you have permission to test.'
    Write-Host '--------------------------------------------------------------'
    foreach ($item in $MenuItems) {
        Write-Host ("  [{0}] {1}" -f $item.Number, $item.Label)
    }
    Write-Host '--------------------------------------------------------------'
    Write-Host '  v2: Services / Tasks show full PathName + file surface.'
    Write-Host '  GPO check surfaces SYSVOL, backup / manifest, correlation.'
    Write-Host '  Surface only, you decide.'
    Write-Host '--------------------------------------------------------------'
}

function Show-Usage {
    Write-Host ''
    Write-Host 'win_audit - how to use it'
    Write-Host '================================'
    Write-Host ''
    Write-Host 'Disclaimer: this is a checker. It is intended to help a'
    Write-Host 'user check whether a normal user can escalate to admin.'
    Write-Host 'A tool is a tool - it can be used in both ways. If you'
    Write-Host 'use it as a penetration-testing tool, that is your'
    Write-Host 'choice and your responsibility. Only run it on a'
    Write-Host 'machine you own, or where you have permission to test.'
    Write-Host ''
    Write-Host 'EASIEST - menu, no arguments needed:'
    Write-Host '  .\NoWay.ps1'
    Write-Host '  Then type a number, 1 to 10, or 0 to exit.'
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
    Write-Host '      Path, CredentialFiles, UAC, GPO'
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
    Write-Host '  _   _        __        __'
    Write-Host ' | \ | | ___   \ \      / /__ _ _   _'
    Write-Host ' |  \| |/ _ \   \ \ /\ / / _` | | | |'
    Write-Host ' | |\  | (_) |   \ V  V / (_| | |_| |'
    Write-Host ' |_| \_|\___/     \_/\_/ \__,_|\__, |'
    Write-Host '                               |___/ '
    Write-Host 'Windows Privilege Escalation Audit'
    Write-Host 'Disclaimer: this is a checker, intended to help a user check whether a normal user can escalate to admin. A tool is a tool - it can be used in both ways. If you use it as a penetration-testing tool, that is your choice and your responsibility. Only run it on a machine you own, or where you have permission to test.'
    $selected = @()
    if ($Full) { $selected = $AllChecks } else { $selected = $Checks }
    $allResults = @()
    foreach ($check in $selected) { $allResults += Invoke-SelectedCheck -Name $check }
    $allResults = @($allResults) + (Get-UncheckedFolderResults)
    $allResults = Sort-AuditResults -Results $allResults
    if ($Format -eq 'Json' -and -not $Output) {
        $allResults | ConvertTo-Json -Depth 4
    } elseif ($Format -eq 'Csv' -and -not $Output) {
        $allResults | ConvertTo-Csv -NoTypeInformation
    } else {
        Show-Results -Results $allResults
    }
    return
}

# ---- Interactive menu mode (default) ----
while ($true) {
    Show-Menu
    $answer = Read-Host 'Enter choice'
    if ($answer -match '^[Qq]$' -or $answer -eq '0') { Write-Host 'Exiting.'; break }
    $selected = @()
    if ($answer -eq '10' -or $answer -match '^[Aa]$') {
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
        Write-Host 'Invalid choice. Try 1-10, or 0 to exit.' -ForegroundColor Yellow
        continue
    }
    Write-Host ("Running: " + ($selected -join ', '))
    $allResults = @()
    foreach ($check in $selected) { $allResults += Invoke-SelectedCheck -Name $check }
    Show-Results -Results $allResults
    Read-Host 'Press Enter to return to the menu' | Out-Null
}
